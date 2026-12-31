/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package c6000;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Comparator;
import java.util.TreeSet;
import java.util.TreeMap;
import java.util.WeakHashMap;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Recover calls encoded as {@code B target} or {@code B reg} with B3 set to
 * the return address inside the branch's five delay slots, by ADDKPC or by an
 * MVK(L)/MVKH pair (the MVK may precede the branch packet).
 *
 * <p>Ghidra sees such a B as a jump: the unconditional immediate form has no
 * fall-through, so its delay slots and the code after the return point are
 * never decoded. A CALL flow override plus a fall-through to the delay slots
 * models the call; register targets loaded by MVK(L)/MVKH get a call
 * reference so the callee becomes a function.
 */
public class C6000CallAnalyzer extends AbstractAnalyzer {
	static final int DELAY_CYCLES = 5;
	private static final int LOOK_BACK = 40;
	static final int MAX_WINDOW = 7 + DELAY_CYCLES * 8; // SPRUFE8B 3.5: the rest of an 8-instruction execute packet, then five full ones
	static final int LOW = 1, HIGH = 2, FULL = LOW | HIGH;

	public C6000CallAnalyzer() {
		super("C6000 Delayed Calls",
			"Classifies B instructions whose delay slots set B3 as calls",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setDefaultEnablement(true);
		// Before the return and register-branch analyzers: a register call
		// must never be rewritten into a terminal computed jump.
		setPriority(AnalysisPriority.CODE_ANALYSIS.before().before());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		Listing listing = program.getListing();
		List<Address> branches = new ArrayList<>();
		// Code decoded just before an earlier call can supply its MVK/MVKH
		// target, so revisit the look-back distance past each new range.
		AddressSet scan = new AddressSet(set);
		for (AddressRange range : set.getAddressRanges()) {
			Address end = range.getMaxAddress();
			// Unsigned: a 64-bit space, such as the OTHER space that holds file headers,
			// ends at offset -1.
			long room = end.getAddressSpace().getMaxAddress().subtract(end);
			long reach = LOOK_BACK * 4L;
			scan.add(end, end.add(Long.compareUnsigned(room, reach) < 0 ? room : reach));
		}
		InstructionIterator instructions = listing.getInstructions(scan, true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			Instruction branch = instructions.next();
			String op = baseName(branch);
			// A B B3 is a call too when its slots set B3 past the window (issue #39), and so is a BNOP (issue #69).
			if ((op.equals("B.S1") || op.equals("B.S2") || op.equals("BNOP.S1") || op.equals("BNOP.S2")) &&
				(reclassifiable(program, branch) || missingTarget(branch))) {
				branches.add(branch.getAddress());
			}
		}

		AutoAnalysisManager analysis = AutoAnalysisManager.getAnalysisManager(program);
		Disassembler disassembler = Disassembler.getDisassembler(program, monitor, null);
		Walker walker = new Walker(program);
		// Fix bodies up in entry order. FunctionDB.hashCode() is the identity hash, so a HashSet
		// visited functions in a different order on each run, and one function's fixed-up body can
		// claim code another's then does not: the same program analyzed twice got different bodies.
		Set<Function> callers = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
		int recovered = 0, unthunked = 0;
		for (Address at : branches) {
			monitor.checkCancelled();
			Instruction branch = listing.getInstructionAt(at);
			// A latched branch transfers where it lands, and an override on it would change a landing it carries.
			if (branch == null || C6000PacketStagingAnalyzer.inert(branch)) continue;
			Call call = walker.recognize(branch);
			if (call == null) continue;
			boolean known = branch.getFlowOverride() == FlowOverride.CALL;
			if (known && call.target() == null &&
				(call.returnTo() == null || call.returnTo().equals(branch.getFallThrough()))) continue;
			branch.setFlowOverride(FlowOverride.CALL);
			Address next = branch.getMaxAddress().next();
			if (call.returnTo() != null) branch.setFallThrough(call.returnTo());
			else if (branch.getFallThrough() == null) branch.setFallThrough(next);
			if (listing.getInstructionAt(next) == null) C6000DelaySlots.announce(program, disassembler.disassemble(next, null, true));
			// Delay slots start after the branch's whole execute packet (SPRUFE8B 3.5, 4.2.6).
			Address slots = packetEnd(program, listing.getInstructionAt(at));
			if (slots != null && listing.getInstructionAt(slots) == null) C6000DelaySlots.announce(program, disassembler.disassemble(slots, null, true));
			// A window laid while the B was still a jump decoded the slots but not the return point: decode it (SPRUFE8B 3.5, 4.2.6).
			if (call.link() != null && listing.getInstructionContaining(call.link()) == null) C6000DelaySlots.announce(program, disassembler.disassemble(call.link(), null, true));
			Function caller = listing.getFunctionContaining(at);
			// A function created while this B was still a jump took it for a thunk of the
			// callee (CreateThunkFunctionCmd's single-jump rule); it calls and comes back.
			if (caller != null && caller.isThunk()) {
				caller.setThunkedFunction(null);
				unthunked++;
			}
			if (caller != null) callers.add(caller);
			if (call.target() != null) {
				boolean referenced = false;
				for (Reference ref : branch.getReferencesFrom()) {
					if (!ref.getReferenceType().isFlow()) continue;
					if (ref.getToAddress().equals(call.target()) && ref.getReferenceType().isCall()) {
						referenced = true;
					}
					else if (ref.getReferenceType().isJump()) {
						program.getReferenceManager().delete(ref);
					}
				}
				if (!referenced) {
					program.getReferenceManager().addMemoryReference(at, call.target(),
						RefType.COMPUTED_CALL, SourceType.ANALYSIS, 0);
				}
			}
			Address[] flows = branch.getFlows();
			// A register branch goes where its register points (SPRUFE8B B: src2 -> PFC): its listed flow,
			// when it has one, is no callee (it may be the instruction behind its packet), so only a
			// displacement branch's flow names one.
			Address callee = call.target() != null ? call.target() :
				flows.length == 1 && branch.getRegister(0) == null ? flows[0] : null;
			if (callee != null) {
				if (listing.getInstructionAt(callee) == null) analysis.disassemble(callee);
				analysis.createFunction(callee, false);
			}
			if (!known) recovered++;
		}
		// A body computed while the B was a jump stops at it or swallows the callee.
		for (Function caller : callers) {
			monitor.checkCancelled();
			CreateFunctionCmd.fixupFunctionBody(program, caller, monitor);
		}
		if (recovered > 0) Msg.info(this, getName() + "> recovered " + recovered + " delayed call(s)");
		if (unthunked > 0) Msg.info(this, getName() + "> " + unthunked + " function(s) entered by a call are not thunks");
		return true;
	}

	/**
	 * Unclassified branches, and CALL_RETURN tail calls that Ghidra's
	 * shared-return logic guessed before the delay slots were understood.
	 * A no-return callee or a terminal call form is left alone: re-overriding
	 * either lets another analyzer flip it back, and the two loop forever.
	 */
	private static boolean reclassifiable(Program program, Instruction branch) {
		FlowOverride override = branch.getFlowOverride();
		if (override == FlowOverride.NONE) return true;
		// C6000 Returns marks every B B3 a return by name; only a proven call overrides it
		// (issue #39), and the return analyzer never touches a CALL, so they cannot loop.
		if (override == FlowOverride.RETURN) return "B3".equals(branch.getDefaultOperandRepresentation(0));
		if (override != FlowOverride.CALL_RETURN ||
			branch.getPrototype().getFlowType(branch.getInstructionContext()).isTerminal()) return false;
		for (Address target : branch.getFlows()) {
			Function callee = program.getFunctionManager().getFunctionAt(target);
			if (callee != null && callee.hasNoReturn()) return false;
		}
		return true;
	}

	/** A register call recognised before its target's MVK/MVKH was decoded. */
	private static boolean missingTarget(Instruction branch) {
		if (branch.getFlowOverride() != FlowOverride.CALL || branch.getRegister(0) == null) {
			return false;
		}
		for (Reference ref : branch.getReferencesFrom()) {
			if (ref.getReferenceType().isCall()) return false;
		}
		return true;
	}

	/**
	 * A recognised call; {@code target} for a known register branch, {@code link} the address B3 holds
	 * when it lands, {@code returnTo} that address when it is earlier code, which has no window to wait for.
	 */
	private record Call(Address target, Address returnTo, Address link) {
	}

	/**
	 * A jump whose target only idles until a return issued in its delay
	 * window lands: the compiler's jump into a shared epilogue's NOP tail
	 * (SPRUFE8B 3.5, 4.2.6 B; 3.12 NOP: a landing branch ends a multicycle NOP).
	 * Taken, the jump changes nothing but which NOPs fill the transfer's last
	 * {@code cycle} delay cycles. {@code windowEnd} is the jump's last delay
	 * byte, {@code landing} the address just past those NOPs at the target, and
	 * {@code exact} whether a return window cut at {@code windowEnd} is its
	 * window on every path: the return is taken only with the jump, or the
	 * straight-line code it would otherwise run is NOPs too.
	 */
	record Preemption(Instruction jump, Instruction transfer, int cycle, Address windowEnd,
			Address landing, boolean exact) {
	}

	/**
	 * Walks the instructions around a branch, decoding bytes that the
	 * listing does not yet hold, and tracks MVK/MVKH/ADDKPC constants.
	 */
	static final class Walker {
		private final Program program;
		private final Listing listing;
		private final PseudoDisassembler pseudo;
		/**
		 * Decode through defined data. Only the look-back does: analysis can
		 * type code words as pointers, and there a misread merely loses a
		 * constant, while the delay window decides whether a call exists.
		 */
		private boolean throughData;
		/** Set by recognize: a predicated call's return to earlier code (issue #66). */
		private Address backwardReturn;

		Walker(Program program) {
			this.program = program;
			this.listing = program.getListing();
			this.pseudo = new PseudoDisassembler(program);
		}

		/**
		 * A displacement B into another function's entry that the listing does not have as a call
		 * that comes back: a jump or a tail call. Where its callee returns is B3's to say (SPRUFE8B
		 * 3.5, 4.2.6); if B3 holds an address of this function that is not the end of the branch's
		 * window, native lifting has no call that returns there, and the hardware comparison says so
		 * (issue #155). This only picks the branches worth that comparison.
		 */
		boolean entersFunction(Instruction branch) {
			if (!(baseName(branch).equals("B.S1") || baseName(branch).equals("B.S2")) || C6000PacketStagingAnalyzer.inert(branch)) return false;
			Address[] to = C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows();
			Function entered = to.length == 1 ? program.getFunctionManager().getFunctionAt(to[0]) : null;
			Function mine = program.getFunctionManager().getFunctionContaining(branch.getMinAddress());
			var flow = C6000PacketStagingAnalyzer.flow(branch);
			return entered != null && mine != null && !entered.equals(mine) && !(flow.isCall() && flow.hasFallthrough());
		}

		/** The return point, in its caller at or before it, of a predicated displacement B to another function; else null. */
		Address predicatedBackwardCall(Instruction branch) {
			backwardReturn = null;
			if (predicate(branch) == null || !(baseName(branch).equals("B.S1") || baseName(branch).equals("B.S2")) ||
				branch.getRegister(0) != null) return null;
			recognize(branch);
			return backwardReturn;
		}

		/**
		 * The first transfer issued beside {@code branch} in its execute packet, which lands with it,
		 * or in one of its delay cycles, which lands after it (SPRUFE8B 3.5, 4.2.6); else null.
		 * Native lifting gives neither its own window (issue #98).
		 */
		Instruction nestedTransfer(Instruction branch) {
			List<Instruction> slots = window(branch, delayCycles(branch));
			if (slots == null) return null;
			List<Instruction> execution = new ArrayList<>(slots);
			execution.add(0, branch);
			int[] issue = issueCycles(execution);
			for (int i = 1; i < execution.size(); i++) {
				if (transfer(execution.get(i))) return execution.get(i);
			}
			return null;
		}

		/**
		 * True when {@code flag}, written at path index {@code compare} and nonzero for an index out of
		 * range, keeps the transfer at {@code dispatch} from issuing taken out of range: the dispatch is
		 * predicated on the flag being zero, or a branch taken on the flag lands before the dispatch can
		 * issue, and meanwhile the flag is unchanged or only set to a nonzero constant, which sends any
		 * index to the default (SPRUFE8B 3.5, 3.6, 4.2.6, 3.12 MVK).
		 */
		boolean guards(List<Instruction> path, int compare, Register flag, int dispatch) {
			return guards(path, compare, flag, dispatch, java.util.Set.of());
		}

		/** The same, with the path indexes in {@code idle} known not to run on this path. */
		boolean guards(List<Instruction> path, int compare, Register flag, int dispatch, java.util.Set<Integer> idle) {
			int[] cycles = issueCycles(path);
			String own = predicate(path.get(dispatch));
			if (own != null && own.equals("!" + flag.getName()) && cycles[compare] < cycles[dispatch] &&
				onlyRaised(path, cycles, compare, dispatch, flag, idle)) return true;
			// The path came in through a jump taken on the flag being zero.
			if (enteredBy > compare && enteredBy < dispatch && ("!" + flag.getName()).equals(predicate(path.get(enteredBy))) &&
				cycles[compare] < cycles[enteredBy] && onlyRaised(path, cycles, compare, enteredBy, flag, idle)) return true;
			for (int j = compare + 1; j < dispatch; j++) {
				Instruction t = path.get(j);
				if (!transfer(t) || !flag.getName().equals(predicate(t))) continue;
				if (cycles[compare] < cycles[j] && cycles[j] + 1 + DELAY_CYCLES <= cycles[dispatch] &&
					onlyRaised(path, cycles, compare, j, flag, idle)) return true;
			}
			return false;
		}

		/**
		 * The bytes at {@code at}, not decoded yet, decode as the start of a routine: one instruction
		 * after another up to a branch that is always taken and through its delay slots (SPRUFE8B
		 * 4.2.6), or into code that is decoded already, without running into data or into the
		 * middle of an instruction, and the same from every address its branches name. Ghidra's own check ({@code PseudoDisassembler.isValidSubroutine})
		 * follows the language's raw flow, in which a delayed branch falls through, so it runs on
		 * out of a routine's end into whatever follows.
		 */
		boolean routine(Address at) {
			var pseudo = new ghidra.app.util.PseudoDisassembler(program);
			java.util.Deque<Address> starts = new java.util.ArrayDeque<>(List.of(at));
			java.util.Set<Address> seen = new java.util.HashSet<>();
			int decoded = 0;
			try {
				while (!starts.isEmpty()) {
					Address next = starts.pop();
					if (!seen.add(next)) continue;
					MemoryBlock block = program.getMemory().getBlock(next);
					if (block == null || !block.isInitialized() || !block.isExecute() || (next.getOffset() & 1) != 0) return false;
					if (program.getMemory().getInt(next) == 0) return false;
					List<Instruction> path = new ArrayList<>();
					int end = -1;
					while (true) {
						if (listing.getInstructionAt(next) != null) break;
						if (listing.getInstructionContaining(next) != null || listing.getDefinedDataContaining(next) != null) return false;
						Instruction insn = pseudo.disassemble(next);
						if (insn == null || ++decoded > 4096) return false;
						path.add(insn);
						if (transfer(insn)) {
							// Where a branch goes is this routine's code too, or a routine of its own.
							for (Address flow : insn.getFlows()) starts.add(flow);
							if (end < 0 && predicate(insn) == null && !baseName(insn).startsWith("CALLP")) end = path.size() - 1;
						}
						if (end >= 0) {
							int[] cycles = issueCycles(path);
							if (cycles[path.size() - 1] > cycles[end] + DELAY_CYCLES) break;
						}
						next = insn.getMaxAddress().next();
					}
				}
			}
			catch (Exception e) {
				return false;
			}
			return decoded > 0;
		}

		/**
		 * The entry of a routine nobody decoded that holds a switch through a table at one of
		 * {@code bases}: the bytes from {@code from} up to {@code to} decode one instruction after
		 * another (bytes that are no instruction start the code afresh behind them), and in them
		 * MVK or MVKL and MVKH put the table's address in a register, an LDW reads a word through
		 * that register and a branch goes to the word read: the TI compiler's switch dispatch (as
		 * C6000JumpTableAnalyzer reads it). The entry is where that code can be entered for the
		 * dispatch to be reached, past the window of every jump or return that always goes before it
		 * (SPRUFE8B 4.2.6) and past padding. Returns the entry and the table's address, or null.
		 */
		Address[] switchHead(Address from, Address to, java.util.Set<Address> bases) {
			List<Instruction> path = new ArrayList<>();
			Address at = from;
			while (at.compareTo(to) < 0) {
				Instruction insn = decode(at);
				if (insn == null) {
					path.clear();
					at = at.add(4 - (at.getOffset() & 3));
					continue;
				}
				if (insn.getMaxAddress().compareTo(to) >= 0) return null;
				if (!baseName(insn).equals("CPKT")) path.add(insn);
				at = insn.getMaxAddress().next();
			}
			Map<Register, Long> low = new HashMap<>();
			Map<Register, Integer> lowAt = new HashMap<>();
			Register base = null;
			Address table = null;
			int loader = -1, first = -1;
			for (int k = 0; k < path.size(); k++) {
				Instruction insn = path.get(k);
				String name = baseName(insn);
				name = name.contains(".") ? name.substring(0, name.indexOf('.')) : name;
				Register dst = insn.getNumOperands() == 2 ? insn.getRegister(1) : null;
				Scalar value = insn.getNumOperands() == 2 ? insn.getScalar(0) : null;
				if (dst != null && value != null && (name.equals("MVK") || name.equals("MVKL"))) {
					low.put(dst, value.getUnsignedValue() & 0xffffL);
					lowAt.put(dst, k);
					continue;
				}
				if (dst != null && value != null && name.equals("MVKH") && low.containsKey(dst)) {
					Address loaded = at.getNewAddress(((value.getUnsignedValue() & 0xffffL) << 16) | low.get(dst));
					if (bases.contains(loaded)) {
						base = dst;
						table = loaded;
						loader = k;
						first = lowAt.get(dst);
						break;
					}
				}
			}
			if (table == null) return null;
			// The load through the base and, after it, the branch to the word it read.
			for (int k = loader + 1; k < path.size() && k <= loader + 16; k++) {
				Instruction load = path.get(k);
				// The 16-bit form lists the index as an operand of its own (SPRUFE8B C.4).
				if (!baseName(load).startsWith("LDW") || load.getNumOperands() < 2 ||
					!java.util.Arrays.asList(load.getOpObjects(0)).contains(base)) continue;
				Register word = load.getRegister(load.getNumOperands() - 1);
				for (int j = k + 1; j < path.size() && j <= k + 16; j++) {
					Instruction branch = path.get(j);
					if (!transfer(branch) || !java.util.Arrays.asList(branch.getOpObjects(0)).contains(word)) continue;
					int start = reachable(path, -1, j);
					while (start < first && idle(path.get(start))) start++;
					if (start > first) return null;
					return new Address[] { path.get(start).getMinAddress(), table };
				}
				return null;
			}
			return null;
		}

		/**
		 * Code that is not decoded yet runs on into {@code at}: instructions decode from just behind
		 * bytes that are no instruction, within the two fetch packets before {@code at}, up to exactly
		 * {@code at}, and hold something other than padding that is not behind the window of a jump
		 * or return that always goes. Whatever runs {@code at} has then run that code first, so
		 * {@code at} is no function's entry (issue #161). False where that is not shown: code that
		 * reaches further back may be another function's end.
		 */
		boolean fallenInto(Address at) {
			Instruction here = decode(at);
			if (here == null) return false;
			long base = Math.max((at.getOffset() & ~31L) - 32, program.getMemory().getBlock(at) == null ? at.getOffset() : program.getMemory().getBlock(at).getStart().getOffset());
			for (long from = base; from < at.getOffset(); from += 2) {
				List<Instruction> path = new ArrayList<>();
				Instruction insn = decode(at.getNewAddress(from));
				while (insn != null && insn.getMinAddress().compareTo(at) < 0 && path.size() < 4 * MAX_WINDOW) {
					path.add(insn);
					insn = next(insn);
				}
				if (insn == null || !insn.getMinAddress().equals(at) || path.isEmpty()) continue;
				// Only where that code begins behind bytes that are no instruction: read from the
				// middle of other code, what comes before the target may be a window that has
				// already been left, and says nothing.
				if (from == base || decode(at.getNewAddress(from - 4)) != null) return false;
				path.add(here);
				return runsOn(path);
			}
			return false;
		}

		/**
		 * The straight-line {@code path} runs on into its last instruction: something before it other
		 * than padding is not behind the window of a jump or return that always goes.
		 */
		boolean runsOn(List<Instruction> path) {
			for (int k = reachable(path, -1, path.size() - 1); k < path.size() - 1; k++)
				if (!idle(path.get(k)) && !baseName(path.get(k)).equals("CPKT")) return true;
			return false;
		}

		/**
		 * Where {@code path} can start for {@code dispatch} to be reached through it: past the window of
		 * every unpredicated jump or return, other than the one at {@code except}, that lands before the
		 * dispatch issues, since nothing falls through there (SPRUFE8B 4.2.6). Code after such a window
		 * is reached only by a jump from elsewhere or as an entry.
		 */
		int reachable(List<Instruction> path, int except, int dispatch) {
			int[] cycles = issueCycles(path);
			int start = 0;
			for (int k = 0; k < dispatch; k++) {
				Instruction t = path.get(k);
				if (k == except || !transfer(t) || predicate(t) != null || C6000PacketStagingAnalyzer.flow(t).isCall()) continue;
				int lands = cycles[k] + 1 + DELAY_CYCLES;
				if (lands > cycles[dispatch]) continue;
				while (start < dispatch && cycles[start] < lands) start++;
			}
			return start;
		}

		/** As {@link #unchanged}, except that a write of a nonzero constant to {@code flag} may land. */
		private boolean onlyRaised(List<Instruction> path, int[] cycles, int from, int to, Register flag, java.util.Set<Integer> idle) {
			for (int k = 0; k < path.size(); k++) {
				if (k == from || idle.contains(k)) continue;
				Instruction insn = path.get(k);
				Register load = loadDestination(insn);
				boolean writes = load != null ? overlaps(load, flag) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, flag));
				long lands = cycles[k] + resultDelay(insn);
				if (!writes || lands < cycles[from] || lands >= cycles[to]) continue;
				Long value = load == null && resultDelay(insn) == 0 ? constantWrite(insn, flag) : null;
				if (value == null || value == 0) return false;
			}
			return true;
		}

		/** No write to {@code register} lands from the write at {@code from} up to the read at {@code to}. */
		boolean unchanged(List<Instruction> path, int from, int to, Register register) {
			return unchanged(path, issueCycles(path), from, to, register, java.util.Set.of());
		}

		/** The same, with the path indexes in {@code idle} known not to run: their predicate is false on this path. */
		boolean unchanged(List<Instruction> path, int from, int to, Register register, java.util.Set<Integer> idle) {
			return unchanged(path, issueCycles(path), from, to, register, idle);
		}

		private boolean unchanged(List<Instruction> path, int[] cycles, int from, int to, Register register) {
			return unchanged(path, cycles, from, to, register, java.util.Set.of());
		}

		private boolean unchanged(List<Instruction> path, int[] cycles, int from, int to, Register register, java.util.Set<Integer> idle) {
			for (int k = 0; k < path.size(); k++) {
				if (k == from || idle.contains(k)) continue;
				Instruction insn = path.get(k);
				Register load = loadDestination(insn);
				boolean writes = load != null ? overlaps(load, register) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, register));
				long lands = cycles[k] + resultDelay(insn);
				if (writes && lands >= cycles[from] && lands < cycles[to]) return false;
			}
			return true;
		}

		/** What one model runs on one path: instructions and calls in order, then where control goes. */
		private record Run(List<String> trace, String exit, String unproven) {
			static Run unproven(String why) { return new Run(List.of(), null, why); }
		}

		/** The instructions a comparison covers, and what it knows about them. */
		private record Stretch(Address start, Address stop, List<Instruction> path, Map<Address, Integer> index,
				List<Integer> predicated, List<Address> returns) {}

		private static final int MAX_PATH_TRANSFERS = 12, MAX_ISSUED = 512;

		/**
		 * Null when native lifting runs exactly what the hardware runs through {@code outer}'s delay
		 * window and every window issued in it, on each consistent outcome of their predicates; otherwise
		 * what native lifting gets wrong there.
		 *
		 * Hardware: each execute packet issues in its cycle; a taken B, BNOP or CALLP lands six cycles
		 * after its packet, cutting idle cycles short, and execution goes on at its target while other
		 * transfers are still in flight (SPRUFE8B 3.5, 3.12 BNOP/NOP/CALLP, 4.2.6). Native: each listing
		 * instruction in address order, a laid window's slots before its branch, then the branch's lifted
		 * flow, overrides included, or its fall-through. In both, a call that lands with nothing else in
		 * flight runs its callee and resumes at its return point, and a walk ends when control leaves the
		 * compared stretch with nothing in flight. An instruction whose predicate is false on a path does
		 * nothing, so it is left out of both traces.
		 */
		String nativeMismatch(Instruction outer) {
			// Start where nothing is in flight; a jump into outer from elsewhere starts there too.
			Instruction first = settled(outer);
			String why = compared(first, outer, null, first, first.getMinAddress());
			// A function's entry is come in at too, with nothing of the code before it in flight (issue #154).
			// Another label is come in at by the jumps to it, each with what it leaves in flight and known.
			if (why == null && first != outer && entered(outer)) {
				if (jumpedInto(outer) && waysIn(outer, outer, null, first, outer.getMinAddress().getNewAddress(windowEnd(outer)))) return null;
				return compare(outer, outer, null);
			}
			return why;
		}

		/** The instructions physically before {@code insn} that issue in the cycles a transfer can stay in flight. */
		private List<Instruction> before(Instruction insn) {
			List<Instruction> prior = new ArrayList<>();
			Instruction at = insn;
			while (prior.size() < MAX_WINDOW) {
				Instruction previous = listing.getInstructionBefore(at.getMinAddress());
				if (previous == null || (!adjacent(previous, at) && !headerBetween(previous, at))) break;
				at = previous;
				// A fetch packet header decoded in the listing issues nothing: step over it, as next()
				// does, or it takes a cycle (SPRUFE8B 3.10.2).
				if (baseName(previous).equals("CPKT")) continue;
				// A latched call lands at an instruction the listing gives the call's flow (c6000.sinc Land
				// kind 2): the callee runs between it and its return point, so what was written before it
				// is not what the code after it reads (SPRAB89B 3.1.1, 3.2).
				if (!transfer(previous) && (previous.getFlowType().isCall() || landingsAt(previous.getMinAddress()).stream().anyMatch(l -> l.kind() == 2))) break;
				prior.add(0, previous);
				List<Instruction> path = new ArrayList<>(prior);
				path.add(insn);
				int[] issue = issueCycles(path);
				if (issue[path.size() - 1] - issue[0] > 1 + DELAY_CYCLES) break;
			}
			return prior;
		}

		private Stretch reachFor;
		private List<Instruction> reach = List.of();
		// ponytail: a fixed reach; follow B3 through the function's flow if a link is ever set farther back.
		private static final int LINK_REACH = 512;

		/**
		 * The instructions physically before {@code insn}, back to the last one that gives B3 a value
		 * without reading it; empty when none does before the code stops being straight-line: at an
		 * unpredicated transfer, a function's entry or a gap. What B3 held before that write does not
		 * matter, and a predicated one that may not run leaves it unknown to whoever applies it.
		 */
		List<Instruction> linkReach(Instruction insn) {
			Register b3 = program.getRegister("B3");
			List<Instruction> more = new ArrayList<>();
			Instruction at = insn;
			while (more.size() < LINK_REACH) {
				if (program.getFunctionManager().getFunctionAt(at.getMinAddress()) != null) break;
				Instruction previous = listing.getInstructionBefore(at.getMinAddress());
				if (previous == null || (!adjacent(previous, at) && !headerBetween(previous, at))) break;
				at = previous;
				// A fetch packet header issues nothing (SPRUFE8B 3.10.2), as in before().
				if (baseName(previous).equals("CPKT")) continue;
				if (transfer(previous) && predicate(previous) == null) break;
				more.add(0, previous);
				if (definesLink(previous, b3)) return more;
			}
			return List.of();
		}

		/**
		 * The instructions physically before {@code insn}, back to the last one that writes {@code register}, or to the
		 * jump or return that always goes before that: nothing falls in past its window, so there what the jumps to the
		 * code behind it bring counts (meetEntries). Empty at a function's entry or a gap.
		 */
		private List<Instruction> writeReach(Instruction insn, Register register) {
			List<Instruction> more = new ArrayList<>();
			Instruction at = insn;
			while (more.size() < LINK_REACH) {
				if (program.getFunctionManager().getFunctionAt(at.getMinAddress()) != null) break;
				Instruction previous = listing.getInstructionBefore(at.getMinAddress());
				if (previous == null || (!adjacent(previous, at) && !headerBetween(previous, at))) break;
				at = previous;
				if (baseName(previous).equals("CPKT")) continue;
				more.add(0, previous);
				if (transfer(previous) ? predicate(previous) == null : writes(previous, register)) return more;
			}
			return List.of();
		}

		/** {@code insn} gives B3 a value without reading it. */
		private boolean definesLink(Instruction insn, Register b3) {
			if (transfer(insn) || idle(insn)) return false;
			Register load = loadDestination(insn);
			if (!(load != null ? overlaps(load, b3) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3)))) return false;
			for (Object input : C6000PacketStagingAnalyzer.hardware(insn).getInputObjects()) if (input instanceof Register r && overlaps(r, b3)) return false;
			return true;
		}

		/** Only a fetch-packet header lies between {@code a} and {@code b}. */
		private boolean headerBetween(Instruction a, Instruction b) {
			long gap = a.getMaxAddress().getOffset() + 1;
			return (gap & 31) == 28 && headerAt(a, gap) && gap + 4 == b.getMinAddress().getOffset();
		}

		/**
		 * The first instruction of the execute packet after {@code insn}'s, over a fetch-packet header
		 * between them, listed as data or not; null when that does not decode.
		 */
		private Instruction packetAfter(Instruction insn) {
			Instruction end = insn;
			try {
				while (end != null && parallelWithNext(end)) end = next(end);
			}
			catch (MemoryAccessException e) {
				return null;
			}
			if (end == null) return null;
			long gap = end.getMaxAddress().getOffset() + 1;
			if ((gap & 31) == 28 && headerAt(end, gap)) {
				try {
					return decode(end.getMinAddress().getNewAddress(gap + 4));
				}
				catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
					return null;
				}
			}
			return next(end);
		}

		/** The earliest transfer physically before {@code transfer} that may still be in flight when it issues. */
		private Instruction settled(Instruction transfer) {
			Instruction start = transfer;
			for (int guard = 0; guard < 8; guard++) {
				// Only for the start this returns.
				behindCallp = false;
				List<Instruction> path = new ArrayList<>(before(start));
				int at = path.size();
				path.add(start);
				int[] issue = issueCycles(path);
				Instruction earliest = null;
				for (int j = 0; j < at && earliest == null; j++) {
					// In flight through its delay slots; in the cycle after them it has landed (issue #163).
					if (transfer(path.get(j)) && issue[j] + DELAY_CYCLES >= issue[at]) earliest = path.get(j);
					// A CALLP's packet idles for its whole window and its callee returns behind it by the calling
					// convention (SPRAB89B 3.1.1), so the packet after it is entered with nothing of it in flight
					// (SPRUFE8B 3.12 CALLP: an implied NOP 5 in E2-E6).
					else if (baseName(path.get(j)).startsWith("CALLP") && issue[j] + 1 + DELAY_CYCLES == issue[at]) behindCallp = true;
				}
				if (earliest == null) return start;
				start = earliest;
			}
			return start;
		}

		/**
		 * A lifting the window layer may apply instead of the listing's: {@code jump} continued to its
		 * fall-through, and {@code transfer}'s window cut after {@code cut} (issue #50).
		 */
		private record Proposal(Instruction jump, Instruction transfer, Address cut) {}

		/**
		 * Compare from {@code first}, where nothing is in flight, through {@code outer}'s windows, with
		 * the listing's lifting or, given a proposal, that one.
		 */
		private String compare(Instruction first, Instruction outer, Proposal proposal) {
			return compare(first, outer, proposal, null);
		}

		/**
		 * One latched branch: where it lands, as what (1 jump, 2 call, 3 return), its target unless that is
		 * in a register, and whether its latch is set on every path that reaches the landing.
		 */
		record Latch(Instruction branch, int slot, Instruction land, int kind, Address target, boolean sure) {}

		/** A lifting of a stretch by latched branches, planned or read back from the listing. */
		record Lifting(Instruction first, Address last, List<Latch> latches, Beside beside) {
			Lifting(Instruction first, Address last, List<Latch> latches) {
				this(first, last, latches, new Beside(Set.of(), Set.of()));
			}
		}

		/** Another stretch's latched branches a plan's runs go through with a latch of their own still set, and the latches of that stretch met there. */
		record Beside(Set<Address> branches, Set<Integer> slots) {}
		/** Set while planning: what the runs meet of it. */
		private Beside met;

		private static final String[] UNLIFTABLE = { "CALLP", "BDEC", "BPOS" };

		/**
		 * Latch every transfer from where nothing is in flight before {@code outer} to the end of the
		 * windows issued there: each lands behind the last instruction that issues, in address order,
		 * before its sixth cycle. That is the hardware's order whenever at most one of them is taken;
		 * {@link #liftMismatch} says whether it is on every path. Null when a transfer has no latched
		 * form or the stretch needs more latches or landings than there are.
		 */
		/** Why the last liftPlan gave no plan. */
		String liftRefusal;
		private static final String UNFOLLOWED = "a way into its stretch cannot be followed";
		/** The last liftPlan met a branch beyond its stretch that is not latched yet: another stretch's lifting may give it one. */
		boolean awaits;

		private Lifting refuse(String why) {
			liftRefusal = why;
			return null;
		}

		/**
		 * The last plan was made without the landings no run takes, after one with every landing failed; or
		 * such a landing falls inside a multicycle NOP, whose later writes code that comes in late would see.
		 */
		boolean narrowed;
		private boolean splits;
		/** Planning without the jumps' landings no run takes too. */
		private boolean dropJumps;
		/** The last plan ends before a CALLP. */
		boolean cutAtCallp;
		/** The last settled() found its start directly behind a CALLP. */
		private boolean behindCallp;

		/** Planning with the runs of every way into the stretch, not only from the code physically before it. */
		private boolean wide;
		/** The last plan runs what the hardware runs on every way into its stretch (waysIn). */
		private boolean everyWay;

		/**
		 * Planning with the ways the stretch is really come in by only (jumpedInto): a label is run for each jump to it, with what that jump
		 * leaves in flight and known, and not as if the code before it fell in with nothing in flight. Every one of them must be followed.
		 */
		private boolean realWays;

		/** Plan with runs of a nest the stretch has grown over from its own label too. */
		private boolean ownRuns;
		/** The last planning took a branch to another function for a jump, though no run landed it. */
		private boolean guessed;

		/** Planning with runs that go on into a nest another lifting has latched. */
		private boolean intoNext;

		/** Planning a stretch that ends where a jump has always left and nothing known goes to the code behind. */
		private boolean endEarly;

		Lifting liftPlan(Instruction outer) {
			awaits = false;
			Lifting plan = liftPlanAlone(outer);
			if (plan == null || !landsAbroad(plan, outer) || liftMismatch(plan, outer) != null) return plan;
			// It lands in code that is not the function's, perhaps of one that is not declared yet, whose C would then show the landing.
			// A plan that ends before that code is taken instead, where it holds as well.
			boolean wasNarrowed = narrowed, wasCut = cutAtCallp, wasEvery = everyWay;
			String refusal = liftRefusal;
			endEarly = true;
			try {
				Lifting early = liftPlanAlone(outer);
				if (early != null && !landsAbroad(early, outer) && liftMismatch(early, outer) == null) return early;
			}
			finally {
				endEarly = false;
			}
			narrowed = wasNarrowed;
			cutAtCallp = wasCut;
			everyWay = wasEvery;
			liftRefusal = refusal;
			return plan;
		}

		private Lifting liftPlanAlone(Instruction outer) {
			Lifting plan = liftPlanGuess(outer);
			if (plan != null && liftMismatch(plan, outer) == null) return plan;
			// Not by itself, or grown over the code behind it: then together with the nests it runs into.
			boolean wasNarrowed = narrowed, wasCut = cutAtCallp, wasEvery = everyWay;
			String refusal = liftRefusal;
			intoNext = true;
			try {
				Lifting both = liftPlanGuess(outer);
				if (both != null && liftMismatch(both, outer) == null) return both;
			}
			finally {
				intoNext = false;
			}
			narrowed = wasNarrowed;
			cutAtCallp = wasCut;
			everyWay = wasEvery;
			liftRefusal = refusal;
			return plan;
		}

		private Lifting liftPlanGuess(Instruction outer) {
			guessed = false;
			Lifting plan = liftPlanWays(outer);
			if (plan == null || !guessed) return plan;
			// Whether it is a call shows in a run that takes it: one of its nest from its label. Such runs may also
			// have a way in that is none, so they decide only where the plan they give holds.
			ownRuns = true;
			try {
				Lifting own = liftPlanWays(outer);
				if (own != null && everyWay && liftMismatch(own, outer) == null) return own;
			}
			finally {
				ownRuns = false;
			}
			return liftPlanWays(outer);
		}

		private Lifting liftPlanWays(Instruction outer) {
			Lifting plan = liftPlanFrom(outer);
			if (plan != null && everyWay) return plan;
			// It holds on the straight way in only: where a call returns, or a branch lands, may differ on another.
			// Planned with those ways, it is taken where it holds on all of them.
			boolean wasNarrowed = narrowed, wasCut = cutAtCallp;
			String refusal = liftRefusal;
			wide = true;
			try {
				Lifting all = liftPlanFrom(outer);
				if (all != null && everyWay && liftMismatch(all, outer) == null) return all;
				// Nor that: then without the runs of a label as if the code before it fell in with nothing in flight.
				realWays = true;
				all = liftPlanFrom(outer);
				if (all != null && everyWay && liftMismatch(all, outer) == null) return all;
			}
			finally {
				wide = false;
				realWays = false;
			}
			narrowed = wasNarrowed;
			cutAtCallp = wasCut;
			liftRefusal = refusal;
			return plan;
		}

		private Lifting liftPlanFrom(Instruction outer) {
			narrowed = false;
			Lifting full = liftPlan(outer, false);
			String why = full == null ? liftRefusal : liftMismatch(full, outer);
			narrowed = why == null && splits;
			if (why == null) return full;
			boolean fullWays = everyWay;
			narrowed = true;
			Lifting narrow = liftPlan(outer, true);
			if (narrow != null && liftMismatch(narrow, outer) == null) return narrow;
			// A jump's landing in address order can lie before the one the hardware makes, where an earlier jump
			// always goes: every run would then land it too early. Without it only where all ways in are followed.
			dropJumps = true;
			try {
				Lifting jumps = liftPlan(outer, true);
				if (jumps != null && everyWay && liftMismatch(jumps, outer) == null) return jumps;
			}
			finally {
				dropJumps = false;
			}
			narrowed = false;
			everyWay = fullWays;
			liftRefusal = full == null ? why : null;
			return full;
		}

		/**
		 * Where the last plan was refused for a branch issued just past the stretch, in the code that follows
		 * it, with a branch of the stretch still in flight: the end of that branch's window, else -1.
		 */
		private long growTo;
		/** How often a stretch grows over a chain of nested windows before the plan is refused. */
		static final int MAX_GROW = 8;
		/** How far past the stretch a branch may issue for the stretch to grow over it. */
		private static final int GROW_GAP = 0x40;

		/**
		 * The plan for the stretch, grown over a chain: code like {@code if (a) f(); if (b) g();} compiles to
		 * windows that each issue the next one's branch while one of their own is in flight, so no stretch up to
		 * the end of the first windows closes. It grows to the end of the window that blocked it and is planned
		 * again; {@link #liftMismatch} checks the larger plan like any other.
		 */
		private Lifting liftPlan(Instruction outer, boolean drop) {
			long grow = -1;
			for (int round = 0;; round++) {
				growTo = -1;
				Lifting plan = liftPlan(outer, drop, grow);
				// Grown over a chain, a plan may follow a jump into another function and land there, where
				// that function's own decompilation would then see the landing: such a plan is not taken.
				if (plan != null && grow >= 0 && landsAbroad(plan, outer))
					return refuse("the stretch grown over a chain lands in another function");
				if (plan != null || growTo <= grow || round >= MAX_GROW) return plan;
				grow = growTo;
			}
		}

		/**
		 * {@code at}, behind {@code stretch}, is the entry of another function than {@code first}'s, or with {@link #endEarly} code nothing known goes
		 * to, and a jump or return that always goes has landed by then.
		 */
		private boolean entersAbroad(List<Instruction> stretch, Instruction at, Instruction first) {
			var functions = program.getFunctionManager();
			Function other = functions.getFunctionAt(at.getMinAddress());
			if (other != null && other.equals(functions.getFunctionContaining(first.getMinAddress()))) return false;
			if (other == null && (!endEarly || goneTo(at, stretch))) return false;
			List<Instruction> timed = new ArrayList<>(stretch);
			timed.add(at);
			int[] issue = issueCycles(timed);
			for (int i = 0; i < stretch.size(); i++) {
				Instruction branch = stretch.get(i);
				// Without a function there, only a jump to the function's own code is sure to be no call, which would come back.
				if (transfer(branch) && predicate(branch) == null && !C6000PacketStagingAnalyzer.flow(branch).isCall() &&
					(other != null || Boolean.TRUE.equals(localTarget(branch))) &&
					issue[i] + 1 + DELAY_CYCLES <= issue[stretch.size()]) return true;
			}
			return false;
		}

		/** Something goes to {@code at} other than by running into it: a flow of the listing, a call coming back, an address held as data, or a branch of {@code stretch}. */
		private boolean goneTo(Instruction at, List<Instruction> stretch) {
			if (externalEntry(at) || calledBack(at)) return true;
			for (Reference ref : program.getReferenceManager().getReferencesTo(at.getMinAddress()))
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return true;
			for (Instruction branch : stretch)
				if (transfer(branch)) for (Address to : C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows()) if (to.equals(at.getMinAddress())) return true;
			return false;
		}

		/** The code behind {@code land} is not its function's: another's, or not decoded, so nothing known goes there. */
		private boolean beforeOther(Instruction land) {
			Address after = land.getMaxAddress().next();
			var functions = program.getFunctionManager();
			Function own = functions.getFunctionContaining(land.getMinAddress());
			Instruction behind = after == null ? null : listing.getInstructionAt(after);
			if (behind != null && baseName(behind).equals("CPKT")) behind = listing.getInstructionAfter(after);
			if (behind == null) return after != null && program.getMemory().contains(after);
			// (The landing itself may be in no body yet, when its nest is lifted for the first time.)
			Function there = functions.getFunctionContaining(behind.getMinAddress());
			return there == null ? own != null : !there.equals(own);
		}

		/** Does a latch of {@code plan} land outside the function that holds {@code outer}? */
		private boolean landsAbroad(Lifting plan, Instruction outer) {
			Function home = program.getFunctionManager().getFunctionContaining(outer.getMinAddress());
			for (Latch latch : plan.latches()) {
				if (latch.land() == null) continue;
				Function at = program.getFunctionManager().getFunctionContaining(latch.land().getMinAddress());
				if (home == null || !home.equals(at)) return true;
			}
			return false;
		}

		private Lifting liftPlan(Instruction outer, boolean drop, long grow) {
			liftRefusal = null;
			splits = false;
			behindCallp = false;
			cutAtCallp = false;
			Instruction first = settled(outer);
			boolean afterCallp = behindCallp;
			List<Instruction> stretch = new ArrayList<>();
			long end = Math.max(Math.max(windowEnd(first), windowEnd(outer)), grow);
			if (windowEnd(first) < 0 || windowEnd(outer) < 0) return refuse("a delay window there does not decode");
			Instruction current = first;
			// Where the runs from the start end: what the stretch has grown over behind it has none of them.
			long own = Math.max(windowEnd(first), windowEnd(outer));
			boolean cut = false;
			while (current != null && current.getMinAddress().getOffset() < end) {
				if (stretch.size() > 4 * MAX_WINDOW) return refuse("the nested windows are too long");
				// A CALLP has no latched form: the stretch ends before it. What is planned is compared with the
				// hardware's run of every path below, the CALLP's among them (SPRUFE8B 3.12 CALLP, 4.2.6).
				if (!stretch.isEmpty() && baseName(current).startsWith("CALLP")) {
					cut = cutAtCallp = true;
					break;
				}
				// Nor does it run on into another function where control has always left before: nothing in flight here
				// lands there, and a landing in it would be part of that function's own code.
				if (!stretch.isEmpty() && entersAbroad(stretch, current, first)) {
					cut = true;
					break;
				}
				stretch.add(current);
				if (transfer(current)) {
					long e = windowEnd(current);
					if (e < 0) return refuse("a delay window there does not decode");
					if (current.getMinAddress().getOffset() < own) own = Math.max(own, e);
					end = Math.max(end, e);
				}
				current = next(current);
			}
			if (current == null || stretch.isEmpty()) return refuse("the code after the windows does not decode");
			List<Instruction> timed = new ArrayList<>(stretch);
			timed.add(current);
			int[] issue = issueCycles(timed);
			// Where an earlier branch is taken too, a later one lands in the code that one went to: the
			// hardware's own run of every outcome says behind which instruction.
			Map<Address, Map<Address, Instruction>> sites;
			String why;
			Map<Address, Set<Boolean>> calls;
			Map<Address, Instruction> past;
			Map<Address, Set<Address>> backs;
			Map<String, Set<Address>> backsAt;
			landedBack = new HashMap<>();
			landedBackAt = new HashMap<>();
			landedBehind = new HashMap<>();
			landedAsCall = new HashMap<>();
			issuedBeyond = new LinkedHashMap<>();
			// A transfer of the stretch that no run from its start issues is reached some other way,
			// by a jump to it or past a return: the stretch is run from there too, or nothing would
			// say how that transfer lands.
			List<Instruction[]> entries = new ArrayList<>();
			issuedAny = new HashSet<>();
			try {
				Address stop = stretch.get(stretch.size() - 1).getMinAddress();
				why = realWays && onlyJumpedInto(first) ? null : compare(first, outer, null, null);
				if (wide && why == null && !waysIn(first, outer, null, first, stop) && realWays) why = UNFOLLOWED;
				for (int i = 0; why == null && i < stretch.size(); i++) {
					// The first instruction no run has issued, with a transfer still to come; and a
					// label a jump comes in at, which is entered without what was in flight before it.
					// A jump from inside the stretch is one of its own branches landing, which the runs have.
					// A function's entry is one too, where its callers come in.
					boolean label = i > 0 && externalEntry(stretch.get(i));
					if (i > 0) for (Reference ref : program.getReferenceManager().getReferencesTo(stretch.get(i).getMinAddress()))
						label |= ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough() &&
							(ref.getFromAddress().compareTo(first.getMinAddress()) < 0 || ref.getFromAddress().compareTo(stretch.get(stretch.size() - 1).getMaxAddress()) > 0);
					// A call's return point is come back to from the callee, with what it returns.
					// Not where only a call of the stretch itself does: where that comes back, its link says in the runs from the start.
					if (i > 0) label |= calledBack(stretch.get(i)) && !(realWays && calledBackFrom(stretch.get(i), first.getMinAddress(), stop));
					// Behind the end of the start's runs, a jump of the stretch itself comes in too, once nothing else is in flight.
					boolean grown = ownRuns && i > 0 && stretch.get(i).getMinAddress().getOffset() >= own && jumpedInto(stretch.get(i));
					label |= grown;
					if (issuedAny.contains(stretch.get(i).getMinAddress()) && !label) continue;
					Instruction through = null;
					for (int j = i; through == null && j < stretch.size(); j++) if (transfer(stretch.get(j))) through = stretch.get(j);
					if (through == null) break;
					entries.add(new Instruction[] { stretch.get(i), through, grown ? stretch.get(i) : first });
					why = realWays && jumpedInto(stretch.get(i)) ? null : compare(stretch.get(i), through, null, null);
					if (wide && why == null && !waysIn(stretch.get(i), through, null, grown ? stretch.get(i) : first, stop) && realWays) why = UNFOLLOWED;
					// Whatever that run did not reach either is not reached from here.
					issuedAny.add(stretch.get(i).getMinAddress());
				}
			}
			finally {
				sites = landedBehind;
				calls = landedAsCall;
				past = issuedBeyond;
				backs = landedBack;
				backsAt = landedBackAt;
				landedBack = null;
				landedBackAt = null;
				landedBehind = null;
				landedAsCall = null;
				issuedBeyond = null;
				issuedAny = null;
			}
			if (why != null) return refuse(why);
			List<Latch> latches = new ArrayList<>();
			Map<Address, Integer> landings = new HashMap<>();
			int[] busy = new int[8];
			java.util.Arrays.fill(busy, -1);
			for (int i = 0; i < stretch.size(); i++) {
				Instruction branch = stretch.get(i);
				if (!transfer(branch)) continue;
				String op = baseName(branch);
				for (String form : UNLIFTABLE) if (op.startsWith(form)) return refuse(branch + " at " + branch.getMinAddress() + " has no latched form");
				if (untimed(program, branch)) return refuse("its timing is outside the cycle model");
				int land = -1;
				for (int j = i; j < stretch.size() && issue[j] < issue[i] + 1 + DELAY_CYCLES; j++) land = j;
				Map<Address, Instruction> lands = sites.getOrDefault(branch.getMinAddress(), Map.of());
				// Before a CALLP, a branch that lands only in code an earlier one went to has no place here: no run
				// lands it in the stretch, and one entered late with it in flight would reach the CALLP with a branch
				// still pending, which "should not" occur (SPRUFE8B 3.12 CALLP). Its landing is dropped, jump or return.
				boolean noPlace = cut && land >= 0 && issue[land + 1] < issue[i] + 1 + DELAY_CYCLES && !lands.isEmpty();
				if (!noPlace && (land < 0 || issue[land + 1] < issue[i] + 1 + DELAY_CYCLES)) return refuse("a branch lands past the end of the stretch");
				Instruction behind = stretch.get(land);
				var flow = C6000PacketStagingAnalyzer.flow(branch);
				boolean register = branch.getRegister(0) != null;
				Address target = register || C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows().length != 1 ? null : C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows()[0];
				if (!register && target == null) return refuse("a branch has no single target");
				Set<Boolean> called = calls.getOrDefault(branch.getMinAddress(), Set.of());
				if (called.size() > 1) return refuse(branch + " at " + branch.getMinAddress() + " lands as a call on some paths only");
				// A B through B3 returns wherever it issues, as C6000ReturnAnalyzer classifies one outside a window (SPRUFE8B 3.5, 4.2.6).
				// What every run lands as no call is none, whatever the listing has.
				boolean noCall = called.size() == 1 && called.contains(false);
				boolean ret = register && (flow.isTerminal() || noCall && "B3".equals(branch.getDefaultOperandRepresentation(0)) || "B3".equals(branch.getDefaultOperandRepresentation(0)) &&
					(branch.getFlowOverride() == FlowOverride.NONE || branch.getFlowOverride() == FlowOverride.RETURN));
				int kind = flow.isCall() && !noCall || called.contains(true) ? 2 : ret ? 3 : 1;
				guessed |= kind == 1 && called.isEmpty() && target != null && Boolean.FALSE.equals(localTarget(branch));
				// A call that lands, on every run, only in code an earlier branch went to has no landing here:
				// its link is written there, so here it would come back to the wrong place, and until the
				// decompiler finds that its latch is never set it drops the value returned behind it.
				// A jump or return keeps its landing: code entered later may need it; but not one with no place
				// before a CALLP (noPlace above).
				// Where a link is written between the earliest transfer still in flight and here, this landing
				// may be the call for code that comes in behind that transfer: it stays.
				int from = i;
				for (int j = i - 1; j >= 0; j--) if (transfer(stretch.get(j)) && issue[j] + 1 + DELAY_CYCLES > issue[i]) from = j;
				boolean linked = false;
				for (int j = from; j <= land; j++)
					linked |= !transfer(stretch.get(j)) && loadDestination(stretch.get(j)) == null && definesLink(stretch.get(j), program.getRegister("B3"));
				boolean elsewhere = noPlace || drop && (kind == 2 && !linked || kind == 1 && dropJumps) && !lands.isEmpty() && !lands.containsKey(behind.getMinAddress());
				if (!elsewhere && landings.merge(behind.getMinAddress(), 1, Integer::sum) > 2) return refuse("more than two branches land behind one instruction");
				// A latch is free again once the branch that used it has landed behind an earlier instruction.
				int slot = -1;
				for (int k = 0; k < busy.length && slot < 0; k++) if (busy[k] < i) slot = k;
				if (slot < 0) return refuse("more than eight branches are in flight at once");
				// Held until its last landing on any path: on one where an earlier jump is taken it
				// lands behind the instruction the hardware lands it behind, which may be later, and
				// a landing outside the stretch holds the latch to its end (issue #124).
				int until = land;
				for (Instruction site : sites.getOrDefault(branch.getMinAddress(), Map.of()).values()) {
					int j = 0;
					while (j < stretch.size() && !stretch.get(j).getMinAddress().equals(site.getMinAddress())) j++;
					until = Math.max(until, j);
				}
				busy[slot] = until;
				latches.add(new Latch(branch, slot, elsewhere ? null : behind, kind, target, false));
			}
			if (latches.isEmpty()) return refuse("no branch to latch");
			Address last = stretch.get(stretch.size() - 1).getMaxAddress();
			// A branch the hardware issues in the code a jump went to, while a branch of the stretch is
			// still in flight, is nested with it just the same: it is latched too (issue #123).
			// One another stretch has latched already stays that stretch's: the runs below follow both liftings together.
			Set<Address> given = new HashSet<>();
			for (Instruction beyond : past.values()) {
				Instruction listed = listing.getInstructionAt(beyond.getMinAddress());
				if (intoNext && listed != null && C6000PacketStagingAnalyzer.inert(listed) && latches.stream().noneMatch(l -> l.branch().getMinAddress().equals(listed.getMinAddress()))) {
					given.add(listed.getMinAddress());
					continue;
				}
				if (listed == null || !latchBeyond(listed, latches, landings)) {
					long gap = beyond.getMinAddress().getOffset() - last.getOffset();
					if (listed != null && gap > 0 && gap <= GROW_GAP && windowEnd(listed) > 0)
						growTo = windowEnd(listed);
					awaits = true;
					return refuse(beyond + " at " + beyond.getMinAddress() + " issues outside the stretch with a branch still in flight, and cannot be latched with it");
				}
			}
			for (Latch latch : List.copyOf(latches)) {
				for (Instruction site : sites.getOrDefault(latch.branch().getMinAddress(), Map.of()).values()) {
					Address at = site.getMinAddress();
					if (latch.land() != null && at.equals(latch.land().getMinAddress())) continue;
					if (landings.merge(at, 1, Integer::sum) > 2) return refuse("more than two branches land behind one instruction");
					if (at.compareTo(first.getMinAddress()) < 0 || at.compareTo(last) > 0) {
						// ponytail: one stretch's landings per instruction outside it; merge them when two stretches' targets meet
						Instruction listed = listing.getInstructionAt(at);
						// A native delay slot holds no flow of its own.
						// Landings another stretch put there stay beside this one's, two at most (issue #140, outside
						// the stretch): a loop's latched call may land where a call before the loop lands too.
						// Only on a plain instruction, and only landings of the same kind: a latched branch's own
						// ending, or a return or call beside a jump, leaves the instruction's flow invalid.
						// The plan's own, from an earlier lifting of its branches, are replaced and do not count.
						List<Landing> others = otherLandings(at, latches, sites);
						if (listed == null || !others.isEmpty() &&
							(C6000PacketStagingAnalyzer.inert(listed) && (!intoNext || latch.kind() != 1 || latch.target() == null || others.stream().anyMatch(h -> h.target() == null)) || others.stream().anyMatch(h -> h.kind() != latch.kind()) ||
								others.size() + landings.get(at) > 2) ||
							listed.isInDelaySlot() && !latchOwner(listed, latches, landings))
							return refuse("a branch lands behind " + at + ", which cannot carry it");
						// Inside another latched stretch only where that stretch already lands there: the
						// instruction is set up as a landing, and the lifting keeps its landings beside these. Or, planned with
						// that stretch (intoNext), anywhere: the landing keeps off the latches of the branches before it, which
						// may be set where that stretch comes by.
						for (Instruction prior : before(listed)) {
							// A branch of this plan, from an earlier lifting of a part of it, is not another stretch.
							if (!C6000PacketStagingAnalyzer.inert(prior) || latches.stream().anyMatch(l -> l.branch().getMinAddress().equals(prior.getMinAddress()))) continue;
							if (intoNext) given.add(prior.getMinAddress());
							else if (others.isEmpty()) return refuse("a branch lands behind " + at + ", inside another latched stretch");
						}
					}
					latches.add(new Latch(latch.branch(), latch.slot(), site, latch.kind(), latch.target(), false));
				}
			}
			// Two landings behind one instruction fire in the order their branches issued, which is the
			// order they land in: the stretch's branches in address order, then those issued beyond it.
			Map<Address, Integer> rank = new HashMap<>();
			for (Latch latch : latches) rank.putIfAbsent(latch.branch().getMinAddress(), rank.size());
			latches.removeIf(latch -> latch.land() == null);
			latches.sort(java.util.Comparator.comparingInt(l -> rank.get(l.branch().getMinAddress())));
			// A landing whose latch is set whenever its instruction is reached needs no test, and then
			// has no fall-through: the plan's own run of every outcome says which, unless something
			// outside it also reaches the code it runs.
			Lifting plan = new Lifting(first, last, latches);
			boolean idle = false, split = false;
			for (Latch latch : latches) {
				int at = stretch.indexOf(latch.branch()), to = stretch.indexOf(latch.land());
				split |= at >= 0 && to >= at && issue[to + 1] > issue[at] + 1 + DELAY_CYCLES &&
					!sites.getOrDefault(latch.branch().getMinAddress(), Map.of()).containsKey(latch.land().getMinAddress());
			}
			Map<String, boolean[]> uses = null;
			Map<String, boolean[]> real = null;
			Set<String> bare = Set.of();
			Map<String, Set<Address>> paths = null;
			Map<String, Set<Address>> starts = null;
			Set<Address> walked = null;
			everyWay = true;
			// As planned; and if that does not run what the hardware runs, with each call sent on to
			// where it returns when that is not the next instruction (issues #105, #66).
			for (int attempt = 0; attempt < 3; attempt++) {
				List<Latch> tried = attempt == 0 ? latches : withReturns(latches, backs, backsAt, attempt == 1 ? null : sites);
				if (tried == null) continue;
				Lifting candidate = new Lifting(first, last, tried);
				landingUse = new HashMap<>();
				landingReal = new HashMap<>();
				landingBare = new HashSet<>();
				landingWalk = new HashSet<>();
				landingPath = new HashMap<>();
				landingStart = new HashMap<>();
				met = new Beside(new HashSet<>(), new HashSet<>());
				for (Address at : given) {
					met.branches().add(at);
					met.slots().add(field(listing.getInstructionAt(at), "c_latch_t"));
				}
				Address stop = stretch.get(stretch.size() - 1).getMinAddress();
				try {
					supposed = onlyJumpedInto(first);
					why = compared(first, outer, candidate, first, stop);
					supposed = false;
					for (int i = 0; why == null && i < entries.size(); i++) {
						supposed = jumpedInto(entries.get(i)[0]);
						why = compared(entries.get(i)[0], entries.get(i)[1], candidate, entries.get(i)[2], stop);
						supposed = false;
					}
					everyWay = why == null && waysIn(first, outer, candidate, first, stop);
					for (int i = 0; why == null && i < entries.size(); i++) everyWay &= waysIn(entries.get(i)[0], entries.get(i)[1], candidate, entries.get(i)[2], stop);
					if (wide && why == null && !everyWay) why = "it does not run as the hardware does on every way into its stretch";
				}
				finally {
					supposed = false;
					uses = landingUse;
					real = landingReal;
					bare = landingBare;
					walked = landingWalk;
					paths = landingPath;
					starts = landingStart;
					landingUse = null;
					landingReal = null;
					landingBare = null;
					landingWalk = null;
					landingPath = null;
					landingStart = null;
				}
				if (why == null) {
					latches = tried;
					plan = new Lifting(first, last, tried, met);
					idle = attempt == 2;
					splits = idle && split;
					break;
				}
			}
			Beside beside = met;
			met = null;
			if (why != null) return plan;
			List<Latch> sure = new ArrayList<>();
			// Where control always leaves: a jump or return landing that every run passes with its latch set.
			// A window native disassembly left undecoded is decoded by the plan: its instructions there are
			// the plan's own, not undecoded code something could come into (entered).
			Map<Address, Instruction> decoded = new HashMap<>();
			for (Instruction insn : stretch) decoded.put(insn.getMinAddress(), insn);
			Set<Address> exits = new HashSet<>();
			for (Latch latch : latches) {
				boolean[] use = uses.get(latch.land().getMinAddress() + "/" + latch.slot());
				// Outside the stretch a run ends once nothing is in flight, so a landing there is not seen passed.
				Address at = latch.land().getMinAddress();
				boolean inside = at.compareTo(first.getMinAddress()) >= 0 && at.compareTo(last) <= 0;
				// In a plan around a CALLP, or not with every landing as it is, only a return is taken to land
				// on every run: code nothing names may come in without the latch, and a return's p-code tests
				// it all the same (c6000.sinc Land).
				boolean always = everyWay && latch.kind() != 4 && (!drop && !idle && !cutAtCallp && !afterCallp || latch.kind() == 3) && inside && use != null && use[0] && !use[1];
				// A jump right before another function, or before code nothing known goes to, leaves on every run in any plan: code
				// that came in without the latch would have to run on into that, which nothing does. Only runs that pass the landing
				// count, on the ways the stretch is really come in by: whether other code comes in between the branch and the
				// landing is asked below (entered).
				boolean[] came = real.get(at + "/" + latch.slot());
				always |= everyWay && latch.kind() == 1 && inside && came != null && came[0] &&
					!bare.contains(at + "/" + latch.slot()) && beforeOther(latch.land()) &&
					theirLandings(at, plan).stream().noneMatch(Landing::goesLast);
				sure.add(new Latch(latch.branch(), latch.slot(), latch.land(), latch.kind(), latch.target(), always));
				if (always && (latch.kind() == 1 || latch.kind() == 3)) exits.add(at);
			}
			Set<Address> followed = new HashSet<>();
			for (Instruction[] entry : entries) followed.add(entry[0].getMinAddress());
			if (!entered(walked, Set.of(first.getMinAddress()), latches, exits, decoded, Set.of())) return new Lifting(first, last, dropDead(returnsTogether(sure, stretch, latches, exits, uses, paths), first, uses, everyWay ? real : Map.of()), beside);
			// Something outside reaches code the plan runs. A latch is still set at its landing
			// whenever that is reached, if no such way in lies between its branch and the landing
			// on any run: whatever comes in elsewhere has passed the branch too, or never gets there.
			for (boolean changed = true; changed;) {
				changed = false;
				exits.clear();
				for (Latch latch : sure) if (latch.sure() && (latch.kind() == 1 || latch.kind() == 3)) exits.add(latch.land().getMinAddress());
				for (int i = 0; i < sure.size(); i++) {
					Latch latch = sure.get(i);
					if (!latch.sure()) continue;
					String key = latch.land().getMinAddress() + "/" + latch.slot();
					Set<Address> path = paths.get(key);
					if (path != null) {
						// The runs begin at this branch, or at one issued before it whose window was
						// still open: a way in after that one skips it, and its landing with it. The starts
						// are gathered over every run, the ones from a label too: a run's start is skipped
						// here even where, in another run, a branch was in flight at it. That run, entered
						// at the label, then does not set the latch, and marks the landing conditional itself.
						Set<Address> begin = starts.getOrDefault(key, Set.of(latch.branch().getMinAddress()));
						Set<Address> run = new HashSet<>(path);
						run.add(latch.branch().getMinAddress());
						run.addAll(begin);
						if (!entered(run, begin, latches, exits, decoded, Set.of())) continue;
						// Right before another function: a label whose every way in was run is no way past the latch either. One that did
						// not set it left by a latch of another stretch that lands there first, or the run had passed it clear (bare).
						if (everyWay && latch.kind() == 1 && !bare.contains(key) && beforeOther(latch.land()) &&
							!entered(run, begin, latches, exits, decoded, followed)) continue;
					}
					sure.set(i, new Latch(latch.branch(), latch.slot(), latch.land(), latch.kind(), latch.target(), false));
					changed = true;
				}
			}
			return new Lifting(first, last, dropDead(returnsTogether(sure, stretch, latches, exits, uses, paths), first, uses, everyWay ? real : Map.of()), beside);
		}

		/**
		 * A return landing whose latch no run has set there lands nothing: its branch is not taken on any way
		 * that reaches it (SPRUFE8B 3.6, the predicate is tested in E1; 3.4). Dropped, so the instruction
		 * keeps its fall-through and the C has no dead return or jump there. Only where every run that
		 * issues the branch is run here: nothing between the stretch's start and the branch is reached
		 * from outside, and the landing was passed at least once.
		 */
		private List<Latch> dropDead(List<Latch> plan, Instruction first, Map<String, boolean[]> uses, Map<String, boolean[]> real) {
			List<Latch> out = new ArrayList<>();
			for (Latch latch : plan) {
				boolean[] use = uses.get(latch.land().getMinAddress() + "/" + latch.slot());
				// Returns only. A call's landing sets what its return point reads (C6000_LANDED, c6000.sinc
				// Land), so it stays. A jump's dead landing is kept too: dropping one (nested-window kprefar,
				// a jump's address-order landing inside its own target) loses the return at the target's
				// end, through link tracking not yet understood (open).
				boolean jumpOrReturn = latch.kind() == 3;
				boolean returnPoint = plan.stream().anyMatch(l -> l.kind() == 4 && l.land().getMinAddress().equals(latch.land().getMinAddress()));
				boolean dead = jumpOrReturn && !returnPoint && use != null && !use[0] && use[1] && !latch.sure() && !enteredBefore(first, latch.branch(), plan);
				// A landing no run of the plan reaches at all, while its branch lands elsewhere on every run: an
				// earlier unconditional branch always leaves before it (SPRUFE8B 4.2.6, a taken branch's target
				// is fetched after its delay slots, so the address-order site is not run with its latch set).
				// Dropped only where it would sit beside a landing of another kind, which leaves the
				// instruction's flow invalid (a loop's latched call whose address-order site is another
				// stretch's return landing). Elsewhere it stays: dropping such landings everywhere changed
				// the decompiler's view of registers on ways that do pass the instruction (image, bU57).
				boolean elsewhere = plan.stream().anyMatch(l -> l != latch && l.branch().equals(latch.branch()) && l.slot() == latch.slot());
				boolean unreached = latch.kind() != 4 && !returnPoint && use == null && elsewhere && mixedKinds(latch, plan) &&
					!enteredBefore(first, latch.branch(), plan);
				// A call passed on every way in, and set on none: the branches in flight there test one register, and
				// where this one goes an earlier one has left. It lands elsewhere, where that one went. Its return
				// point goes with it, or the C would have a loop and a call that never run (SPRUFE8B 3.6).
				boolean[] seen = real.get(latch.land().getMinAddress() + "/" + latch.slot());
				boolean never = (latch.kind() == 2 || latch.kind() == 4) && seen != null && !seen[0] && seen[1] && !latch.sure() &&
					plan.stream().anyMatch(l -> l.kind() == 2 && l.branch().equals(latch.branch()) && !l.land().equals(latch.land()));
				if (!dead && !unreached && !never) out.add(latch);
			}
			return out.size() == plan.size() || out.isEmpty() ? plan : out;
		}

		/**
		 * Another landing of a different kind is at {@code latch}'s landing: the plan's own, or one another
		 * lifting left there (not one of the plan's branches' own earlier landings, which it replaces).
		 */
		private boolean mixedKinds(Latch latch, List<Latch> plan) {
			Address at = latch.land().getMinAddress();
			for (Latch other : plan)
				if (other != latch && other.kind() != 4 && other.kind() != latch.kind() && other.land().getMinAddress().equals(at)) return true;
			for (Landing held : landingsAt(at)) {
				if (held.kind() == 4 || held.kind() == latch.kind()) continue;
				// Slots are reused across stretches: the plan's own earlier landing has its branch's slot and target.
				boolean own = false;
				for (Latch l : plan) {
					Instruction listed = listing.getInstructionAt(l.branch().getMinAddress());
					own |= listed != null && C6000PacketStagingAnalyzer.inert(listed) && field(listed, "c_latch_t") == held.slot() &&
						java.util.Objects.equals(l.target(), held.target());
				}
				if (!own) return true;
			}
			return false;
		}

		/** Something outside the plan reaches an instruction after first, up to and including branch. */
		private boolean enteredBefore(Instruction first, Instruction branch, List<Latch> plan) {
			Set<Address> own = new HashSet<>();
			for (Latch latch : plan) { own.add(latch.branch().getMinAddress()); own.add(latch.land().getMinAddress()); }
			for (Instruction insn = next(first); insn != null && insn.getMinAddress().compareTo(branch.getMinAddress()) <= 0; insn = next(insn)) {
				if (externalEntry(insn)) return true;
				for (Reference ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress()))
					if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough() && !own.contains(ref.getFromAddress())) return true;
			}
			return false;
		}

		/**
		 * Two or more returns latched to land behind one instruction, where every run that passes it has
		 * at least one of them set, though none on every run: the hardware returns there on every path
		 * (SPRUFE8B 3.4: a branch takes effect after its fifth delay slot, whichever issued it). Each is
		 * marked sure, so the instruction has no fall-through; the first built returns. Unlike a single
		 * latch's landing, this one may lie past the stretch: a run that reaches it there with nothing in
		 * flight is recorded as none set (latched). Only where no way into their paths escapes the runs:
		 * a jump in at or before the stretch's last transfer is run from there (liftPlan's entries), any
		 * other must not exist.
		 */
		private List<Latch> returnsTogether(List<Latch> sure, List<Instruction> stretch, List<Latch> latches, Set<Address> exits,
				Map<String, boolean[]> uses, Map<String, Set<Address>> paths) {
			Map<Address, List<Integer>> byLand = new LinkedHashMap<>();
			for (int i = 0; i < sure.size(); i++) if (sure.get(i).kind() == 3) byLand.computeIfAbsent(sure.get(i).land().getMinAddress(), k -> new ArrayList<>()).add(i);
			Address lastTransfer = null;
			for (Instruction insn : stretch) if (transfer(insn)) lastTransfer = insn.getMinAddress();
			Set<Address> own = new HashSet<>();
			for (Latch latch : latches) { own.add(latch.branch().getMinAddress()); own.add(latch.land().getMinAddress()); }
			List<Latch> out = new ArrayList<>(sure);
			for (var e : byLand.entrySet()) {
				List<Integer> group = e.getValue();
				if (group.size() < 2 || group.stream().anyMatch(i -> sure.get(i).sure())) continue;
				boolean[] use = uses.get(e.getKey() + "/return");
				if (use == null || !use[0] || use[1]) continue;
				Address at = e.getKey();
				// The group's paths together: a run may fall onto the landing from where another of its
				// returns is in flight, so only ways into all of them from outside count.
				Set<Address> union = new HashSet<>();
				boolean escapes = false;
				for (int i : group) {
					Set<Address> path = paths.get(at + "/" + sure.get(i).slot());
					// A return issued past the stretch, on a way in no run takes (a label after its last
					// transfer): unpredicated, so every run that issues it has its latch set; it lands in its
					// own window, so a run falls onto the landing only through it. What is checked then is
					// that nothing else comes into that window or onto the landing.
					if (path == null) path = ownWindow(sure.get(i));
					if (path == null) { escapes = true; break; }
					union.addAll(path);
				}
				for (Address a : escapes ? Set.<Address>of() : union) {
					if (lastTransfer != null && a.compareTo(lastTransfer) <= 0 && a.compareTo(stretch.get(0).getMinAddress()) >= 0) continue;
					// The runs decode the hardware's instructions; the listing may lay another one over this
					// address (a native delay slot). Then only its own ways in count, not falling in.
					Instruction insn = listing.getInstructionAt(a);
					if (insn != null ? externalEntry(insn) :
						program.getSymbolTable().isExternalEntryPoint(a) || program.getFunctionManager().getFunctionAt(a) != null) { escapes = true; break; }
					for (Reference ref : program.getReferenceManager().getReferencesTo(a))
						if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough() && !own.contains(ref.getFromAddress())) escapes = true;
					Instruction prior = insn == null ? null : listing.getInstructionBefore(a);
					// A header decoded in a laid delay window ("_CPKT") issues nothing: the run falls in from before it, as next() steps.
					while (prior != null && baseName(prior).equals("CPKT")) prior = listing.getInstructionBefore(prior.getMinAddress());
					if (prior != null && !union.contains(prior.getMinAddress()) && !own.contains(prior.getMinAddress()) &&
						(adjacent(prior, insn) || headerBetween(prior, insn)) && !exits.contains(prior.getMinAddress())) escapes = true;
					if (escapes) break;
				}
				if (escapes) continue;
				for (int i : group) {
					Latch latch = sure.get(i);
					out.set(i, new Latch(latch.branch(), latch.slot(), latch.land(), latch.kind(), latch.target(), true));
				}
			}
			return out;
		}

		/**
		 * The addresses after an unpredicated latched branch up to its landing, when they follow it in
		 * address order with no transfer among them: the run from the branch to where it lands. Null
		 * otherwise.
		 */
		private Set<Address> ownWindow(Latch latch) {
			if (predicate(latch.branch()) != null) return null;
			Set<Address> window = new HashSet<>();
			Instruction insn = latch.branch();
			for (int n = 0; n <= MAX_WINDOW; n++) {
				insn = next(insn);
				if (insn == null || transfer(insn)) return null;
				window.add(insn.getMinAddress());
				if (insn.getMinAddress().equals(latch.land().getMinAddress())) return window;
			}
			return null;
		}

		/**
		 * The landings at {@code at} but those there for a branch of the plan that an earlier lifting latched, where the plan
		 * lands it again: it replaces them (issue #139), whatever the branch landed as then.
		 */
		private List<Landing> otherLandings(Address at, List<Latch> latches, Map<Address, Map<Address, Instruction>> sites) {
			List<Landing> others = new ArrayList<>();
			for (Landing held : landingsAt(at)) {
				boolean own = false;
				for (Latch latch : latches) {
					Instruction listed = listing.getInstructionAt(latch.branch().getMinAddress());
					own |= listed != null && C6000PacketStagingAnalyzer.inert(listed) && field(listed, "c_latch_t") == held.slot() &&
						java.util.Objects.equals(latch.target(), held.target()) &&
						sites.getOrDefault(latch.branch().getMinAddress(), Map.of()).containsKey(at);
				}
				if (!own) others.add(held);
			}
			return others;
		}

		/** A landing in another branch's native delay slot: latch that branch too, landing where its window ends (SPRUFE8B 3.5, 4.2.6), so the slot can carry it. */
		private boolean latchOwner(Instruction slot, List<Latch> latches, Map<Address, Integer> landings) {
			Instruction owner = C6000DelaySlots.unitOwner(program, slot);
			if (owner == slot) return false;
			List<Instruction> window = window(owner);
			return window != null && window.contains(slot) && latchBeyond(owner, latches, landings);
		}

		/**
		 * Latch a branch outside the stretch, landing where its own delay cycles end in address
		 * order: one in whose native delay slot a branch of the stretch lands (issue #109), or one
		 * the hardware issues in the code a jump went to while a branch is still in flight (issue
		 * #123). Its window must hold no other transfer.
		 */
		private boolean latchBeyond(Instruction owner, List<Latch> latches, Map<Address, Integer> landings) {
			for (Latch latch : latches) if (latch.branch().getMinAddress().equals(owner.getMinAddress())) return true;
			if (!transfer(owner) || C6000PacketStagingAnalyzer.inert(owner) || untimed(program, owner)) return false;
			for (String form : UNLIFTABLE) if (baseName(owner).startsWith(form)) return false;
			List<Instruction> window = window(owner);
			if (window == null) return false;
			for (Instruction insn : window) if (transfer(insn)) return false;
			boolean register = owner.getRegister(0) != null;
			Address[] flows = C6000PacketStagingAnalyzer.hardware(owner).getDefaultFlows();
			if (!register && flows.length != 1) return false;
			var flow = C6000PacketStagingAnalyzer.flow(owner);
			boolean ret = register && (flow.isTerminal() || "B3".equals(owner.getDefaultOperandRepresentation(0)) &&
				(owner.getFlowOverride() == FlowOverride.NONE || owner.getFlowOverride() == FlowOverride.RETURN));
			int kind = flow.isCall() ? 2 : ret ? 3 : 1;
			Set<Integer> used = new HashSet<>();
			for (Latch latch : latches) used.add(latch.slot());
			int free = 0;
			while (used.contains(free)) free++;
			Instruction land = window.isEmpty() ? owner : window.get(window.size() - 1);
			if (free >= 8 || landings.merge(land.getMinAddress(), 1, Integer::sum) > 2) return false;
			latches.add(new Latch(owner, free, land, kind, register ? null : flows[0], false));
			return true;
		}

		/**
		 * True when the code at {@code target} comes back through B3 as it found it: every way through
		 * it ends in a branch through B3, with no write to B3, no branch through another register and
		 * no transfer into another function on the way. That is a subroutine, which returns to
		 * whatever link B3 holds, even while it still lies in its caller's body; code that sets B3 or
		 * issues a call of its own does not, unless it saved B3 on the stack first and reloads it from
		 * there to return. Loops are followed once. A write counts when it issues, except the reload
		 * that gives B3 back, which counts once it has landed (SPRUFE8B 4.2.5).
		 */
		private boolean returnsThroughLink(Address target) {
			return returnsThroughLink(target, null);
		}

		/**
		 * The same, also with no write to {@code kept}; the code may then come back through an entry copy of B3 too.
		 * Code that first saves B3, to a stack slot or to a register a call preserves, may then write B3 and,
		 * with no {@code kept}, call (each call coming back where the link it set points), if it gets B3 back
		 * from there before it branches through B3: a callee with calls of its own, as cl6x lays one out
		 * (SPRAB89B 3.1, 3.2: B3 holds the return address, B15 is the stack pointer, A10-A15 and B10-B15 survive a
		 * call). Code that reloads B3 from somewhere it did not save it, such as its caller's frame, still does
		 * not come back through the link it was entered with. A branch in another's window is followed only
		 * where the predicate facts show it cannot go with that one, as with a call and a jump on opposite
		 * predicates; a branch is a call only where its link is the address it lands in front of. A branch
		 * through another register that holds a constant, a far-call trampoline (SPRAB89B 3.7), is followed
		 * to the code there, which must come back through B3 in turn.
		 */
		private boolean returnsThroughLink(Address target, Register kept) {
			Register b3 = program.getRegister("B3");
			Function mine = program.getFunctionManager().getFunctionContaining(target);
			java.util.Deque<LinkState> work = new java.util.ArrayDeque<>(List.of(new LinkState(target, 0L, null, false, null, true, null, null, 0)));
			Set<LinkState> seen = new HashSet<>();
			boolean returns = false;
			// The calls of jump-and-call pairs: each goes exactly when its jump does, which pairReturn
			// follows, so anywhere else the walk meets one it does not go.
			Set<Address> pairedCalls = new HashSet<>();
			int budget = 8 * MAX_WINDOW;
			while (!work.isEmpty()) {
				LinkState state = work.pop();
				Instruction insn = decode(state.at());
				// The straight line walked since, in issue order: where a predicate is proven.
				List<Instruction> run = new ArrayList<>();
				// A branch the walk goes on at where the one before it is not taken, on the opposite
				// predicate with nothing between writing it: it surely goes.
				Address sure = null;
				while (true) {
					if (insn == null || budget-- < 0) return false;
					// Loops are followed once for each way B3 stands, wherever B15 is.
					if (!seen.add(state.key(insn.getMinAddress()))) break;
					run.add(insn);
					// BDEC counts its register down, and BDEC and BPOS go either way without a predicate.
					if (kept != null && (mayWrite(insn, kept) || baseName(insn).startsWith("BDEC") || baseName(insn).startsWith("BPOS"))) return false;
					boolean callp = baseName(insn).startsWith("CALLP");
					// A CALLP of its own, once B3 is saved, comes back behind its packet (SPRUFE8B 3.12).
					if (callp && (!state.saved() || kept != null)) return false;
					state = linkStep(insn, state, b3);
					if (state == null) return false;
					if (callp) { insn = next(insn); continue; }
					if (transfer(insn) && !pairedCalls.contains(insn.getMinAddress())) {
						Register through = insn.getRegister(0);
						if (b3.equals(through)) {
							if (!state.entry() || !settled(run, state)) return false;
							returns = true;
						}
						// What issues in its delay cycles runs either way; past them only when it is not taken.
						List<Instruction> window = window(insn);
						if (window == null) return false;
						LinkState after = state, beforeSecond = null;
						Instruction second = null, paired = null, pairedReturn = null;
						// An unpredicated return in the window: it goes on both ways, and both end there.
						boolean bothEnd = false;
						int secondAt = -1, pairedAt = -1;
						// The way where this branch goes: what issues in its window on its own predicate runs,
						// and on the opposite one does not, while nothing in the window writes that register.
						LinkState taken = state;
						Register own = predicate(insn) == null ? null : program.getRegister(predicate(insn).replace("!", ""));
						boolean ownKept = own != null;
						for (int k = 0; k < window.size(); k++) {
							Instruction slot = window.get(k);
							// Another branch in the window is followed only where it is shown not to go when
							// this one does: then where this one is not taken, the walk goes on at it. Or,
							// on the same predicate, one that goes with this jump: the call of a jump-and-call
							// pair, followed below.
							if (transfer(slot) && !pairedCalls.contains(slot.getMinAddress())) {
								// A branch shown not to go with this one may come before or after the pair's call:
								// it is where the walk goes on when this one is not taken.
								boolean same = kept == null && paired == null && pairedReturn == null && through == null &&
									predicate(insn) != null && predicate(insn).equals(predicate(slot)) &&
									!baseName(insn).startsWith("CALLP") && !baseName(slot).startsWith("CALLP");
								// The same predicate means the same outcome only where nothing between writes it.
								Register guard = same ? program.getRegister(predicate(insn).replace("!", "")) : null;
								for (int j = 0; same && j < k; j++) same = !mayWrite(window.get(j), guard);
								boolean pairs = same && slot.getRegister(0) == null;
								// Or a return through B3 that goes with this jump: where both go, it returns from
								// the code the jump goes to, which runs in its delay slots. B3 must hold the entry
								// link as it issues.
								boolean returnsWith = same && b3.equals(slot.getRegister(0));
								// One with no predicate goes too, and also where this branch is not taken, unless
								// it surely is: there B3 must hold the entry link as well.
								boolean always = !returnsWith && kept == null && paired == null && pairedReturn == null && through == null &&
									predicate(slot) == null && b3.equals(slot.getRegister(0));
								if (returnsWith || always) {
									List<Instruction> issued = new ArrayList<>(run);
									issued.addAll(window.subList(0, k + 1));
									if (taken == null || !taken.entry() || !settled(issued, taken)) return false;
									if (always && predicate(insn) != null && !insn.getMinAddress().equals(sure)) {
										if (after == null || !after.entry() || !settled(issued, after)) return false;
										bothEnd = true;
									}
									pairedReturn = slot;
									pairedCalls.add(slot.getMinAddress());
								}
								else if (pairs) { paired = slot; pairedAt = k; pairedCalls.add(slot.getMinAddress()); }
								else if (kept != null || predicate(insn) == null || baseName(slot).startsWith("CALLP") || !excludes(run, window, k)) return false;
								else if (second == null) { second = slot; beforeSecond = after; secondAt = k; }
							}
							if (kept != null && mayWrite(slot, kept)) return false;
							if (taken != null) {
								String p = predicate(slot);
								Boolean runs = !ownKept || p == null ? null : p.equals(predicate(insn)) ? Boolean.TRUE :
									complementary(insn, slot) ? Boolean.FALSE : null;
								if (!Boolean.FALSE.equals(runs)) taken = linkStep(slot, taken, b3, runs);
							}
							if (ownKept && mayWrite(slot, own)) ownKept = false;
							// Where this branch is not taken: needed only if the walk goes on that way.
							if (after != null) after = linkStep(slot, after, b3);
							if (after != null && second == null) seen.add(after.key(slot.getMinAddress()));
						}
						// A jump-and-call pair: where both go, the jump lands first and the code it goes to
						// runs with the call in flight (SPRUFE8B 4.2.6). With B3 saved, that code sets the
						// link to the instruction the call lands in front of, and the callee comes back there.
						if (pairedReturn != null) returns = true;
						else if (paired != null) {
							Address[] to = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
							Function entered = to.length == 1 ? program.getFunctionManager().getFunctionAt(to[0]) : null;
							if (to.length != 1 || entered != null && !entered.equals(mine)) return false;
							LinkState back = taken == null ? null : pairReturn(insn, window, pairedAt, taken, to[0], b3);
							if (back == null) return false;
							work.push(back);
						}
						// Where it goes, the walk goes on with what runs on that way (taken).
						else if (taken == null) return false;
						// With B3 saved, a branch that lands with a link it set, where it returns to, is a call
						// that comes back there.
						else if (!b3.equals(through) && kept == null && taken.saved() && !taken.entry() && taken.link() != null &&
							second == null && returnsTo(insn, window, insn.getMinAddress().getNewAddress(taken.link())))
							work.push(new LinkState(insn.getMinAddress().getNewAddress(taken.link()), taken.sp(), taken.slot(), taken.pair(), taken.holder(), false, null, null, 0));
						// A far-call trampoline: a branch through another register that holds a constant (SPRAB89B
						// 3.7). The code there is walked on, to its own return through B3. Not a direct jump into
						// another function, which is a way out of a local subroutine (issue #112).
						// To another function's entry, with B3 as it was found, it comes back from there: a function does, by the
						// calling convention (SPRAB89B 3.1, 3.2), however it ends.
						else if (through != null && !b3.equals(through) && kept == null && predicate(insn) == null && trampoline(insn) != null) {
							Function callee = program.getFunctionManager().getFunctionAt(trampoline(insn));
							if (callee != null && !callee.equals(mine) && taken.entry()) returns = true;
							else work.push(landed(taken.at(trampoline(insn)), run, window));
						}
						else if (through != null) {
							if (!b3.equals(through) && (kept == null || mine == null || !mine.getEntryPoint().equals(target) || !copiesEntryLink(insn))) return false;
							returns = true;
						}
						else {
							Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
							Function entered = flows.length == 1 ? program.getFunctionManager().getFunctionAt(flows[0]) : null;
							var flow = C6000PacketStagingAnalyzer.flow(insn);
							// A callee that leaves for another function with B3 as it found it is returned
							// for by that function: it is walked too, to its return (issue #153). Not for
							// a local subroutine, whose jump into another function is a way out of it.
							boolean leaves = kept != null && entered != null && !entered.equals(mine);
							if (flows.length != 1 || (flow.isCall() && (!leaves || flow.hasFallthrough())) ||
								(entered != null && !entered.equals(mine) && !leaves)) return false;
							work.push(landed(taken.at(flows[0]), run, window));
						}
						if (predicate(insn) == null || insn.getMinAddress().equals(sure) || bothEnd) break;
						if (second != null) {
							Register guard = program.getRegister(predicate(insn).replace("!", ""));
							boolean opposite = complementary(insn, second);
							for (int j = 0; opposite && j < secondAt; j++) opposite = !mayWrite(window.get(j), guard);
							sure = opposite ? second.getMinAddress() : null;
							if (beforeSecond == null) return false;
							state = beforeSecond;
							run.addAll(window.subList(0, secondAt));
							insn = second;
							continue;
						}
						if (after == null) return false;
						state = after;
						run.addAll(window);
						insn = window.isEmpty() ? next(insn) : next(window.get(window.size() - 1));
						continue;
					}
					insn = next(insn);
				}
			}
			return returns;
		}

		/**
		 * Where the call of a jump-and-call pair comes back: {@code jump} goes to {@code to}, and the call,
		 * {@code window.get(callAt)}, lands while the code there runs. That code, walked from {@code state}
		 * (B3 saved) with no transfer of its own, must write B3 with the address of the instruction the call
		 * lands in front of: the state there, B3 not the entry link, or null where it does not.
		 */
		private LinkState pairReturn(Instruction jump, List<Instruction> window, int callAt, LinkState state, Address to, Register b3) {
			if (!state.saved()) return null;
			List<Instruction> path = new ArrayList<>();
			path.add(jump);
			path.addAll(window);
			LinkState walked = state.at(to);
			Instruction insn = decode(to);
			for (int n = 0; insn != null && n <= MAX_WINDOW; n++) {
				path.add(insn);
				int[] cycles = issueCycles(path);
				long lands = cycles[1 + callAt] + 1 + DELAY_CYCLES, at = cycles[path.size() - 1];
				if (at > lands) return null;
				if (at == lands) {
					Long link = walked.link();
					if (walked.entry() || link == null || (link & 0xffffffffL) != insn.getMinAddress().getOffset()) return null;
					return new LinkState(insn.getMinAddress(), walked.sp(), walked.slot(), walked.pair(), walked.holder(), false, null, null, 0);
				}
				if (transfer(insn) || baseName(insn).startsWith("CALLP")) return null;
				walked = linkStep(insn, walked, b3);
				if (walked == null) return null;
				insn = next(insn);
			}
			return null;
		}

		/**
		 * The branch at {@code window.get(k)} cannot go where the last of {@code run}, whose window it is
		 * in, does: shown from the predicate facts on that straight line, as the planner shows them.
		 */
		private boolean excludes(List<Instruction> run, List<Instruction> window, int k) {
			// From the last call on: the callee may change any predicate register, so nothing written
			// before it is known after it, and what is written after it is (decided gives up on a path
			// with a call in it).
			int from = 0;
			for (int j = 0; j < run.size() - 1; j++) {
				Instruction listed = listing.getInstructionAt(run.get(j).getMinAddress());
				if (baseName(run.get(j)).startsWith("CALLP") || listed != null && isFlow(listed) && C6000PacketStagingAnalyzer.flow(listed).isCall()) from = j + 1;
			}
			List<Instruction> since = run.subList(from, run.size());
			if (since.size() > MAX_ISSUED) return false;
			List<Instruction> path = new ArrayList<>(since);
			path.addAll(window.subList(0, k + 1));
			Instruction branch = since.get(since.size() - 1);
			List<PredicateFact> facts = List.of(new PredicateFact(since.size() - 1, predicate(branch), true));
			return Boolean.FALSE.equals(decided(path, path.size() - 1, facts, 0));
		}

		/** {@code link} issues in the cycle {@code branch} lands, right behind its window (SPRUFE8B 3.4). */
		private boolean returnsTo(Instruction branch, List<Instruction> window, Address link) {
			Instruction back = next(window.isEmpty() ? branch : window.get(window.size() - 1));
			if (back == null || !back.getMinAddress().equals(link)) return false;
			List<Instruction> path = new ArrayList<>();
			path.add(branch);
			path.addAll(window);
			path.add(back);
			int[] cycles = issueCycles(path);
			return cycles[cycles.length - 1] == cycles[0] + 1 + DELAY_CYCLES;
		}

		/**
		 * The reload that gave B3 back has landed by the last of {@code run} (SPRUFE8B 4.2.5: a load writes
		 * in E5, four delay slots on): before then B3 still holds what it held before the reload.
		 */
		private boolean settled(List<Instruction> run, LinkState state) {
			if (state.reload() != null) {
				int at = run.size() - 1;
				while (at >= 0 && !run.get(at).getMinAddress().equals(state.reload())) at--;
				if (at < 0) return false;
				int[] cycles = issueCycles(new ArrayList<>(run.subList(at, run.size())));
				return cycles[cycles.length - 1] - cycles[0] > LOAD_DELAY;
			}
			return state.due() <= 0 || issueCycles(run)[run.size() - 1] >= state.due();
		}

		private static final int LOAD_DELAY = 4;

		/** {@code state} where the last of {@code run}, with {@code window}, lands: a reload still in flight carries over. */
		private LinkState landed(LinkState state, List<Instruction> run, List<Instruction> window) {
			if (state.reload() == null && state.due() <= 0) return state;
			List<Instruction> path = new ArrayList<>(run);
			path.addAll(window);
			int[] cycles = issueCycles(path);
			int lands = cycles[run.size() - 1] + 1 + DELAY_CYCLES, due = state.due() - lands;
			if (state.reload() != null) {
				int at = path.size() - 1;
				while (at >= 0 && !path.get(at).getMinAddress().equals(state.reload())) at--;
				due = at < 0 ? 1 + LOAD_DELAY : cycles[at] + 1 + LOAD_DELAY - lands;
			}
			return new LinkState(state.at(), state.sp(), state.slot(), state.pair(), state.holder(), state.entry(), state.link(), null, Math.max(0, due));
		}

		/** Where {@code branch} goes through a register that holds a constant, or null. */
		private Address trampoline(Instruction branch) {
			Long to = issueTarget(branch);
			return to == null ? null : branch.getMinAddress().getNewAddress(to);
		}

		/**
		 * Where a walk from code entered with a link stands: its address; B15 less B15 at the entry, null
		 * when not known; where B3's entry value was stored on the stack, the same way, null when nowhere,
		 * and whether as the odd half of a pair (STDW); the register that holds a copy of it, null when
		 * none; whether B3 holds its entry value; the constant last written to B3 when not; the reload that
		 * gave it back, on this straight line, and the cycle of it from its start by which a reload before
		 * a landing has landed.
		 */
		private record LinkState(Address at, Long sp, Long slot, boolean pair, Register holder, boolean entry, Long link, Address reload, int due) {
			LinkState at(Address to) { return new LinkState(to, sp, slot, pair, holder, entry, link, reload, due); }
			LinkState key(Address to) { return new LinkState(to, null, slot, pair, holder, entry, link, null, 0); }
			boolean saved() { return slot != null || holder != null; }
		}

		/**
		 * {@code state} after {@code insn} issues, or null where B3 is written before it is saved: a store of
		 * B3's entry value to a B15 slot, or a copy to A10-A15 or B10-B15, saves it, an unpredicated reload
		 * from that slot or copy back from that register gives it back, and
		 * B15 is followed through updating addressing and constant arithmetic. A write is counted when it
		 * issues (see {@link #returnsThroughLink(Address)}).
		 */
		private LinkState linkStep(Instruction insn, LinkState state, Register b3) {
			return linkStep(insn, state, b3, null);
		}

		/** The same, with {@code runs} TRUE where the instruction's predicate is known to hold on the way walked. */
		private LinkState linkStep(Instruction insn, LinkState state, Register b3, Boolean runs) {
			Register b15 = program.getRegister("B15");
			Long sp = state.sp(), slot = state.slot(), link = state.link();
			Register holder = state.holder();
			boolean entry = state.entry(), pair = state.pair();
			Address reload = state.reload();
			int due = state.due();
			boolean sure = predicate(insn) == null || Boolean.TRUE.equals(runs);
			Register load = loadDestination(insn);
			boolean writes = load != null ? overlaps(load, b3) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3));
			long[] access = stackAccess(insn);
			Long address = null;
			if (access != null) {
				address = sp == null || access.length == 0 ? null : sp + access[0];
				String name = baseName(insn);
				if (load == null && name.startsWith("ST")) {
					boolean whole = name.startsWith("STW.") && b3.equals(insn.getRegister(0));
					boolean half = name.startsWith("STDW.") && insn.getRegister(0) != null && overlaps(insn.getRegister(0), b3);
					if ((whole || half) && entry && sure && address != null) { slot = address; pair = half; }
					// Anything else written over the slot, or somewhere not known, may overwrite it.
					else if (slot != null && (address == null || Math.abs(address - slot) < 8)) slot = null;
				}
				sp = sp == null || access.length == 0 || !sure ? null : sp + access[1];
			}
			else if (issueWrites(insn).stream().anyMatch(r -> overlaps(r, b15))) {
				final long seed = 0x40000000L;
				Long moved = sure ? constantWrite(insn, b15, Map.of(b15, new long[] { seed, FULL })) : null;
				sp = sp == null || moved == null ? null : sp + (int) (moved - seed);
			}
			// B3's entry value copied to a register a call preserves (SPRAB89B 3.2: A10-A15, B10-B15) is saved
			// there, as cl6x keeps it (issue #131); anything else written to that register loses it.
			final long seed = 0x5ac3e971L;
			if (holder != null && mayWrite(insn, holder)) holder = null;
			if (entry && sure && !writes && holder == null && slot == null && reads(insn, b3)) {
				for (Register r : issueWrites(insn)) {
					Long copy = r.getName().matches("[AB]1[0-5]") ? constantWrite(insn, r, Map.of(b3, new long[] { seed, FULL })) : null;
					if (copy != null && copy == seed) { holder = r; break; }
				}
			}
			if (writes) {
				Long back = holder != null && sure && load == null && reads(insn, holder) ? constantWrite(insn, b3, Map.of(holder, new long[] { seed, FULL })) : null;
				boolean reloads = load != null && sure && slot != null && slot.equals(address) &&
					(pair ? baseName(insn).startsWith("LDDW.") : baseName(insn).startsWith("LDW."));
				if (reloads || back != null && back == seed) { entry = true; link = null; reload = reloads ? insn.getMinAddress() : null; due = 0; }
				else if (!(slot != null || holder != null)) return null;
				else {
					entry = false;
					link = sure && load == null ? constantWrite(insn, b3, link == null ? Map.of() : Map.of(b3, new long[] { link, FULL })) : null;
					reload = null;
					due = 0;
				}
			}
			return new LinkState(state.at(), sp, slot, pair, holder, entry, link, reload, due);
		}

		/** {@code insn} names {@code register} among its operands. */
		private static boolean reads(Instruction insn, Register register) {
			for (int i = 0; i < insn.getNumOperands(); i++)
				for (Object o : insn.getOpObjects(i)) if (o instanceof Register r && overlaps(r, register)) return true;
			return false;
		}

		private static final java.util.regex.Pattern STACK_OPERAND =
			java.util.regex.Pattern.compile("\\*(\\+\\+|--|\\+|-)?B15(\\+\\+|--)?(?:\\[(0x[0-9a-fA-F]+|[0-9]+)\\])?");

		/**
		 * For a load or store through B15: its address less B15 and how far it moves B15, in bytes; an
		 * empty array when that is not known (a register offset); null when it does not go through B15.
		 * The offset is in units of the access (SPRUFE8B 3.9.3, Table 3-11).
		 */
		private long[] stackAccess(Instruction insn) {
			// The printed instruction, not an operand's text: a 16-bit push or pop (STW .D2 r,*B15--[2], LDW .D2 *++B15[2],r;
			// SPRUFE8B Figure C-21) prints its address outside its operands, whose text is only the count.
			for (String text : insn.toString().replaceAll("\\s", "").split(",")) {
				int star = text.indexOf('*');
				if (star < 0) continue;
				text = text.substring(star);
				if (!text.matches("\\*(\\+\\+|--|\\+|-)?B15(\\D.*)?")) return null;
				var match = STACK_OPERAND.matcher(text);
				String name = baseName(insn);
				String op = name.substring(0, Math.max(0, name.indexOf('.')));
				int unit = op.matches("(LD|ST)N?DW") ? 8 : op.matches("(LD|ST)N?W") ? 4 : op.matches("(LD|ST)HU?") ? 2 : op.matches("(LD|ST)BU?") ? 1 : 0;
				if (!match.matches() || unit == 0) return new long[0];
				String pre = match.group(1), post = match.group(2);
				long k = (match.group(3) == null ? (pre != null && pre.length() == 2 || post != null ? 1 : 0) : Long.decode(match.group(3))) * unit;
				if (post != null) return new long[] { 0, post.equals("++") ? k : -k };
				long offset = "-".equals(pre) || "--".equals(pre) ? -k : k;
				return new long[] { offset, pre != null && pre.length() == 2 ? offset : 0 };
			}
			return null;
		}

		private final Map<Address, Boolean> keepsLink = new HashMap<>();

		/**
		 * After the call {@code call} has returned, B3 holds the address it returned to: every way
		 * out of its callee is a branch through B3 itself, which goes where B3 points (SPRUFE8B
		 * 4.2.6 B). A callee that returns through a copy of its link, having used B3 for a call of
		 * its own, leaves something else there (cl6x does this for callees in one file, issue
		 * #131), and so may one that cannot be followed: then nothing is known of B3.
		 */
		boolean returnsThroughB3(Instruction call) {
			Instruction listed = listing.getInstructionAt(call.getMinAddress());
			Address[] to = C6000PacketStagingAnalyzer.hardware(call).getDefaultFlows();
			Address target = call.getRegister(0) == null && to.length == 1 ? to[0] : null;
			// A register call: where the listing knows the one function it calls.
			if (target == null && listed != null) for (Reference ref : listed.getReferencesFrom())
				if (ref.getReferenceType().isCall()) {
					if (target != null && !target.equals(ref.getToAddress())) return false;
					target = ref.getToAddress();
				}
			if (target == null) return false;
			Boolean known = keepsLink.get(target);
			if (known == null) keepsLink.put(target, known = leavesThroughB3(target));
			return known;
		}

		private boolean leavesThroughB3(Address target) {
			Register b3 = program.getRegister("B3");
			java.util.Deque<Address> work = new java.util.ArrayDeque<>(List.of(target));
			Set<Address> seen = new HashSet<>();
			boolean returns = false;
			// ponytail: a bound on the walk; a callee larger than this is taken as not followed.
			int budget = 64 * MAX_WINDOW;
			while (!work.isEmpty()) {
				Instruction insn = decode(work.pop());
				while (true) {
					if (insn == null || budget-- < 0) return false;
					if (!seen.add(insn.getMinAddress())) break;
					if (baseName(insn).startsWith("CALLP")) { insn = next(insn); continue; }
					if (!transfer(insn)) { insn = next(insn); continue; }
					Instruction at = listing.getInstructionAt(insn.getMinAddress());
					var flow = C6000PacketStagingAnalyzer.flow(at != null ? at : insn);
					List<Instruction> window = window(insn);
					if (window == null) return false;
					for (Instruction slot : window) if (transfer(slot)) return false;
					Instruction after = window.isEmpty() ? next(insn) : next(window.get(window.size() - 1));
					// A call of its own comes back behind its window.
					if (flow.isCall() && flow.hasFallthrough()) { insn = after; continue; }
					boolean counted = baseName(insn).startsWith("BDEC") || baseName(insn).startsWith("BPOS");
					Register through = counted ? null : insn.getRegister(0);
					if (through != null) {
						// A way out through anything but B3, or a jump through a register to who knows where.
						if (!b3.equals(through) || !(flow.isTerminal() || flow.isComputed())) return false;
						returns = true;
					}
					else {
						Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
						if (flows.length != 1) return false;
						// Its own code, or another function that returns for it.
						work.push(flows[0]);
					}
					// Past its window only when it may not go.
					if (predicate(insn) == null && !counted) break;
					insn = after;
				}
			}
			return returns;
		}

		/**
		 * The code at {@code target} writes B3, without reading it before, ahead of every transfer that could need it: a branch through
		 * B3 reads it as it issues, any other hands it on as it lands (SPRUFE8B 3.4, 4.2.6). What entered it with an address in B3 is
		 * then never come back to. Followed straight on up to a write that always runs; one under a predicate counts for the
		 * transfers under the same, as long as nothing writes that register. A second transfer in another's window must exclude it.
		 */
		boolean dropsLink(Address target) {
			Register b3 = program.getRegister("B3");
			List<Instruction> path = new ArrayList<>();
			for (Instruction at = decode(target); at != null && path.size() < 2 * MAX_WINDOW; at = next(at)) path.add(at);
			int[] cycles = issueCycles(path);
			Map<String, Integer> written = new HashMap<>();
			List<Integer> transfers = new ArrayList<>();
			int all = Integer.MAX_VALUE;
			for (int i = 0; i < path.size() - 1; i++) {
				Instruction insn = path.get(i);
				if (cycles[i] >= all) break;
				if (untimed(program, insn)) return false;
				String p = predicate(insn);
				if (baseName(insn).startsWith("CALLP.S2")) { if (p == null) { all = Math.min(all, cycles[i] + 1); continue; } return false; }
				if (transfer(insn)) { transfers.add(i); continue; }
				if (idle(insn)) continue;
				if (!definesLink(insn, b3)) {
					// It reads B3 (a save, a copy), or adds to it.
					if (issueWrites(insn).stream().anyMatch(w -> overlaps(w, b3))) return false;
					for (Object in : C6000PacketStagingAnalyzer.hardware(insn).getInputObjects()) if (in instanceof Register source && overlaps(source, b3)) return false;
					// A predicate a write counts under holds no longer.
					for (Register w : issueWrites(insn)) { written.remove(w.getName()); written.remove("!" + w.getName()); }
					Register load = loadDestination(insn);
					if (load != null) { written.remove(load.getName()); written.remove("!" + load.getName()); }
					continue;
				}
				int lands = cycles[i] + 1 + (loadDestination(insn) != null ? 4 : 0);
				if (p == null) all = Math.min(all, lands);
				else written.merge(p, lands, Math::min);
			}
			if (all == Integer.MAX_VALUE) return false;
			for (int a = 0; a < transfers.size(); a++) {
				int i = transfers.get(a);
				Instruction branch = path.get(i);
				String p = predicate(branch);
				if (cycles[i] >= all) break;
				boolean through = b3.equals(branch.getRegister(0));
				int needed = through ? cycles[i] : cycles[i] + 1 + DELAY_CYCLES;
				if (Math.min(all, p == null ? Integer.MAX_VALUE : written.getOrDefault(p, Integer.MAX_VALUE)) > needed) return false;
				if (through) continue;
				for (int b = 0; b < a; b++) {
					int j = transfers.get(b);
					if (cycles[j] + DELAY_CYCLES < cycles[i]) continue;
					String q = predicate(path.get(j));
					if (p == null || q == null || p.startsWith("!") == q.startsWith("!") || !p.replace("!", "").equals(q.replace("!", ""))) return false;
					Register flag = program.getRegister(p.replace("!", ""));
					for (int k = 0; k < i; k++) {
						Register load = loadDestination(path.get(k));
						int lands = cycles[k] + 1 + resultDelay(path.get(k));
						if ((load != null && overlaps(load, flag) || !transfer(path.get(k)) && issueWrites(path.get(k)).stream().anyMatch(w -> overlaps(w, flag))) &&
							lands > cycles[j] && lands <= cycles[i]) return false;
					}
				}
			}
			return true;
		}

		private final Map<Address, Boolean> keepsEntryLink = new HashMap<>();
		private long keepsEntryLinkStamp = -1;

		/**
		 * The code at {@code target} goes where B3 pointed when it was entered: no instruction it can
		 * run writes B3 or calls, and every way out of it is a branch through B3 (SPRUFE8B 4.2.6 B).
		 * Followed over every instruction a transfer in it may reach, nests included: each transfer's
		 * target, and the code behind it up to the end of the window of one that always goes. Entered
		 * with an address of the function that jumps to it in B3, such code is a callee that returns
		 * there, whether or not anything made it a function (issue #164). False when not shown.
		 */
		boolean keepsEntryLink(Address target) {
			long stamp = program.getModificationNumber();
			if (stamp != keepsEntryLinkStamp) { keepsEntryLink.clear(); keepsEntryLinkStamp = stamp; }
			Boolean known = keepsEntryLink.get(target);
			if (known == null) keepsEntryLink.put(target, known = keepsEntryLinkNow(target));
			return known;
		}

		private boolean keepsEntryLinkNow(Address target) {
			Register b3 = program.getRegister("B3");
			java.util.Deque<Address> work = new java.util.ArrayDeque<>(List.of(target));
			Set<Address> seen = new HashSet<>();
			boolean returns = false;
			// ponytail: a bound on the walk; code larger than this is taken as not followed.
			int budget = 64 * MAX_WINDOW;
			while (!work.isEmpty()) {
				Instruction insn = decode(work.pop());
				Address until = null;
				while (true) {
					if (insn == null || budget-- < 0) return false;
					if (!seen.add(insn.getMinAddress())) break;
					Register load = loadDestination(insn);
					if (load != null && overlaps(load, b3) || issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3))) return false;
					if (baseName(insn).startsWith("CALLP")) return false;
					if (transfer(insn)) {
						Instruction at = listing.getInstructionAt(insn.getMinAddress());
						if (at != null && C6000PacketStagingAnalyzer.flow(at).isCall()) return false;
						boolean counted = baseName(insn).startsWith("BDEC") || baseName(insn).startsWith("BPOS");
						Register through = counted ? null : insn.getRegister(0);
						if (through != null) {
							if (!b3.equals(through)) return false;
							returns = true;
						}
						else {
							Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
							if (flows.length != 1) return false;
							work.push(flows[0]);
						}
						if (predicate(insn) == null && !counted) {
							List<Instruction> window = window(insn);
							if (window == null) return false;
							Address end = window.isEmpty() ? insn.getMinAddress() : window.get(window.size() - 1).getMinAddress();
							if (until == null || end.compareTo(until) > 0) until = end;
						}
					}
					if (until != null && insn.getMinAddress().compareTo(until) >= 0) break;
					insn = next(insn);
				}
			}
			return returns;
		}

		/**
		 * The code at {@code target}, called with its link in {@code link}, never comes back through
		 * it: every way through it ends in a branch through another register, {@code link} is not
		 * written and nothing else is called or jumped to outside it. cl6x's {@code __c6xabi_pop_rts}
		 * is such code: called with CALLP and A3, it reloads B3 and returns to its caller's caller.
		 * False when that is not shown.
		 */
		boolean abandonsLink(Address target, Register link) {
			Function mine = program.getFunctionManager().getFunctionContaining(target);
			java.util.Deque<Address> work = new java.util.ArrayDeque<>(List.of(target));
			Set<Address> seen = new HashSet<>();
			boolean leaves = false;
			int budget = 8 * MAX_WINDOW;
			while (!work.isEmpty()) {
				Instruction insn = decode(work.pop());
				while (true) {
					if (insn == null || budget-- < 0) return false;
					if (!seen.add(insn.getMinAddress())) break;
					Register load = loadDestination(insn);
					if (load != null ? overlaps(load, link) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, link))) return false;
					if (transfer(insn)) {
						Register through = insn.getRegister(0);
						if (through != null) {
							if (overlaps(through, link)) return false;
							leaves = true;
						}
						else {
							Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
							Function entered = flows.length == 1 ? program.getFunctionManager().getFunctionAt(flows[0]) : null;
							if (flows.length != 1 || C6000PacketStagingAnalyzer.flow(insn).isCall() || baseName(insn).startsWith("CALLP") ||
								(entered != null && !entered.equals(mine))) return false;
							work.push(flows[0]);
						}
						List<Instruction> window = window(insn);
						if (window == null) return false;
						for (Instruction slot : window) {
							if (transfer(slot)) return false;
							Register loaded = loadDestination(slot);
							if (loaded != null ? overlaps(loaded, link) : issueWrites(slot).stream().anyMatch(r -> overlaps(r, link))) return false;
							seen.add(slot.getMinAddress());
						}
						if (predicate(insn) == null) break;
						insn = window.isEmpty() ? next(insn) : next(window.get(window.size() - 1));
						continue;
					}
					insn = next(insn);
				}
			}
			return leaves;
		}

		/** After a comparison: it found the two running differently, rather than being unable to compare. */
		boolean differs;

		/** Set while planning: every instruction a hardware run has issued. */
		private Set<Address> issuedAny;

		/** Set while planning: where each transfer that lands as a call returns to. */
		private Map<Address, Set<Address>> landedBack;
		/** The same for each place a call lands, "transfer/instruction it lands behind": there it may return elsewhere. */
		private Map<String, Set<Address>> landedBackAt;

		/**
		 * The plan with a jump to its return point after each call that does not return to the
		 * instruction after the one it lands behind: to earlier code, or past instructions the call
		 * skips (kind 4, on the same instruction as its call). Null when a call returns from one landing to different
		 * places, or its instruction cannot carry both.
		 */
		private List<Latch> withReturns(List<Latch> latches, Map<Address, Set<Address>> backs, Map<String, Set<Address>> backsAt,
				Map<Address, Map<Address, Instruction>> sites) {
			Map<Address, Integer> count = new HashMap<>();
			for (Latch latch : latches) count.merge(latch.land().getMinAddress(), 1, Integer::sum);
			List<Latch> out = new ArrayList<>();
			boolean any = false;
			for (Latch latch : latches) {
				out.add(latch);
				Set<Address> back = latch.kind() == 2 ? backs.get(latch.branch().getMinAddress()) : null;
				if (back == null) continue;
				// Where no run lands it, it is there for code that comes in late, without a link of its own.
				if (sites != null && !sites.getOrDefault(latch.branch().getMinAddress(), Map.of()).containsKey(latch.land().getMinAddress())) continue;
				if (back.size() != 1) {
					// It returns to different places: by where it lands, if that tells them apart.
					back = backsAt.get(latch.branch().getMinAddress() + "/" + latch.land().getMinAddress());
					if (back == null) continue;
					if (back.size() != 1) return null;
				}
				Address to = back.iterator().next();
				Instruction after = next(latch.land());
				if (after != null && after.getMinAddress().equals(to)) continue;
				if (count.get(latch.land().getMinAddress()) != 1) return null;
				out.add(new Latch(latch.branch(), latch.slot(), latch.land(), 4, to, false));
				any = true;
			}
			return any ? out : null;
		}

		/**
		 * {@link #compare} from {@code first}, with the code physically before it. Where only jumps come to it, that way in
		 * is none: what it gives does not count against a lifting that holds on every jump's (waysIn).
		 */
		private String compared(Instruction first, Instruction outer, Lifting lifting, Instruction start, Address stop) {
			String why = compare(first, outer, null, lifting);
			// Right on the code before it, and yet wrong on a way in by a jump: then it is not right.
			if (why == null ? !jumpedInto(first) : !onlyJumpedInto(first) && !(realWays && !first.equals(start) && jumpedInto(first))) return why;
			boolean was = supposed;
			supposed = false;
			boolean holds = waysIn(first, outer, lifting, start, stop);
			supposed = was;
			return holds ? null : why != null ? why : wayFailed;
		}

		/** A label only jumps come to: the code before it goes elsewhere, so a run that falls into it is no run (jumpedInto). */
		private boolean onlyJumpedInto(Instruction insn) {
			if (!jumpedInto(insn)) return false;
			Instruction before = listing.getInstructionBefore(insn.getMinAddress());
			while (before != null && (before.isInDelaySlot() || baseName(before).equals("CPKT"))) before = listing.getInstructionBefore(before.getMinAddress());
			return before != null && before.getFallThrough() == null && !before.getFlowType().hasFallthrough() && before.getFlowType().isUnConditional();
		}

		/** Set by the hardware run: a predicated transfer beyond the stretch it has no outcome for. */
		private Instruction undecided;
		/** Set while planning: each transfer the hardware issues beyond the stretch, with a branch in flight. */
		private Map<Address, Instruction> issuedBeyond;

		/** Set while planning: per landing, whether it ever fired and whether it was ever passed with its latch clear; and every instruction run. */
		private Map<String, boolean[]> landingUse;
		/** The same from the runs of ways the stretch is really come in by only (jumpedInto). */
		private Map<String, boolean[]> landingReal;
		/** Landings such a run passed itself with the latch clear, or stops before inside the stretch; not by what may come back into it (leftClear). */
		private Set<String> landingBare;
		/** The run is of a label as if the code before it fell into it with nothing in flight. */
		private boolean supposed;

		private void landed(String key, boolean set) {
			if (landingUse == null) return;
			landingUse.computeIfAbsent(key, k -> new boolean[2])[set ? 0 : 1] = true;
			if (landingReal != null && !supposed) landingReal.computeIfAbsent(key, k -> new boolean[2])[set ? 0 : 1] = true;
		}

		/**
		 * Every way to {@code insn}, a label in a stretch, is a run of its own: the jumps to it (waysIn, or the runs from
		 * the stretch's start), and the code before it, which the runs from the start fall through. A call's return
		 * point or an entry point is come in at with nothing known, as the plain run of it has it.
		 */
		private boolean jumpedInto(Instruction insn) {
			if (calledBack(insn) || externalEntry(insn)) return false;
			for (Reference ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress()))
				if (ref.getReferenceType().isJump()) return true;
			return false;
		}
		private Set<Address> landingWalk;
		/** Set while planning: per landing, every instruction run between its branch's issue and it, the landing's own included. */
		private Map<String, Set<Address>> landingPath;
		/** Set while planning: per landing, where the runs that make its path begin: its own branch, or one issued before it whose window was still open. */
		private Map<String, Set<Address>> landingStart;

		/**
		 * True when code a plan runs, past where its runs begin, is also reached from outside the plan.
		 * {@code decoded} holds the plan's own instructions, for code the listing does not have yet.
		 */
		private boolean entered(Set<Address> walked, Set<Address> begin, List<Latch> latches, Set<Address> exits,
				Map<Address, Instruction> decoded, Set<Address> followed) {
			Set<Address> own = new HashSet<>();
			// While planning, a latched branch may not stand in the listing yet: the plan's own is used.
			Map<Address, Instruction> planned = new HashMap<>();
			for (Latch latch : latches) {
				own.add(latch.branch().getMinAddress());
				own.add(latch.land().getMinAddress());
				planned.put(latch.branch().getMinAddress(), latch.branch());
			}
			for (Address at : walked) {
				if (begin.contains(at)) continue;
				Instruction insn = listing.getInstructionAt(at);
				if (insn == null) insn = planned.get(at);
				if (insn == null) insn = decoded.get(at);
				if (insn == null || externalEntry(insn) || calledBack(insn)) return true;
				for (Reference ref : program.getReferenceManager().getReferencesTo(at))
					if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough() && !own.contains(ref.getFromAddress()) && !followed.contains(at)) return true;
				// Falling in from an instruction the plan does not run; a fetch packet's header runs
				// nothing, and what falls in is the instruction before it.
				Instruction prior = listing.getInstructionBefore(at);
				if (prior != null && baseName(prior).equals("CPKT")) prior = listing.getInstructionBefore(prior.getMinAddress());
				if (prior == null || walked.contains(prior.getMinAddress()) || !adjacent(prior, insn) && !headerBetween(prior, insn)) continue;
				Instruction owner = C6000DelaySlots.unitOwner(program, prior);
				if (walked.contains(owner.getMinAddress())) continue;
				// Code the plan does not run, behind an instruction where its control always leaves and
				// with no way in of its own, is not run at all: nothing falls in from it.
				boolean dead = false;
				Instruction back = prior;
				for (int guard = 0; guard < MAX_WINDOW && back != null && !dead; guard++) {
					if (walked.contains(back.getMinAddress())) {
						dead = exits.contains(back.getMinAddress());
						break;
					}
					if (externalEntry(back)) break;
					boolean named = false;
					for (Reference ref : program.getReferenceManager().getReferencesTo(back.getMinAddress()))
						named |= ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough();
					if (named) break;
					Instruction before = listing.getInstructionBefore(back.getMinAddress());
					if (before == null || !adjacent(before, back) && !headerBetween(before, back)) break;
					back = before;
				}
				if (dead) continue;
				if (!transfer(owner) || C6000PacketStagingAnalyzer.flow(owner).hasFallthrough()) return true;
			}
			return false;
		}

		/** Set while planning: each transfer the hardware lands, and the instructions it lands behind. */
		private Map<Address, Map<Address, Instruction>> landedBehind;
		/** Set while planning: whether each transfer the hardware lands is a call there. */
		private Map<Address, Set<Boolean>> landedAsCall;

		/** Null when {@code plan} runs what the hardware runs on every consistent outcome; else the first difference. */
		String liftMismatch(Lifting plan, Instruction outer) {
			return compared(plan.first(), outer, plan, plan.first(), plan.last());
		}

		/** The lifting the listing's own context fields give. */
		private static final Lifting LISTED = new Lifting(null, null, List.of());

		/** True when the listing has a latched branch from {@code first} to before {@code stop}. */
		private boolean listed(Instruction first, Address stop) {
			for (Instruction insn = listing.getInstructionAt(first.getMinAddress());
					insn != null && insn.getMinAddress().compareTo(stop) < 0; insn = listing.getInstructionAfter(insn.getMaxAddress()))
				if (C6000PacketStagingAnalyzer.inert(insn)) return true;
			return false;
		}

		/** One landing an instruction carries: the latch it reads, as what it lands, and where unless at the latched register target. */
		record Landing(int slot, int kind, Address target, boolean sure) {
			/** A jump that always goes: another stretch's landing there is tested before it, or never. */
			boolean goesLast() { return kind == 1 && sure; }
		}

		/** The landings the listing's instruction at {@code at} carries. */
		List<Landing> landingsAt(Address at) {
			Instruction insn = listing.getInstructionAt(at);
			List<Landing> lands = new ArrayList<>();
			if (insn == null) return lands;
			for (String land : new String[] { "c_land1", "c_land2" }) {
				int kind = field(insn, land);
				if (kind == 0) continue;
				Address target = field(insn, land + "_ind") != 0 ? null :
					at.getNewAddress((at.getOffset() & ~31L) + 2L * signed(insn, land + "_disp"));
				// A return to a displacement is the jump to a call's return point (c6000.sinc).
				if (kind == 3 && target != null) kind = 4;
				lands.add(new Landing(field(insn, land + "_t"), kind, target, kind != 4 && field(insn, land + "_sure") != 0));
			}
			return lands;
		}

		/**
		 * The latched branch that lands behind {@code land} through latch {@code slot} in address order;
		 * null when none does. A landing in the code another branch went to has its branch elsewhere.
		 * ponytail: such a landing's branch stays unknown; follow the taken branch back when one needs it.
		 */
		Instruction latchedBranch(Instruction land, int slot) {
			Instruction branch = null, at = land;
			List<Instruction> path = new ArrayList<>();
			// The branch issued at most five cycles before; one with no delay cycles left lands behind itself.
			for (int n = 0; n <= MAX_WINDOW && at != null && branch == null; n++) {
				// A fetch packet's header issues nothing (SPRUFE8B 3.10.2), so it is no cycle on the way.
				if (!baseName(at).equals("CPKT")) path.add(0, at);
				if (C6000PacketStagingAnalyzer.inert(at) && field(at, "c_latch_t") == slot) branch = at;
				at = listing.getInstructionBefore(at.getMinAddress());
			}
			if (branch == null) return null;
			Instruction after = next(land);
			if (after != null) path.add(after);
			int[] issue = issueCycles(path);
			int landed = issue[0] + 1 + DELAY_CYCLES, here = after != null ? path.size() - 2 : path.size() - 1;
			return issue[here] >= landed || (after != null && issue[here + 1] < landed) ? null : branch;
		}

		/**
		 * {@code insn} is an unpredicated jump or return of the listing's own, not latched and no call,
		 * or lies in its window, and {@code row} issues that window's last delay cycle: whatever falls
		 * from {@code insn} into {@code row} leaves behind it (SPRUFE8B 4.2.6; a multicycle NOP is cut
		 * short there, 4.4.2).
		 */
		boolean windowEndsIn(Instruction insn, Instruction row) {
			// The window's own transfer: the one it is laid behind, or the last one before it.
			Instruction owner = C6000DelaySlots.unitOwner(program, insn);
			for (int n = 0; owner != null && !transfer(owner) && n < MAX_WINDOW; n++) {
				Instruction previous = listing.getInstructionBefore(owner.getMinAddress());
				owner = previous != null && (adjacent(previous, owner) || headerBetween(previous, owner)) ? previous : null;
			}
			if (owner == null || !transfer(owner) || predicate(owner) != null || C6000PacketStagingAnalyzer.inert(owner) ||
				C6000PacketStagingAnalyzer.flow(owner).isCall() || owner.getMinAddress().compareTo(row.getMinAddress()) >= 0) return false;
			List<Instruction> path = new ArrayList<>();
			for (Instruction at = owner; at != null && path.size() <= MAX_WINDOW; at = next(at)) {
				path.add(at);
				if (!at.getMinAddress().equals(row.getMinAddress())) continue;
				int[] issue = issueCycles(path);
				int last = issue[0] + DELAY_CYCLES, here = issue[path.size() - 1];
				return here <= last && last <= here + extraCycles(row);
			}
			return false;
		}

		/** The transfer behind a flow reference from {@code from} to {@code label}: {@code from}, or the latched branch it lands. */
		Instruction entering(Instruction from, Address label) {
			if (from == null) return null;
			// A branch goes to its own target; one latched with others may carry an earlier one's landing as well.
			if (transfer(from)) {
				Address[] own = C6000PacketStagingAnalyzer.hardware(from).getDefaultFlows();
				if (!C6000PacketStagingAnalyzer.inert(from) || own.length == 1 && label.equals(own[0])) return from;
			}
			for (Landing land : landingsAt(from.getMinAddress())) {
				if (!label.equals(land.target())) continue;
				// A callee's return is no jump whose window the look-back could follow.
				return land.kind() == 4 ? null : latchedBranch(from, land.slot());
			}
			return from;
		}

		/**
		 * The register targets the latched branches landing behind {@code land} read as they issued,
		 * where the look-back proves them; null when one of them is not proven.
		 */
		List<Long> landingTargets(Instruction land) {
			List<Long> targets = new ArrayList<>();
			for (String name : new String[] { "c_land1", "c_land2" }) {
				if (field(land, name) == 0 || field(land, name + "_ind") == 0) continue;
				Instruction branch = latchedBranch(land, field(land, name + "_t"));
				Long target = branch == null ? null : issueTarget(branch);
				if (target == null) return null;
				targets.add(target);
			}
			return targets;
		}

		int field(Instruction insn, String name) {
			Register register = program.getRegister(name);
			var value = C6000PacketStagingAnalyzer.value(insn, register, false);
			return value == null ? 0 : value.intValue();
		}

		private int signed(Instruction insn, String name) {
			Register register = program.getRegister(name);
			var value = C6000PacketStagingAnalyzer.value(insn, register, true);
			return value == null ? 0 : value.intValue();
		}

		/**
		 * A run that leaves the compared code at {@code to} with nothing in flight goes on with every latch
		 * clear: a landing at or after {@code to} that the code there falls onto is passed with its latch
		 * clear, so it is no landing every run passes set (liftPlan's always). A branch's other path that
		 * comes back into the stretch behind its landing is such a run (SPRUFE8B 3.6: a branch whose
		 * predicate is false does nothing; 4.2.6). Not where the way there issues the landing's own
		 * unpredicated branch again (a loop back to before it): that sets the latch.
		 */
		private void leftClear(Lifting lifting, Address to) {
			if (landingUse == null) return;
			for (Latch latch : lifting.latches()) {
				Address land = latch.land().getMinAddress(), branch = latch.branch().getMinAddress();
				if (land.compareTo(to) < 0) continue;
				if (predicate(latch.branch()) == null && branch.compareTo(to) >= 0 && branch.compareTo(land) < 0) continue;
				landed(land + "/" + latch.slot(), false);
				// Within the stretch, or past it, it goes on to the landing itself: a pass, not one that may come back.
				if (landingBare != null && !supposed && to.compareTo(lifting.first().getMinAddress()) >= 0) landingBare.add(land + "/" + latch.slot());
			}
		}

		/**
		 * The lifting by latched branches, planned or the listing's: instructions in address order; a
		 * latched branch only writes whether it is taken into its latch, and an instruction carrying a
		 * landing for a set latch clears it and calls the target and goes on, or leaves for it. Like the
		 * hardware's, the run goes on outside the stretch while a latch is set.
		 */
		private Run latched(Instruction first, Stretch region, Map<Address, Boolean> taken, List<PredicateFact> facts, Lifting lifting) {
			Map<Address, Integer> slotAt = new HashMap<>();
			Map<Address, List<Landing>> landAt = new HashMap<>();
			for (Latch latch : lifting.latches()) {
				slotAt.put(latch.branch().getMinAddress(), latch.slot());
				landAt.computeIfAbsent(latch.land().getMinAddress(), k -> new ArrayList<>()).add(new Landing(latch.slot(), latch.kind(), latch.target(), latch.sure()));
			}
			List<String> trace = new ArrayList<>();
			Set<Address> seen = new HashSet<>();
			// The second eight are another stretch's, in the listing: the plan is written with latches of its own (Beside).
			Instruction[] set = new Instruction[16];
			@SuppressWarnings("unchecked")
			Set<Address>[] since = new Set[16];
			@SuppressWarnings("unchecked")
			Set<Address>[] from = new Set[16];
			Instruction insn = first;
			while (true) {
				if (insn == null) return Run.unproven("the latched lifting runs into code that does not decode");
				Address at = insn.getMinAddress();
				boolean flying = java.util.Arrays.stream(set).anyMatch(java.util.Objects::nonNull);
				if (!flying && !inside(at, region)) {
					// Reached with no return set where returns land together: returnsTogether must see it.
					if (landingUse != null && lifting != LISTED && landAt.getOrDefault(at, List.of()).stream().filter(land -> land.kind() == 3).count() > 1)
						landingUse.computeIfAbsent(at + "/return", k -> new boolean[2])[1] = true;
					if (lifting != LISTED) leftClear(lifting, at);
					return new Run(trace, "continues at " + at, null);
				}
				if (!seen.add(at)) {
					if (flying) return Run.unproven("the latched lifting loops back to " + at + " with a branch still to land");
					return new Run(trace, "issues " + at + " again", null);
				}
				if (seen.size() > MAX_ISSUED) return Run.unproven("the latched lifting runs too far to compare");
				if (landingWalk != null) landingWalk.add(at);
				for (int k = 0; k < set.length; k++) if (since[k] != null) since[k].add(at);
				Instruction next = next(insn);
				if (transfer(insn)) {
					Instruction listed = lifting == LISTED ? listing.getInstructionAt(at) : null;
					Integer slot = lifting != LISTED ? slotAt.get(at) :
						listed != null && C6000PacketStagingAnalyzer.inert(listed) ? Integer.valueOf(field(listed, "c_latch_t")) : null;
					if (slot == null && flying && outside(at, lifting)) {
						Instruction theirs = listing.getInstructionAt(at);
						if (theirs != null && C6000PacketStagingAnalyzer.inert(theirs)) {
							slot = 8 + field(theirs, "c_latch_t");
							if (met != null) { met.branches().add(at); met.slots().add(slot - 8); }
						}
					}
					// A CALLP stays native. With no latch set it runs the rest of its packet, then its callee,
					// and goes on behind its packet; the listing must say so too.
					if (slot == null && !flying && baseName(insn).startsWith("CALLP") && predicate(insn) == null) {
						Instruction callp = listing.getInstructionAt(at), end = insn;
						try {
							while (end != null && parallelWithNext(end)) {
								end = next(end);
								if (end != null && transfer(end)) end = null;
								else if (end != null && !idle(end) && runs(end, region, facts)) trace.add(end.getMinAddress().toString());
							}
						}
						catch (MemoryAccessException e) {
							end = null;
						}
						Instruction after = end == null ? null : packetAfter(end);
						if (after == null || callp == null || !C6000PacketStagingAnalyzer.flow(callp).isCall() ||
							!landingsAt(at).isEmpty() || !after.getMinAddress().equals(callp.getFallThrough()))
							return Run.unproven(insn + " at " + at + " is not lifted as a call that returns behind its packet");
						trace.add("calls " + destination(insn, C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows()[0]));
						if (!inside(after.getMinAddress(), region)) { if (lifting != LISTED) leftClear(lifting, after.getMinAddress()); return new Run(trace, "continues at " + after.getMinAddress(), null); }
						insn = after;
						continue;
					}
					if (slot == null) return Run.unproven(insn + " at " + at + " is not latched with the others");
					Boolean go = predicate(insn) == null ? Boolean.TRUE : taken.get(at);
					if (go == null) return Run.unproven(insn + " at " + at + " is latched on a predicate this check cannot follow");
					// Whether this branch's landing is passed with its latch set may hang on a branch
					// issued before it whose window is still open, taken here or not: then its path
					// starts where that one issued, and holds this one. A window is followed until
					// its landing, whether its branch is taken or not.
					Set<Address> path = new HashSet<>();
					Set<Address> begin = new HashSet<>();
					for (int k = 0; k < set.length; k++) if (k != slot && since[k] != null) {
						path.addAll(since[k]);
						begin.addAll(from[k]);
					}
					if (begin.isEmpty()) begin.add(at);
					set[slot] = go ? insn : null;
					since[slot] = path;
					from[slot] = begin;
				}
				else if (!idle(insn) && runs(insn, region, facts)) trace.add(at.toString());
				// A branch that was in flight where this way comes in lands here, as the hardware's run has it.
				Address gone = arrived.get(at);
				if (gone != null) {
					boolean pending = java.util.Arrays.stream(set).anyMatch(java.util.Objects::nonNull);
					if (!pending && !inside(gone, region)) { if (lifting != LISTED) leftClear(lifting, gone); return new Run(trace, "continues at " + gone, null); }
					insn = decode(gone);
					continue;
				}
				boolean called = false;
				List<Landing> own = lifting == LISTED ? landingsAt(at) : landAt.getOrDefault(at, List.of());
				List<Landing> here = own;
				// Another stretch's landings there come first, as they are written (C6000NestedLiftAnalyzer.lift).
				if (outside(at, lifting) && java.util.Arrays.stream(set).anyMatch(java.util.Objects::nonNull)) {
					here = new ArrayList<>(own);
					int early = 0;
					for (Landing land : theirLandings(at, lifting)) {
						Landing held = new Landing(8 + land.slot(), land.kind(), land.target(), land.sure());
						if (held.goesLast()) here.add(held);
						else here.add(early++, held);
						if (met != null) met.slots().add(land.slot());
					}
				}
				// A return lands here if any return latched to land here is set.
				Landing returning = null;
				for (Landing land : here) if (land.kind() == 3 && set[land.slot()] != null && returning == null) returning = land;
				if (landingUse != null && own.stream().filter(land -> land.kind() == 3).count() > 1)
					landingUse.computeIfAbsent(at + "/return", k -> new boolean[2])[own.stream().anyMatch(land -> land.kind() == 3 && set[land.slot()] != null) ? 0 : 1] = true;
				for (Landing land : here) {
					if (land.kind() == 4) {
						// The call beside it, if taken, comes back at its return point, not here.
						if (!called) continue;
						boolean pending = java.util.Arrays.stream(set).anyMatch(java.util.Objects::nonNull);
						if (!pending && !inside(land.target(), region)) { if (lifting != LISTED) leftClear(lifting, land.target()); return new Run(trace, "continues at " + land.target(), null); }
						next = decode(land.target());
						break;
					}
					Instruction branch = set[land.slot()];
					landed(at + "/" + land.slot(), branch != null);
					if (branch == null && landingBare != null && !supposed) landingBare.add(at + "/" + land.slot());
					// Returns that land together, one of them set on every path: the instruction returns,
					// by whichever is (liftPlan, returnsTogether).
					if (branch == null && land.sure() && land.kind() == 3 && returning != null) {
						land = returning;
						branch = set[land.slot()];
					}
					if (branch == null && land.sure()) return Run.unproven("the landing at " + at + " takes its latch as set, and it is not on this path");
					if (branch == null) {
						since[land.slot()] = null;
						from[land.slot()] = null;
						continue;
					}
					set[land.slot()] = null;
					if (landingPath != null && since[land.slot()] != null) {
						landingPath.computeIfAbsent(at + "/" + land.slot(), k -> new HashSet<>()).addAll(since[land.slot()]);
						landingStart.computeIfAbsent(at + "/" + land.slot(), k -> new HashSet<>()).addAll(from[land.slot()]);
					}
					since[land.slot()] = null;
					from[land.slot()] = null;
					boolean others = java.util.Arrays.stream(set).anyMatch(java.util.Objects::nonNull);
					if (land.target() == null && branch.getRegister(0) == null)
						return Run.unproven("a landing at " + at + " reads a register target " + branch + " never latched");
					String where = destination(branch, land.target());
					if (others && (land.kind() == 2 || land.target() == null))
						return Run.unproven("the latched lifting leaves for " + where + " with a branch still to land");
					if (land.kind() == 2) { trace.add("calls " + where); called = true; continue; }
					if (land.target() == null || (!others && !inside(land.target(), region))) {
						if (land.target() != null && lifting != LISTED) leftClear(lifting, land.target());
						return new Run(trace, "continues at " + where, null);
					}
					next = decode(land.target());
					break;
				}
				insn = next;
			}
		}

		/** {@code at} lies outside the stretch {@code lifting} plans; nothing does for the listing's own. */
		private boolean outside(Address at, Lifting lifting) {
			return lifting != LISTED && (at.compareTo(lifting.first().getMinAddress()) < 0 || at.compareTo(lifting.last()) > 0);
		}

		/** The listing's landings at {@code at} but those an earlier lifting of {@code lifting}'s own branches left there. */
		private List<Landing> theirLandings(Address at, Lifting lifting) {
			List<Landing> theirs = new ArrayList<>();
			for (Landing held : landingsAt(at)) {
				Instruction branch = held.kind() == 4 ? null : latchedBranch(listing.getInstructionAt(at), held.slot());
				boolean own = false;
				for (Latch latch : lifting.latches()) {
					if (branch != null) { own |= latch.branch().getMinAddress().equals(branch.getMinAddress()); continue; }
					Instruction listed = listing.getInstructionAt(latch.branch().getMinAddress());
					own |= listed != null && C6000PacketStagingAnalyzer.inert(listed) && field(listed, "c_latch_t") == held.slot() &&
						(held.kind() == 4 || java.util.Objects.equals(latch.target(), held.target()));
				}
				if (!own) theirs.add(held);
			}
			return theirs;
		}

		/** Why the last waysIn that did not hold failed. */
		private String wayFailed;
		/** For {@link #compare}: what runs before the stretch on the way in it is asked about, and its jump's index there or -1. */
		private List<Instruction> way;
		private int wayJump = -1;
		/** Follow the branches in that jump's delay slots, in flight where it goes. */
		private boolean wayFlights;
		/** Of the outcome being compared: those that are taken; and where the hardware landed them, by the instruction they land behind. */
		private List<Flight> arriving = List.of();
		private Map<Address, Address> arrived = new HashMap<>();

		/**
		 * Runs the plan once more for every jump into {@code first}, the stretch's start or a label in it, with what runs before that jump and in its
		 * delay slots, and once with nothing known where a function or an entry point is there. The comparison itself
		 * knows only the code physically before {@code first}: where that code leaves a predicate zero, a branch
		 * on it seems to go always, though another way in may bring the other value (SPRUFE8B 3.6). The runs add
		 * to landingUse, so a landing is taken as sure only where it is on every way. False where one of them
		 * cannot be followed or runs otherwise: then no landing is shown to be. {@code start} and {@code stop} are the
		 * stretch's first and last instruction.
		 */
		private boolean waysIn(Instruction first, Instruction outer, Lifting lifting, Instruction start, Address stop) {
			List<List<Instruction>> paths = new ArrayList<>();
			List<Integer> jumps = new ArrayList<>();
			Address at = first.getMinAddress();
			if (program.getSymbolTable().isExternalEntryPoint(at) || program.getFunctionManager().getFunctionAt(at) != null) {
				paths.add(List.of());
				jumps.add(-1);
			}
			for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
				if (!ref.getReferenceType().isJump()) continue;
				// A jump of the stretch itself to a label in it is one the runs from its start have.
				if (!first.equals(start) && ref.getFromAddress().compareTo(start.getMinAddress()) >= 0 &&
					ref.getFromAddress().compareTo(stop) <= 0) continue;
				Instruction jump = entering(listing.getInstructionAt(ref.getFromAddress()), at);
				List<Instruction> slots = jump == null || !transfer(jump) ? null : window(jump);
				List<Instruction> path = new ArrayList<>();
				if (slots != null) {
					path.addAll(before(jump));
					jumps.add(path.size());
					path.add(jump);
					path.addAll(slots);
				}
				else jumps.add(-1);
				paths.add(path);
				// Where another branch may land before the jump does, the jump lands in the code that one went to, and what runs
				// there is not followed: a way in with nothing known, whatever the listing has made of the two so far.
				if (slots != null && overtaken(path, path.indexOf(jump))) {
					paths.add(List.of());
					jumps.add(-1);
				}
			}
			boolean followed = true;
			try {
				for (int k = 0; k < paths.size(); k++) {
					way = paths.get(k);
					wayJump = jumps.get(k);
					// Where a branch in flight at the target cannot be followed, or the lifting does not have it: without.
					wayFlights = true;
					if (compare(first, outer, null, lifting) == null) continue;
					wayFlights = false;
					String why = compare(first, outer, null, lifting);
					if (why == null) continue;
					followed = false;
					wayFailed = "come in at from " + (wayJump < 0 ? "a jump that cannot be followed" : way.get(wayJump).getMinAddress()) + ", " + why;
				}
			}
			finally {
				way = null;
				wayJump = -1;
				wayFlights = false;
				arriving = List.of();
				arrived = new HashMap<>();
			}
			return followed;
		}

		/**
		 * A branch of {@code path} issued before the jump at {@code at} may go together with it and land first: the jump then lands in the
		 * code that branch went to, behind instructions that are not on {@code path} (SPRUFE8B 4.2.6). Not where the jump going
		 * shows that the branch did not.
		 */
		private boolean overtaken(List<Instruction> path, int at) {
			int[] cycles = issueCycles(path);
			List<PredicateFact> facts = new ArrayList<>();
			addFact(facts, at, path.get(at), true);
			for (int i = 0; i < at; i++) {
				if (!transfer(path.get(i)) || cycles[i] >= cycles[at] || cycles[i] + 1 + DELAY_CYCLES <= cycles[at]) continue;
				// A call that goes is complete before the jump could issue: nothing of the caller's is in flight in a callee (SPRAB89B 3.1.4).
				Instruction listed = listing.getInstructionAt(path.get(i).getMinAddress());
				if (listed != null && (C6000PacketStagingAnalyzer.flow(listed).isCall() || latchedCall(listed)) ||
					Boolean.FALSE.equals(localTarget(path.get(i)))) continue;
				Boolean goes = executes(path, i, facts);
				if (goes == null) goes = decided(path, i, facts, 0);
				if (goes == null) {
					// Or, the other way round, where that branch going shows that the jump does not.
					List<PredicateFact> other = new ArrayList<>();
					addFact(other, i, path.get(i), true);
					if (Boolean.FALSE.equals(decided(path, at, other, 0))) continue;
				}
				if (!Boolean.FALSE.equals(goes)) return true;
			}
			return false;
		}

		private String compare(Instruction first, Instruction outer, Proposal proposal, Lifting lifting) {
			differs = false;
			unprovenLink = null;
			List<Instruction> stretch = new ArrayList<>();
			long end = Math.max(windowEnd(first), windowEnd(outer));
			if (windowEnd(first) < 0 || windowEnd(outer) < 0) return "a delay window there is incomplete";
			Instruction current = first;
			while (current != null && current.getMinAddress().getOffset() < end) {
				if (stretch.size() > 4 * MAX_WINDOW) return "its nested windows are too long to compare";
				stretch.add(current);
				if (transfer(current)) {
					long e = windowEnd(current);
					if (e < 0) return "the window of " + current + " at " + current.getMinAddress() + " is incomplete";
					end = Math.max(end, e);
				}
				current = next(current);
			}
			if (current == null) return "the code after its windows does not decode";
			// At a call's return point the callee ran last, not the code before it in address order.
			// Or, for one way into the stretch (waysIn), what runs on that way. Where only jumps come to it, the code before it
			// always leaves, so it runs on no way in and shows nothing: each jump's own way is run by waysIn.
			List<Instruction> path = new ArrayList<>(way != null ? way : calledBack(first) || onlyJumpedInto(first) ? List.of() : before(first));
			int base = path.size();
			path.addAll(stretch);
			Map<Address, Integer> index = new HashMap<>();
			List<Integer> predicated = new ArrayList<>();
			List<Address> returns = new ArrayList<>();
			for (int i = 0; i < path.size(); i++) {
				Instruction insn = path.get(i);
				if (i >= base) index.put(insn.getMinAddress(), i);
				if (!transfer(insn)) continue;
				if (i >= base && predicate(insn) != null) predicated.add(i);
				// A call of the look-back too, and a latched one, whose call the listing has on its landing:
				// what the callee returns is no value written before it.
				Instruction listed = listing.getInstructionAt(insn.getMinAddress());
				if (listed != null && (C6000PacketStagingAnalyzer.flow(listed).isCall() || latchedCall(listed))) returns.add(insn.getMinAddress());
			}
			if (predicated.size() > MAX_PATH_TRANSFERS) return "it has too many predicated transfers to compare";
			Stretch region = new Stretch(first.getMinAddress(), current.getMinAddress(), path, index, predicated, returns);
			// The listing may already lift this stretch by latched branches.
			if (proposal == null && lifting == null && listed(first, current.getMinAddress())) lifting = LISTED;

			segCycles = issueCycles(path);
			// Branches in the delay slots of the jump this way comes in by are still in flight at its target.
			List<Integer> pending = new ArrayList<>();
			if (way != null && wayJump >= 0 && wayFlights)
				for (int i = wayJump + 1; i < base; i++) if (transfer(path.get(i))) pending.add(i);
			List<Integer> passed = passed(path, base);
			// Predicated transfers the hardware issues beyond the stretch while a branch is in flight,
			// found as the runs reach them; nothing is known about their predicates, so both outcomes run.
			List<Instruction> beyond = new ArrayList<>();
			for (int mask = 0; mask < 1 << (pending.size() + predicated.size() + beyond.size()); mask++) {
				// One outcome per predicated transfer, kept only when its predicates can agree.
				Map<Address, Boolean> taken = new HashMap<>();
				for (int v = 0; v < beyond.size(); v++) taken.put(beyond.get(v).getMinAddress(), (mask >> pending.size() + predicated.size() + v & 1) != 0);
				segTaken = taken;
				List<PredicateFact> facts = new ArrayList<>();
				// The jump this way comes in by was taken.
				if (way != null && wayJump >= 0) addFact(facts, wayJump, path.get(wayJump), true);
				for (int i : passed) addFact(facts, i, path.get(i), false);
				boolean consistent = true;
				arriving = new ArrayList<>();
				for (int v = 0; v < pending.size() && consistent; v++) {
					int i = pending.get(v);
					Instruction insn = path.get(i);
					boolean value = (mask >> v & 1) != 0;
					Boolean forced = predicate(insn) == null ? Boolean.TRUE : holds(region, i, facts);
					consistent = forced == null || forced == value;
					if (!consistent) break;
					taken.put(insn.getMinAddress(), value);
					addFact(facts, i, insn, value);
					if (!value) continue;
					// Where it goes is another stretch's lifting to say: only a jump to a known place is followed. With
					// a link written on the way it may be a call (here, and at its landing in the hardware's run).
					var flow = C6000PacketStagingAnalyzer.flow(insn);
					if (index.containsKey(insn.getMinAddress()) || flow.isCall() || insn.getRegister(0) != null || latchedCall(insn) ||
						C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows().length != 1 || Boolean.FALSE.equals(localTarget(insn)) ||
						path.subList(i + 1, base).stream().anyMatch(w -> !transfer(w) && definesLink(w, program.getRegister("B3"))))
						return "a branch in flight where it is come in at cannot be followed";
					arriving.add(new Flight(segCycles[i] + 1 + DELAY_CYCLES - segCycles[base], insn));
				}
				for (int v = 0; v < predicated.size() && consistent; v++) {
					int i = predicated.get(v);
					boolean value = (mask >> pending.size() + v & 1) != 0;
					Boolean forced = holds(region, i, facts);
					consistent = forced == null || forced == value;
					taken.put(path.get(i).getMinAddress(), value);
					addFact(facts, i, path.get(i), value);
				}
				if (!consistent) continue;
				undecided = null;
				Run hardware = hardware(first, region, taken, facts);
				if (undecided != null) {
					if (pending.size() + predicated.size() + beyond.size() >= MAX_PATH_TRANSFERS) return "it has too many predicated transfers to compare";
					beyond.add(undecided);
					mask = -1; // start over with one more outcome
					continue;
				}
				if (hardware.unproven() != null) return hardware.unproven();
				if (landedBehind != null) continue; // planning: only where the hardware lands each branch
				Run lifted = proposal != null ? proposed(first, region, taken, facts, proposal) :
					lifting != null ? latched(first, region, taken, facts, lifting) : lifted(first, region, taken, facts);
				if (lifted.unproven() != null) return lifted.unproven();
				if (!hardware.trace().equals(lifted.trace()) || !hardware.exit().equals(lifted.exit())) {
					differs = true;
					return difference(region, taken, hardware, lifted);
				}
			}
			return null;
		}

		/**
		 * The predicated jumps of {@code path} before {@code base} that did not go, or control would have left before {@code base}: the code
		 * goes on in address order where they land, and nothing comes in behind them.
		 */
		private List<Integer> passed(List<Instruction> path, int base) {
			List<Integer> passed = new ArrayList<>();
			int end = way != null ? wayJump : base;
			for (int i = 0; i < end; i++) {
				Instruction branch = path.get(i);
				if (!transfer(branch) || predicate(branch) == null || segCycles[i] + 1 + DELAY_CYCLES > segCycles[end]) continue;
				Address[] flows = C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows();
				Instruction listed = listing.getInstructionAt(branch.getMinAddress());
				// One that may be a call comes back behind itself; one to where the path goes on anyway shows nothing.
				if (branch.getRegister(0) != null || flows.length != 1 || listed == null || C6000PacketStagingAnalyzer.flow(listed).isCall() || latchedCall(listed) ||
					!Boolean.TRUE.equals(localTarget(branch))) continue;
				boolean alone = true;
				for (int j = i + 1; j < path.size() && j <= end && alone; j++) {
					Instruction insn = path.get(j);
					alone = !insn.getMinAddress().equals(flows[0]) && (j == end || !entered(insn)) &&
						(segCycles[j] >= segCycles[i] + 1 + DELAY_CYCLES || transfer(insn) || !definesLink(insn, program.getRegister("B3")));
				}
				if (alone) passed.add(i);
			}
			return passed;
		}

		/** The outcome being compared and its issue cycles, for {@link #segment}. */
		private int[] segCycles;
		private Map<Address, Boolean> segTaken;

		/** The facts that still hold at {@code i}: a callee may change any predicate register, so none crosses a call's return. */
		private List<PredicateFact> factsFor(Stretch region, int i, List<PredicateFact> facts) {
			if (region.returns().isEmpty()) return facts;
			int segment = segment(region, i);
			List<PredicateFact> kept = new ArrayList<>();
			for (PredicateFact fact : facts) if (segment(region, fact.index()) == segment) kept.add(fact);
			return kept;
		}

		/** False where the branch at {@code at} is latched and no instruction {@code path} issues before it lands carries its landing. */
		private boolean landsOn(List<Instruction> path, int at) {
			Instruction listed = listing.getInstructionAt(path.get(at).getMinAddress());
			if (listed == null || !C6000PacketStagingAnalyzer.inert(listed)) return true;
			int slot = field(listed, "c_latch_t");
			for (int i = at + 1; i < path.size() && segCycles[i] < segCycles[at] + 1 + DELAY_CYCLES; i++)
				for (Landing land : landingsAt(path.get(i).getMinAddress())) if (land.slot() == slot) return true;
			return false;
		}

		/** The calls taken on this path that have landed by the cycle {@code i} issues (SPRUFE8B 3.5, 4.2.6): the callee may change any predicate register. */
		private int segment(Stretch region, int i) {
			int count = 0;
			for (Address call : region.returns()) {
				Integer at = region.index().get(call);
				int c = at != null ? at : lookBack(region, call);
				if (c < 0) continue;
				Instruction insn = region.path().get(c);
				// A predicated call of the look-back, whose outcome no run decides, is taken to have gone, but not a
				// latched one that nothing on this path lands: the listing has its call on another way.
				Boolean known = segTaken == null ? null : segTaken.get(call);
				if (at == null && known == null && segCycles != null && predicate(insn) != null && !landsOn(region.path(), c)) continue;
				boolean go = predicate(insn) == null || (at == null ? !Boolean.FALSE.equals(known) : Boolean.TRUE.equals(known));
				if (go && segCycles != null && segCycles[i] >= segCycles[c] + 1 + DELAY_CYCLES) count++;
			}
			return count;
		}

		/** The path index of look-back instruction {@code at}; -1 when not on the path. */
		private static int lookBack(Stretch region, Address at) {
			List<Instruction> path = region.path();
			for (int k = 0; k < path.size(); k++) if (path.get(k).getMinAddress().equals(at)) return k;
			return -1;
		}

		/** A latched branch whose own landing is a call's (c6000.sinc Land kind 2). */
		private boolean latchedCall(Instruction listed) {
			if (!C6000PacketStagingAnalyzer.inert(listed)) return false;
			int slot = field(listed, "c_latch_t");
			Instruction at = listed;
			for (int n = 0; at != null && n <= 2 * MAX_WINDOW; n++, at = next(at))
				for (Landing land : landingsAt(at.getMinAddress()))
					if (land.slot() == slot) return land.kind() == 2;
			return false;
		}

		/** {@code insn} is where a call returns, as the listing's fall-through override from that call records it. */
		private boolean calledBack(Instruction insn) {
			for (Reference ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress())) {
				if (!ref.getReferenceType().isFallthrough() || ref.getSource() != ghidra.program.model.symbol.SourceType.USER_DEFINED) continue;
				Instruction from = listing.getInstructionAt(ref.getFromAddress());
				if (from != null && !adjacent(from, insn) && (C6000PacketStagingAnalyzer.flow(from).isCall() || latchedCall(from))) return true;
			}
			return false;
		}

		/** Every call the listing has come back to {@code insn} stands from {@code start} to {@code stop}. */
		private boolean calledBackFrom(Instruction insn, Address start, Address stop) {
			for (Reference ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress()))
				if (ref.getReferenceType().isFallthrough() && ref.getSource() == ghidra.program.model.symbol.SourceType.USER_DEFINED &&
					(ref.getFromAddress().compareTo(start) < 0 || ref.getFromAddress().compareTo(stop) > 0)) return false;
			return true;
		}

		/** False when a predicate known on this path keeps {@code insn} from running. */
		private boolean runs(Instruction insn, Stretch region, List<PredicateFact> facts) {
			Integer i = region.index().get(insn.getMinAddress());
			if (i == null || predicate(insn) == null) return true;
			return holds(region, i, facts) != Boolean.FALSE;
		}

		/**
		 * Whether the predicate of path instruction {@code i} holds on this path: from another
		 * transfer's outcome on the same stable register, or else from the last write to that register
		 * that lands before it reads it, when that write runs and its p-code gives a constant. Null when
		 * neither decides it. Nothing is carried across a call's return.
		 */
		private Boolean holds(Stretch region, int i, List<PredicateFact> facts) {
			return holds(region, i, facts, 0);
		}

		/** What {@link #holds} gave for one path, under the outcomes and timing then in force. */
		private record HoldsKey(int i, int depth, List<PredicateFact> facts, Map<Address, Boolean> taken) {}
		private Stretch holdsRegion;
		private int holdsSize;
		private int[] holdsCycles;
		private final Map<HoldsKey, Boolean> holdsMemo = new HashMap<>();

		private Boolean holds(Stretch region, int i, List<PredicateFact> facts, int depth) {
			List<Instruction> path = region.path();
			// A path still being timed (timedPath) changes under the walk: not kept.
			if (path == timedPath) return holdsUncached(region, i, facts, depth);
			if (region != holdsRegion || path.size() != holdsSize || segCycles != holdsCycles) {
				holdsMemo.clear();
				holdsRegion = region;
				holdsSize = path.size();
				holdsCycles = segCycles;
			}
			HoldsKey key = new HoldsKey(i, depth, List.copyOf(facts), segTaken == null ? null : new HashMap<>(segTaken));
			if (holdsMemo.containsKey(key)) return holdsMemo.get(key);
			Boolean value = holdsUncached(region, i, facts, depth);
			holdsMemo.put(key, value);
			return value;
		}

		private Boolean holdsUncached(Stretch region, int i, List<PredicateFact> facts, int depth) {
			Boolean value = holdsDirect(region, i, facts, depth);
			if (value != null || depth > MAX_VALUE_DEPTH) return value;
			// Else from what is known of the register's value: zero where a fact on the same value says
			// so, or where the write it holds gives zero from inputs known to be zero.
			String p = predicate(region.path().get(i));
			Boolean zero = zeroAt(region, i, program.getRegister(p.replace("!", "")), facts, depth + 1);
			return zero == null ? null : zero == p.startsWith("!");
		}

		/** How deep {@link #zeroAt} and {@link #valueOrigin} follow writes and predicates back. */
		private static final int MAX_VALUE_DEPTH = 4;

		/**
		 * Whether {@code register} is zero where path instruction {@code i} reads it: TRUE or FALSE where a
		 * predicate outcome on the same value ({@link #valueOrigin}) says so, or where the last write that runs
		 * leaves a constant, copies a value known either way, or gives zero with an input known to be zero
		 * ({@code AND A4,A10,A0} with A10 zero). Null when not known. Nothing is followed across a call.
		 */
		private Boolean zeroAt(Stretch region, int i, Register register, List<PredicateFact> facts, int depth) {
			if (register == null || depth > MAX_VALUE_DEPTH) return null;
			List<Instruction> path = region.path();
			int[] cycles = issueCycles(path);
			long[] mine = valueOrigin(region, cycles, register, i, facts, depth);
			for (PredicateFact fact : factsFor(region, i, facts)) {
				if (fact.index() < 0 || fact.index() >= path.size()) continue;
				Register theirs = program.getRegister(fact.predicate().replace("!", ""));
				if (mine != null && java.util.Arrays.equals(mine, valueOrigin(region, cycles, theirs, fact.index(), facts, depth)))
					return fact.taken() == fact.predicate().startsWith("!");
			}
			Set<Integer> skipped = cutOut(path, cycles, i, facts);
			while (true) {
				int last = lastWrite(path, cycles, register, i, skipped);
				if (last < 0 || segment(region, last) != segment(region, i)) return null;
				Instruction writer = path.get(last);
				Boolean runs = predicate(writer) == null ? Boolean.TRUE : holds(region, last, facts, depth + 1);
				if (runs == null) return null;
				if (!runs) { skipped.add(last); continue; }
				if (loadDestination(writer) != null) return null;
				Long written = constantWrite(writer, register);
				if (written != null) return written == 0;
				Register source = copied(writer, register);
				if (source != null) return zeroAt(region, last, source, facts, depth + 1);
				// Its own guard only says whether it runs (runs, above), not what it writes.
				String guard = predicate(writer);
				Register guarding = guard == null ? null : program.getRegister(guard.replace("!", ""));
				for (Object input : C6000PacketStagingAnalyzer.hardware(writer).getInputObjects()) {
					if (!(input instanceof Register r) || r.getMinimumByteSize() != 4 || overlaps(r, register) ||
						guarding != null && overlaps(r, guarding)) continue;
					if (!Boolean.TRUE.equals(zeroAt(region, last, r, facts, depth + 1))) continue;
					Long value = withZero(writer, register, r);
					if (value != null) return value == 0;
				}
				return null;
			}
		}

		/** A 32-bit value for input {@code j} of sample {@code s}, different per input. */
		private static long mixed(int s, int j) {
			int x = s * 0x9e3779b9 + (j + 1) * 0x85ebca6b;
			x ^= x >>> 16; x *= 0x7feb352d; x ^= x >>> 15; x *= 0x846ca68b; x ^= x >>> 16;
			return x & 0xffffffffL;
		}

		/** Samples for the inputs {@link #withZero} does not know. */
		private static final long[] OTHER_INPUTS = { 0, 0xffffffffL, 0x5a5aa5a7L };

		/**
		 * What {@code insn} writes to {@code register} with {@code zero} at zero, where that is the same
		 * whatever its other register inputs hold (sampled together at 0, all ones and a mixed pattern, as
		 * {@link #copiedFrom} tells a copy, apart at two values of their own, and together at each of the
		 * instruction's constants and its neighbours, where a comparison with it turns); else null.
		 */
		private Long withZero(Instruction insn, Register register, Register zero) {
			List<Register> others = new ArrayList<>();
			for (Object input : C6000PacketStagingAnalyzer.hardware(insn).getInputObjects())
				if (input instanceof Register r && r.getMinimumByteSize() == 4 && !overlaps(r, zero) && !others.contains(r)) others.add(r);
			// CMPEQ 1,A0,B0 gives 0 at every sample but 1.
			List<Long> shared = new ArrayList<>();
			for (long v : OTHER_INPUTS) shared.add(v);
			for (Object input : C6000PacketStagingAnalyzer.hardware(insn).getInputObjects())
				if (input instanceof ghidra.program.model.scalar.Scalar k)
					for (long d = -1; d <= 1; d++) shared.add((k.getValue() + d) & 0xffffffffL);
			Long value = null;
			// The shared samples, then samples where each input holds its own value: with one value in all
			// of them, A4 - A3 would read as the constant zero.
			for (int s = 0; s < shared.size() + 2; s++) {
				Map<Register, long[]> known = new HashMap<>();
				known.put(zero, new long[] { 0, FULL });
				for (int j = 0; j < others.size(); j++)
					known.put(others.get(j), new long[] { s < shared.size() ? shared.get(s) : mixed(s, j), FULL });
				Long one = constantWrite(insn, register, known);
				if (one == null || value != null && !one.equals(value)) return null;
				value = one;
			}
			return value;
		}

		/**
		 * Like {@link #origin}, also through predicated writes whose predicate this path decides: past one
		 * that does not run, and through a copy that does. Null across a call or where two writes land together.
		 */
		private long[] valueOrigin(Stretch region, int[] cycles, Register from, int i, List<PredicateFact> facts, int depth) {
			List<Instruction> path = region.path();
			Register held = from;
			int at = i;
			for (int step = 0; step < 8; step++) {
				Set<Integer> skipped = cutOut(path, cycles, at, facts);
				while (true) {
					int last = lastWrite(path, cycles, held, at, skipped);
					if (last == TIED) return null;
					// Written nowhere on the path since it began or since the last call taken came back: what it
					// held then, the same value for every read in that segment.
					if (last < 0 || segment(region, last) != segment(region, at))
						return new long[] { held.getAddress().getOffset(), -1, segment(region, at) };
					Instruction writer = path.get(last);
					Boolean runs = predicate(writer) == null ? Boolean.TRUE : depth > MAX_VALUE_DEPTH ? null : holdsDirect(region, last, facts, depth + 1);
					if (runs == null) return new long[] { held.getAddress().getOffset(), last, -1 };
					if (!runs) { skipped.add(last); continue; }
					Register source = loadDestination(writer) != null ? null : copied(writer, held);
					if (source == null) return new long[] { held.getAddress().getOffset(), last, -1 };
					held = source;
					at = last;
					break;
				}
			}
			return null;
		}

		private Boolean holdsDirect(Stretch region, int i, List<PredicateFact> facts, int depth) {
			List<Instruction> path = region.path();
			List<PredicateFact> known = factsFor(region, i, facts);
			Boolean value = executes(path, i, known);
			if (value != null) return value;
			String p = predicate(path.get(i));
			Register register = program.getRegister(p.replace("!", ""));
			int[] cycles = issueCycles(path);
			// Another transfer's outcome on a register that holds the same value: both are copies of
			// one write (MV A4,A1 and MV A4,A2 at entry; issue #114).
			long[] mine = origin(path, cycles, register, i);
			for (PredicateFact fact : known) {
				Register theirs = program.getRegister(fact.predicate().replace("!", ""));
				if (java.util.Arrays.equals(mine, origin(path, cycles, theirs, fact.index())))
					return (fact.taken() != fact.predicate().startsWith("!")) != p.startsWith("!");
			}
			Set<Integer> skipped = cutOut(path, cycles, i, facts);
			while (true) {
				int last = lastWrite(path, cycles, register, i, skipped);
				if (last == TIED && depth < 3 && skipTied(path, cycles, register, i, skipped, w -> {
					Boolean runs = executes(path, w, known);
					return runs != null ? runs : holds(region, w, facts, depth + 1);
				})) continue;
				if (last < 0 || segment(region, last) != segment(region, i)) return null;
				// Whether a predicated write runs is the same question one step back.
				Boolean runs = predicate(path.get(last)) == null ? Boolean.TRUE : executes(path, last, known);
				if (runs == null && depth < 3) runs = holds(region, last, facts, depth + 1);
				if (runs == null) return null;
				if (!runs) { skipped.add(last); continue; }
				Long written = constantWrite(path.get(last), register);
				return written == null ? null : (written != 0) != p.startsWith("!");
			}
		}

		/**
		 * Whether the predicate of path instruction {@code i} holds, like {@link #holds} but on a bare
		 * path: from a fact on a register with the same origin, or from the constant its last write
		 * leaves. Null when undecided, and across a call, which may change any predicate register.
		 */
		private Boolean decided(List<Instruction> path, int i, List<PredicateFact> facts, int depth) {
			Boolean value = executes(path, i, facts);
			if (value != null) return value;
			int[] cycles = issueCycles(path);
			// A call that has not landed by then has changed nothing yet (SPRUFE8B 3.5, 4.2.6), and one that did not go never does (3.6).
			for (int k = 0; k < i; k++) if (isFlow(path.get(k)) && C6000PacketStagingAnalyzer.flow(path.get(k)).isCall() && cycles[i] > cycles[k] + DELAY_CYCLES &&
				executes(path, k, facts) != Boolean.FALSE) return null;
			String p = predicate(path.get(i));
			Register register = program.getRegister(p.replace("!", ""));
			long[] mine = origin(path, cycles, register, i);
			for (PredicateFact fact : facts) {
				if (fact.index() < 0 || fact.index() >= path.size()) continue;
				Register theirs = program.getRegister(fact.predicate().replace("!", ""));
				if (java.util.Arrays.equals(mine, origin(path, cycles, theirs, fact.index())))
					return (fact.taken() != fact.predicate().startsWith("!")) != p.startsWith("!");
			}
			Set<Integer> skipped = new HashSet<>();
			while (true) {
				int last = lastWrite(path, cycles, register, i, skipped);
				if (last == TIED && depth < 3 && skipTied(path, cycles, register, i, skipped, w -> decided(path, w, facts, depth + 1))) continue;
				if (last < 0) return null;
				Boolean runs = predicate(path.get(last)) == null ? Boolean.TRUE : depth < 3 ? decided(path, last, facts, depth + 1) : null;
				if (runs == null) return null;
				if (!runs) { skipped.add(last); continue; }
				Long written = constantWrite(path.get(last), register);
				return written == null ? null : (written != 0) != p.startsWith("!");
			}
		}

		/** The same for the last instruction of a run in issue order, which carries its own cycles. */
		private Boolean decided(List<Instruction> ran, int[] cycles, List<PredicateFact> outcomes) {
			List<Instruction> outerPath = timedPath;
			int[] outerCycles = timedCycles;
			timedPath = ran;
			timedCycles = cycles;
			try {
				return decided(ran, ran.size() - 1, outcomes, 0);
			}
			finally {
				timedPath = outerPath;
				timedCycles = outerCycles;
			}
		}

		/** The same, from nothing before the run's instruction {@code from}. */
		private Boolean decidedSince(List<Instruction> ran, int[] cycles, List<PredicateFact> outcomes, int from) {
			List<PredicateFact> since = new ArrayList<>();
			for (PredicateFact fact : outcomes) if (fact.index() >= from) since.add(new PredicateFact(fact.index() - from, fact.predicate(), fact.taken()));
			return decided(new ArrayList<>(ran.subList(from, ran.size())), java.util.Arrays.copyOfRange(cycles, from, ran.size() + 1), since);
		}

		/**
		 * The path instructions before {@code i} that a transfer taken on this path cuts out: issued from
		 * its landing cycle on and placed before its target, which issues in that cycle instead (SPRUFE8B
		 * 3.5). The path is in address order, so they are on it, but they do not run: a BNOP 4 that is not
		 * taken still fills a window, and the write behind it comes after the landing.
		 */
		private Set<Integer> cutOut(List<Instruction> path, int[] cycles, int i, List<PredicateFact> facts) {
			Set<Integer> out = new HashSet<>();
			if (i <= 0 || i >= path.size()) return out;
			long to = path.get(i).getMinAddress().getOffset();
			for (PredicateFact fact : facts) {
				int b = fact.index();
				if (!fact.taken() || b < 0 || b >= i) continue;
				Instruction branch = path.get(b);
				String op = baseName(branch);
				if (!(op.startsWith("B.") || op.startsWith("BNOP."))) continue;
				Address[] flows = C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows();
				if (flows.length != 1) continue;
				long target = flows[0].getOffset();
				if (target <= branch.getMinAddress().getOffset() || target > to) continue;
				long lands = (long) cycles[b] + 1 + DELAY_CYCLES;
				for (int w = b + 1; w < i; w++)
					if (cycles[w] >= lands && path.get(w).getMinAddress().getOffset() < target) out.add(w);
			}
			return out;
		}

		/** {@link #lastWrite}: the last two writes land in one cycle. */
		private static final int TIED = -2;

		/** The last write to {@code register} that lands before path instruction {@code i} reads it; -1 if none, {@link #TIED} if two land together. */
		private int lastWrite(List<Instruction> path, int[] cycles, Register register, int i, Set<Integer> skipped) {
			int last = -1;
			long lands = Long.MIN_VALUE;
			boolean tie = false;
			for (int w = 0; w < i; w++) {
				if (skipped.contains(w)) continue;
				long at = cycles[w] + resultDelay(path.get(w));
				if (!writes(path.get(w), register) || at >= cycles[i]) continue;
				if (at > lands) { lands = at; last = w; tie = false; }
				else if (at == lands) tie = true;
			}
			return tie ? TIED : last;
		}

		private boolean writes(Instruction insn, Register register) {
			Register load = loadDestination(insn);
			return load != null ? overlaps(load, register) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, register));
		}

		/**
		 * Two writes to one register may land in one cycle when their predicates are opposite (SPRUFE8B
		 * 3.8.8): skip those of the last such cycle that do not run. False when none is known not to.
		 */
		private boolean skipTied(List<Instruction> path, int[] cycles, Register register, int i, Set<Integer> skipped,
				java.util.function.IntFunction<Boolean> runs) {
			long lands = Long.MIN_VALUE;
			List<Integer> tied = new ArrayList<>();
			for (int w = 0; w < i; w++) {
				long at = cycles[w] + resultDelay(path.get(w));
				if (skipped.contains(w) || !writes(path.get(w), register) || at >= cycles[i] || at < lands) continue;
				if (at > lands) tied.clear();
				lands = at;
				tied.add(w);
			}
			tied.removeIf(w -> predicate(path.get(w)) == null || !Boolean.FALSE.equals(runs.apply(w)));
			return skipped.addAll(tied);
		}

		/**
		 * The write that produced the value {@code register} holds when path instruction {@code i}
		 * reads it, followed back through unpredicated copies: {register offset, path index}, with
		 * index -1 for a value from before the path. Two registers with one origin hold one value.
		 */
		private long[] origin(List<Instruction> path, int[] cycles, Register from, int i) {
			// Asked for every outcome of every comparison over the same path: keep the answers.
			if (originPath != path) {
				originPath = path;
				origins.clear();
			}
			long key = from.getAddress().getOffset() << 16 | (i & 0xffff);
			long[] known = origins.get(key);
			if (known == null) origins.put(key, known = originOf(path, cycles, from, i));
			return known;
		}

		private List<Instruction> originPath;
		private final Map<Long, long[]> origins = new HashMap<>();
		private final Map<String, java.util.Optional<Register>> copies = new HashMap<>();

		private long[] originOf(List<Instruction> path, int[] cycles, Register from, int i) {
			Register held = from;
			for (int depth = 0; depth < 8; depth++) {
				final Register register = held;
				int last = lastWrite(path, cycles, register, i, Set.of());
				if (last < 0) {
					// Two at once: the value the first of those two stands for, and no earlier write's. No write landed by then: the
					// value from before the path, whatever has issued and not yet landed (a load issued beside the read, say).
					if (last == TIED) {
						int tied = -1;
						for (int w = 0; w < i; w++) {
							int lands = cycles[w] + resultDelay(path.get(w));
							if (writes(path.get(w), register) && lands < cycles[i] &&
								(tied < 0 || lands > cycles[tied] + resultDelay(path.get(tied)))) tied = w;
						}
						return new long[] { register.getAddress().getOffset(), tied, 1 };
					}
					return new long[] { register.getAddress().getOffset(), -1, 0 };
				}
				Instruction writer = path.get(last);
				Register source = predicate(writer) != null || loadDestination(writer) != null ? null : copied(writer, register);
				if (source == null) return new long[] { register.getAddress().getOffset(), last, 0 };
				held = source;
				i = last;
			}
			return new long[] { held.getAddress().getOffset(), i, 2 };
		}

		/** The register whose whole value {@code insn} leaves in {@code register}, from its p-code; null if it is no copy. */
		private Register copied(Instruction insn, Register register) {
			return copies.computeIfAbsent(insn.getMinAddress() + "/" + register.getName(), k -> java.util.Optional.ofNullable(copiedFrom(insn, register))).orElse(null);
		}

		private Register copiedFrom(Instruction insn, Register register) {
			for (Object input : C6000PacketStagingAnalyzer.hardware(insn).getInputObjects()) {
				if (!(input instanceof Register source) || source.getMinimumByteSize() != 4 || overlaps(source, register)) continue;
				boolean copy = true;
				for (long sample : new long[] { 0x1234567L, 0x7654321fL }) {
					Map<Register, long[]> known = new HashMap<>();
					known.put(source, new long[] { sample, FULL });
					Long out = constantWrite(insn, register, known);
					copy &= out != null && out == sample;
				}
				if (copy) return source;
			}
			return null;
		}

		private static boolean idle(Instruction insn) {
			String op = baseName(insn);
			return op.equals("NOP") || op.equals("CPKT");
		}

		private static boolean inside(Address at, Stretch region) {
			return at.compareTo(region.start()) >= 0 && at.compareTo(region.stop()) < 0;
		}

		private static String destination(Instruction transfer, Address target) {
			return target != null ? target.toString() : "the address in " + transfer.getRegister(0) + " read at " + transfer.getMinAddress();
		}

		private record Flight(long lands, Instruction transfer) {}

		/**
		 * After a comparison: a jump into another function was run with B3 as an earlier call left it,
		 * and that call's callee is not shown to come back through B3. The address is where that call
		 * returned: if B3 still holds it, the function entered returns there and not to the caller.
		 */
		Address unprovenLink;

		private Run hardware(Instruction first, Stretch region, Map<Address, Boolean> taken, List<PredicateFact> facts) {
			Address unproven = null;
			List<String> trace = new ArrayList<>();
			List<Flight> flights = new ArrayList<>(arriving);
			arrived = new HashMap<>();
			Set<Address> issued = new HashSet<>();
			Instruction at = first;
			long cycle = 0;
			// B3 as the instructions run here leave it: a constant written since the last call is a return link.
			Register b3 = program.getRegister("B3");
			Map<Register, long[]> link = new HashMap<>();
			Map<Register, long[]> ret3 = new HashMap<>();
			// The cycle, in this run's count, in which the last load into B3 lands (E5); a load still in
			// flight when a CALLP writes its link in E1 overwrites that link.
			long b3LoadLands = Long.MIN_VALUE;
			// The code before the stretch, reaching back to B3's last write: a link may be set any time
			// before the branch that uses it (issues #106, #129).
			if (reachFor != region) {
				reachFor = region;
				int stretchAt = region.index().getOrDefault(first.getMinAddress(), 0);
				reach = region.path().subList(0, stretchAt).stream().anyMatch(insn -> definesLink(insn, b3)) ? List.of() : linkReach(region.path().get(0));
			}
			List<Instruction> pre = new ArrayList<>(reach);
			pre.addAll(region.path());
			int shift = reach.size();
			List<PredicateFact> preFacts = new ArrayList<>();
			for (PredicateFact fact : facts) preFacts.add(new PredicateFact(fact.index() + shift, fact.predicate(), fact.taken()));
			int start = shift + region.index().getOrDefault(first.getMinAddress(), 0);
			int[] preCycles = issueCycles(pre);
			int from = 0;
			for (int i = 0; i < start; i++) if (transfer(pre.get(i)) && (predicate(pre.get(i)) == null || executes(pre, i, preFacts) != Boolean.FALSE)) {
				from = start;
				for (int j = i + 1; j < start; j++) if (preCycles[j] >= preCycles[i] + 1 + DELAY_CYCLES) { from = j; break; }
				// A call that has returned by then left B3 at its return point, if its callee came back
				// through B3 (issue #105).
				Instruction earlier = listing.getInstructionAt(pre.get(i).getMinAddress());
				ret3.remove(b3);
				unproven = null;
				if (from < start && earlier != null && predicate(earlier) == null && C6000PacketStagingAnalyzer.flow(earlier).isCall() &&
					earlier.getFallThrough() != null && !C6000PacketStagingAnalyzer.inert(earlier)) {
					if (returnsThroughB3(earlier)) ret3.put(b3, new long[] { earlier.getFallThrough().getOffset(), FULL });
					else unproven = earlier.getFallThrough();
				}
			}
			for (int i = from; i < start; i++) {
				Instruction insn = pre.get(i);
				if (entered(insn)) {
					// Entered only where a latched call comes back: B3 is this address on that way in too.
					long[] held = ret3.get(b3);
					if (held == null || held[0] != insn.getMinAddress().getOffset() || !returnPointOnly(insn)) ret3.remove(b3);
				}
				if (transfer(insn) || idle(insn)) continue;
				Register load = loadDestination(insn);
				if (!(load != null ? overlaps(load, b3) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3)))) continue;
				Boolean runs = predicate(insn) == null ? Boolean.TRUE : executes(pre, i, preFacts);
				if (runs == Boolean.FALSE) continue;
				if (load != null) b3LoadLands = Math.max(b3LoadLands, (long) preCycles[i] + resultDelay(insn) - preCycles[start]);
				Long value = load != null || runs == null ? null : constantWrite(insn, b3, ret3);
				if (value == null) ret3.remove(b3);
				else ret3.put(b3, new long[] { value, FULL });
				unproven = null;
			}
			// The stretch's first instruction may itself be a label another path comes in at, with
			// whatever B3 that path has (issue #151).
			if (entered(first)) {
				long[] held = ret3.get(b3);
				if (held == null || held[0] != first.getMinAddress().getOffset() || !returnPointOnly(first)) ret3.remove(b3);
			}
			// What this run issues, behind the code before the stretch, and the outcomes it takes: they may
			// decide a branch beyond the stretch (issue #141).
			List<Instruction> ran = new ArrayList<>(pre.subList(0, start));
			int[] ranCycles = java.util.Arrays.copyOf(preCycles, start + MAX_ISSUED + 1);
			int ranFrom = preCycles[start];
			// What runs behind the last call before the stretch that has come back: nothing older says what a predicate is.
			int behindCall = 0;
			for (int i = 0; i < start; i++)
				if (transfer(pre.get(i)) && C6000PacketStagingAnalyzer.flow(pre.get(i)).isCall())
					for (int j = i + 1; j <= start; j++) if (preCycles[j] > preCycles[i] + DELAY_CYCLES) { behindCall = Math.max(behindCall, j); break; }
			// Where in ran the code this run issues begins.
			int ranStart = start;
			List<PredicateFact> outcomes = new ArrayList<>();
			// Also what is known of the code before the stretch on this way: a call there that did not go hides nothing.
			for (PredicateFact fact : preFacts) if (fact.index() < start) outcomes.add(fact);
			try {
				while (true) {
					// One execute packet, issued in this cycle.
					int span = 1;
					Instruction insn = at;
					while (true) {
						if (!issued.add(insn.getMinAddress())) {
							// A loop: the same code again is only the same run with nothing in flight.
							if (!flights.isEmpty()) return Run.unproven("it loops back to " + insn.getMinAddress() + " with transfers still in flight");
							return new Run(trace, "issues " + insn.getMinAddress() + " again", null);
						}
						if (issuedAny != null) issuedAny.add(insn.getMinAddress());
						if (issued.size() > MAX_ISSUED) return Run.unproven("its windows issue too many instructions to compare");
						if (untimed(program, insn)) return Run.unproven(insn + " at " + insn.getMinAddress() + " has timing outside the cycle model");
						span = Math.max(span, 1 + extraCycles(insn));
						ranCycles[ran.size()] = (int) (ranFrom + cycle);
						ran.add(insn);
						if (transfer(insn)) {
							boolean beyond = !region.index().containsKey(insn.getMinAddress());
							Boolean sure = beyond && predicate(insn) != null ? decided(ran, ranCycles, outcomes) : null;
							if (sure == null && beyond && predicate(insn) != null && behindCall > 0) sure = decidedSince(ran, ranCycles, outcomes, behindCall);
							if (sure != null) taken.put(insn.getMinAddress(), sure);
							// The outcomes were chosen to agree along the addresses; a jump may have passed over a write between two
							// of them. What ran decides then (SPRUFE8B 3.6): the run goes on with the only outcome it can have.
							if (!beyond && predicate(insn) != null) {
								Boolean known = decidedSince(ran, ranCycles, outcomes, ranStart);
								// A result issued before this run, in its first packet or up to a load's delay slots earlier, may
								// land in it: what is known must hold with those instructions counted too (SPRUFE8B 3.4, 4.2.5).
								int inFlight = ranStart;
								while (inFlight > 0 && ranCycles[inFlight - 1] >= ranCycles[ranStart] - DELAY_CYCLES) inFlight--;
								if (known != null && inFlight < ranStart && !known.equals(decidedSince(ran, ranCycles, outcomes, inFlight))) known = null;
								if (known != null && !known.equals(taken.get(insn.getMinAddress()))) {
									int i = region.index().get(insn.getMinAddress());
									taken.put(insn.getMinAddress(), known);
									facts.removeIf(fact -> fact.index() == i);
									addFact(facts, i, insn, known);
								}
							}
							Boolean go = predicate(insn) == null ? Boolean.TRUE : taken.get(insn.getMinAddress());
							if (go != null) addFact(outcomes, ran.size() - 1, insn, go);
							if (go == null) {
								// A predicated transfer in the code a jump went to, issued with a branch still
								// in flight: one more outcome to run, both ways (issue #123).
								if (beyond) undecided = insn;
								return Run.unproven(insn + " at " + insn.getMinAddress() + " issues with transfers in flight, on a predicate this check cannot follow");
							}
							if (beyond && issuedBeyond != null) issuedBeyond.putIfAbsent(insn.getMinAddress(), insn);
							if (go) flights.add(new Flight(cycle + 1 + DELAY_CYCLES, insn));
							// CALLP writes its link, the next execute packet, in E1: B3 on .S2, A3 on .S1 (SPRUFE8B 3.12 CALLP).
							// A load into B3 that lands in that cycle or later leaves B3 its own (a load writes in E5,
							// SPRUFE8B 4.2.5): the link is then not known.
							if (go && baseName(insn).startsWith("CALLP.S2")) {
								Instruction behind = packetAfter(insn);
								if (behind == null || b3LoadLands >= cycle) {
									link.remove(b3);
									ret3.remove(b3);
								}
								else {
									link.put(b3, new long[] { behind.getMinAddress().getOffset(), FULL });
									ret3.put(b3, new long[] { behind.getMinAddress().getOffset(), FULL });
								}
								unproven = null;
							}
						}
						else if (!idle(insn) && runs(insn, region, facts)) {
							trace.add(insn.getMinAddress().toString());
							Register load = loadDestination(insn);
							if (load != null ? overlaps(load, b3) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3))) {
								// Only a write that surely runs, with a value its p-code gives, is known.
								Integer i = region.index().get(insn.getMinAddress());
								boolean sure = predicate(insn) == null || (i != null && holds(region, i, facts) == Boolean.TRUE);
								if (load != null) b3LoadLands = Math.max(b3LoadLands, cycle + resultDelay(insn));
								Long value = load != null || !sure ? null : constantWrite(insn, b3, link);
								if (value == null) link.remove(b3);
								else link.put(b3, new long[] { value, FULL });
								Long r3 = load != null || !sure ? null : constantWrite(insn, b3, ret3);
								if (r3 == null) ret3.remove(b3);
								else ret3.put(b3, new long[] { r3, FULL });
								unproven = null;
							}
						}
						if (!parallelWithNext(insn)) break;
						insn = next(insn);
						if (insn == null) return Run.unproven("an execute packet does not decode");
					}
					long nextCycle = cycle + span;
					Flight landing = null;
					for (Flight flight : flights) if (landing == null || flight.lands() < landing.lands()) landing = flight;
					if (landing != null && landing.lands() <= nextCycle) {
						// The landing cuts idle cycles short and redirects fetch.
						flights.remove(landing);
						Instruction transfer = landing.transfer();
						if (arriving.contains(landing)) {
							// Another stretch's branch: its landing is not this plan's.
							if (link.get(b3) != null) return Run.unproven("a branch in flight where it is come in at lands with a link in B3");
							Address to = C6000PacketStagingAnalyzer.hardware(transfer).getDefaultFlows()[0];
							arrived.put(insn.getMinAddress(), to);
							if (flights.isEmpty() && !inside(to, region)) return new Run(trace, "continues at " + to, null);
							at = decode(to);
							if (at == null) return Run.unproven("the code at " + to + " does not decode");
							cycle = landing.lands();
							continue;
						}
						if (landedBehind != null)
							landedBehind.computeIfAbsent(transfer.getMinAddress(), k -> new LinkedHashMap<>()).put(insn.getMinAddress(), insn);
						Address target = transfer.getRegister(0) != null || C6000PacketStagingAnalyzer.hardware(transfer).getDefaultFlows().length != 1 ? null :
							C6000PacketStagingAnalyzer.hardware(transfer).getDefaultFlows()[0];
						Instruction listed = listing.getInstructionAt(transfer.getMinAddress());
						// A tail call in the listing is a jump here: where its callee returns is B3's to say.
						boolean tail = listed != null && C6000PacketStagingAnalyzer.flow(listed).isCall() &&
							!C6000PacketStagingAnalyzer.flow(listed).hasFallthrough() && !C6000PacketStagingAnalyzer.inert(listed);
						boolean call = listed != null && C6000PacketStagingAnalyzer.flow(listed).isCall() && !tail;
						// A transfer that lands with a fresh link in B3 is a call that returns there, whatever
						// the listing makes of it; one through B3 itself goes where B3 pointed before.
						Address linked = null;
						long[] held = link.get(b3);
						boolean latched = listed != null && C6000PacketStagingAnalyzer.inert(listed);
						// (A latched call is a call whatever it goes through: only its link is asked here.)
						if ((!call || latched) && held != null && (call || !b3.equals(transfer.getRegister(0)))) {
							Address to = transfer.getMinAddress().getNewAddress(held[0] & 0xffffffffL);
							if (!to.equals(target) && listing.getInstructionAt(to) != null) linked = to;
						}
						// A link in B3 makes a call of the transfer whose target comes back through it.
						// Another function does, by the calling convention. Code of this function does
						// only if it branches through B3 before it writes B3 or issues any other
						// transfer: else the link is for some other branch, one still in flight or one
						// the target issues itself (issues #112, #113). Where the listing already says
						// call, that was decided with both arms in view.
						if (linked != null && !call && target != null && Boolean.TRUE.equals(nestLocal(transfer, region.start())) && !returnsThroughLink(target))
							linked = null;
						// A jump to another function's entry runs it to its return through B3. Where B3
						// holds an address in this function, set at any time before, that is where it
						// comes back: a call, though no link was written for it (issues #105, #106).
						long[] old = ret3.get(b3);
						// So does code that is no function yet, where it is shown to leave through B3 as
						// it found it (issue #164).
						if ((!call || latched) && linked == null && old != null && target != null &&
							(Boolean.FALSE.equals(localTarget(transfer)) && program.getFunctionManager().getFunctionAt(target) != null ||
								program.getFunctionManager().getFunctionAt(target) == null && keepsEntryLink(target))) {
							Address to = transfer.getMinAddress().getNewAddress(old[0] & 0xffffffffL);
							Function mine = program.getFunctionManager().getFunctionContaining(transfer.getMinAddress());
							// In this function, or in code no function owns yet: lifted as a tail call, the
							// jump ends the body before the address its link names (issue #155).
							Function owner = program.getFunctionManager().getFunctionContaining(to);
							if (mine != null && (owner == null || owner.equals(mine)) && decode(to) != null) linked = to;
						}
						// With no link of this function in B3 it is the tail call the listing has. Where B3
						// is as an earlier call left it, and that callee is not shown to come back through
						// B3, even that is not known: it is noted for a warning.
						if (!call && linked == null && unproven != null && target != null && program.getFunctionManager().getFunctionAt(target) != null &&
							Boolean.FALSE.equals(localTarget(transfer))) unprovenLink = unproven;
						if (tail && linked == null) call = true;
						// A register branch, not through B3, that lands just before the address B3 holds
						// from before the stretch: the call that link was written for (issue #133).
						if (!call && linked == null && old != null && transfer.getRegister(0) != null && !b3.equals(transfer.getRegister(0))) {
							Instruction after = next(insn);
							if (after != null && after.getMinAddress().getOffset() == (old[0] & 0xffffffffL)) linked = after.getMinAddress();
						}
						// A branch through B3 with no link written for it goes where B3 pointed: a return, though a link another
						// branch uses is written behind it and the listing took it for that branch's.
						if (call && linked == null && b3.equals(transfer.getRegister(0)) && ret3.get(b3) == null) call = false;
						// Code that gives B3 a value of its own before it can return never comes back here: a jump, whatever made a
						// function of it.
						if (call && linked == null && target != null && ret3.get(b3) == null && dropsLink(target)) call = false;
						if (landedAsCall != null) landedAsCall.computeIfAbsent(transfer.getMinAddress(), k -> new HashSet<>()).add(call || linked != null);
						if (call || linked != null) {
							// The callee runs to its return, which needs nothing else in flight.
							if (!flights.isEmpty()) return new Run(trace, "calls " + destination(transfer, target) + " with transfers in flight", null);
							trace.add("calls " + destination(transfer, target));
							// The callee may change any predicate register.
							ran = new ArrayList<>();
							ranStart = 0;
							behindCall = 0;
							outcomes.clear();
							link.clear();
							// It returns where B3 points on this path when known (SPRUFE8B 3.5, 4.2.6); a latched call's listed fall-through is only its next instruction.
							long[] r3 = ret3.get(b3);
							Address b3to = r3 != null ? transfer.getMinAddress().getNewAddress(r3[0] & 0xffffffffL) : null;
							ret3.clear();
							// On a way here that wrote no link, the callee comes back wherever B3 pointed
							// before, which is not known: the listing's return point holds only for the ways
							// that ran the link's write (a jump may have left the call's window before it).
							if (linked == null && b3to == null)
								return Run.unproven(transfer + " at " + transfer.getMinAddress() + " lands as a call on a way that set no link for it");
							Address back = linked != null ? linked : b3to != null && listing.getInstructionAt(b3to) != null ? b3to :
								C6000PacketStagingAnalyzer.inert(listed) ? returnPoint(listed) : listed.getFallThrough();
							if (back == null) return new Run(trace, "does not return", null);
							if (landedBack != null) {
								landedBack.computeIfAbsent(transfer.getMinAddress(), k -> new HashSet<>()).add(back);
								landedBackAt.computeIfAbsent(transfer.getMinAddress() + "/" + insn.getMinAddress(), k -> new HashSet<>()).add(back);
							}
							// The callee returned to where B3 pointed; B3 still holds that address if it came
							// back through B3 itself, and something unknown if through a copy.
							if (returnsThroughB3(transfer)) ret3.put(b3, new long[] { back.getOffset(), FULL });
							else unproven = back;
							at = decode(back);
							cycle = landing.lands();
						}
						else {
							if (target == null) {
								if (flights.isEmpty()) return new Run(trace, "continues at " + destination(transfer, null), null);
								return Run.unproven(transfer + " at " + transfer.getMinAddress() + " lands at a register target with transfers still in flight");
							}
							if (flights.isEmpty() && !inside(target, region)) return new Run(trace, "continues at " + target, null);
							at = decode(target);
							cycle = landing.lands();
						}
						if (at == null) return Run.unproven("code at a landing does not decode");
						if (flights.isEmpty() && !inside(at.getMinAddress(), region))
							return new Run(trace, "continues at " + at.getMinAddress(), null);
						continue;
					}
					at = next(insn);
					if (at == null) return Run.unproven("the code after " + insn.getMinAddress() + " does not decode");
					cycle = nextCycle;
					if (flights.isEmpty() && !inside(at.getMinAddress(), region))
						return new Run(trace, "continues at " + at.getMinAddress(), null);
				}
			}
			catch (MemoryAccessException e) {
				return Run.unproven("a packet's parallel bits cannot be read");
			}
		}

		/**
		 * {@link C6000CallAnalyzer#localTarget}, where the rest of a window that was cut at a nested branch
		 * is in no function yet: it belongs to the function its stretch starts in (issue #136).
		 */
		private Boolean nestLocal(Instruction transfer, Address start) {
			Boolean local = localTarget(transfer);
			Function own = local != null || listing.getFunctionContaining(transfer.getMinAddress()) != null ? null : listing.getFunctionContaining(start);
			Address[] flows = C6000PacketStagingAnalyzer.hardware(transfer).getDefaultFlows();
			if (own == null || transfer.getRegister(0) != null || flows.length != 1) return local;
			Function entered = program.getFunctionManager().getFunctionAt(flows[0]);
			Function owner = entered != null ? entered : listing.getFunctionContaining(flows[0]);
			return owner == null ? null : owner.equals(own);
		}

		/** Every flow into {@code insn}, other than falling in, is the jump of a latched call to its return point here. */
		private boolean returnPointOnly(Instruction insn) {
			Address at = insn.getMinAddress();
			if (program.getSymbolTable().isExternalEntryPoint(at) || program.getFunctionManager().getFunctionAt(at) != null) return false;
			for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
				if (landingsAt(ref.getFromAddress()).stream().noneMatch(land -> land.kind() == 4 && at.equals(land.target()))) return false;
			}
			return true;
		}

		/** Reached other than by falling in: a flow reference from elsewhere, or a function or external entry. */
		private boolean entered(Instruction insn) {
			Address at = insn.getMinAddress();
			if (program.getSymbolTable().isExternalEntryPoint(at) || program.getFunctionManager().getFunctionAt(at) != null) return true;
			for (Reference ref : program.getReferenceManager().getReferencesTo(at))
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return true;
			return false;
		}

		private Run lifted(Instruction first, Stretch region, Map<Address, Boolean> taken, List<PredicateFact> facts) {
			List<String> trace = new ArrayList<>();
			Set<Address> seen = new HashSet<>();
			Instruction insn = listing.getInstructionAt(first.getMinAddress());
			while (true) {
				if (insn == null) return new Run(trace, "has no instruction to lift", null);
				Address at = insn.getMinAddress();
				if (!inside(at, region)) return new Run(trace, "continues at " + at, null);
				if (!seen.add(at)) return new Run(trace, "issues " + at + " again", null);
				Address next = insn.getFallThrough();
				if (transfer(insn)) {
					// A laid window's slots run before the branch; Ghidra lays none that holds a transfer.
					Address last = insn.getMaxAddress().add(insn.getPrototype().getDelaySlotByteCount());
					for (Instruction slot = listing.getInstructionAfter(insn.getMaxAddress());
							slot != null && slot.getMinAddress().compareTo(last) <= 0;
							slot = listing.getInstructionAfter(slot.getMaxAddress())) {
						if (!idle(slot) && runs(slot, region, facts)) trace.add(slot.getMinAddress().toString());
					}
					Boolean go = predicate(insn) == null ? Boolean.TRUE : taken.get(at);
					if (go == null) return Run.unproven(insn + " at " + at + " is lifted on a predicate this check cannot follow");
					if (go) {
						Address target = insn.getRegister(0) != null ? null : liftedTarget(insn);
						if (target == null && insn.getRegister(0) == null)
							return Run.unproven(insn + " at " + at + " has no single lifted target");
						if (C6000PacketStagingAnalyzer.flow(insn).isCall()) {
							trace.add("calls " + destination(insn, target));
							if (next == null) return new Run(trace, "does not return", null);
						}
						else if (target == null || !inside(target, region)) return new Run(trace, "continues at " + destination(insn, target), null);
						else next = target;
					}
				}
				else if (!idle(insn) && runs(insn, region, facts)) trace.add(at.toString());
				if (next == null) return new Run(trace, "stops after " + at, null);
				insn = listing.getInstructionAt(next);
			}
		}

		/** The proposal's lifting: the jump runs straight on, the transfer's window ends at the cut, every other transfer keeps its whole window. */
		private Run proposed(Instruction first, Stretch region, Map<Address, Boolean> taken, List<PredicateFact> facts, Proposal proposal) {
			List<String> trace = new ArrayList<>();
			Set<Address> seen = new HashSet<>();
			Instruction insn = first;
			while (true) {
				if (insn == null) return Run.unproven("the proposed lifting runs into code that does not decode");
				Address at = insn.getMinAddress();
				if (!inside(at, region)) return new Run(trace, "continues at " + at, null);
				if (!seen.add(at)) return new Run(trace, "issues " + at + " again", null);
				Instruction next = next(insn);
				if (transfer(insn) && !at.equals(proposal.jump().getMinAddress())) {
					List<Instruction> slots;
					if (at.equals(proposal.transfer().getMinAddress())) {
						slots = new ArrayList<>();
						for (Instruction slot = next; slot != null && slot.getMaxAddress().compareTo(proposal.cut()) <= 0; slot = next(slot)) slots.add(slot);
					}
					else slots = window(insn);
					if (slots == null) return Run.unproven("the window of " + insn + " at " + at + " is incomplete");
					for (Instruction slot : slots) if (!idle(slot) && runs(slot, region, facts)) trace.add(slot.getMinAddress().toString());
					if (!slots.isEmpty()) next = next(slots.get(slots.size() - 1));
					Boolean go = predicate(insn) == null ? Boolean.TRUE : taken.get(at);
					if (go == null) return Run.unproven(insn + " at " + at + " is lifted on a predicate this check cannot follow");
					if (go) {
						Address target = insn.getRegister(0) != null || C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows().length != 1 ? null : C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows()[0];
						if (target == null && insn.getRegister(0) == null) return Run.unproven(insn + " at " + at + " has no single target");
						if (target == null || !inside(target, region)) return new Run(trace, "continues at " + destination(insn, target), null);
						next = decode(target);
					}
				}
				else if (!transfer(insn) && !idle(insn) && runs(insn, region, facts)) trace.add(at.toString());
				insn = next;
			}
		}

		/** Where Ghidra sends a taken transfer: its one flow reference that is not a fall-through, the primary one if several. */
		private static Address liftedTarget(Instruction insn) {
			Address found = null, primary = null;
			int count = 0;
			for (Reference ref : insn.getReferencesFrom()) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
				count++;
				found = ref.getToAddress();
				if (ref.isPrimary()) primary = found;
			}
			if (count == 0) return C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows().length == 1 ? C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows()[0] : null;
			return count == 1 ? found : primary;
		}

		private String difference(Stretch region, Map<Address, Boolean> taken, Run hardware, Run lifted) {
			StringBuilder when = new StringBuilder();
			for (int i : region.predicated()) {
				Instruction t = region.path().get(i);
				when.append(when.length() == 0 ? "" : ", ").append(t).append(" at ").append(t.getMinAddress())
					.append(taken.get(t.getMinAddress()) ? " taken" : " not taken");
			}
			List<String> h = hardware.trace(), n = lifted.trace();
			int k = 0;
			while (k < h.size() && k < n.size() && h.get(k).equals(n.get(k))) k++;
			String what = k < h.size() || k < n.size() ?
				"the hardware " + (k < h.size() ? step(h.get(k)) : "runs nothing more") + " where native lifting " +
					(k < n.size() ? step(n.get(k)) : "runs nothing more") :
				"the hardware " + hardware.exit() + " where native lifting " + lifted.exit();
			return (when.length() == 0 ? "" : "with " + when + ", ") + what;
		}

		private static String step(String entry) {
			return entry.startsWith("calls ") ? entry : "runs " + entry;
		}

		/** A branch taken: what has issued when it lands, the target it read, and what led there. */
		private record Arrival(Landed landed, Long target, List<PredicateFact> facts, int branchIndex, Constants trace) {}

		/** How many jumps back an entry's own look-back is followed, and how many entering jumps are compared. */
		private static final int ENTRY_DEPTH = 2, ENTRY_PATHS = 4;
		private int entryDepth = ENTRY_DEPTH;

		/**
		 * Code a jump from elsewhere enters is also reached without what the look-back saw before it.
		 * Keep a register constant across {@code label} only when every entering jump arrives with the
		 * same value, or has not written the register since it last passed the label (a loop's back
		 * edge). A call, or a path this cannot follow, leaves nothing known. With {@code only}, nothing
		 * falls into the label: what the entering jumps agree on replaces what the look-back held.
		 * Returns how many cycles after the label issues another transfer of such a jump's window may
		 * still land; code issued before that runs with it in flight, later code only where it is not taken.
		 */
		private long meetEntries(Instruction label, Map<Register, long[]> regs, Constants trace, boolean only) {
			long flying = 0;
			List<Instruction> jumps = new ArrayList<>();
			Boolean external = null;
			boolean hid = false;
			for (Reference ref : program.getReferenceManager().getReferencesTo(label.getMinAddress())) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
				// A jump being tried as one that goes on to where the label's branch goes (threadSplit).
				if (hidden.contains(ref.getFromAddress())) { hid = true; continue; }
				// A latched branch enters where it lands: the look-back follows the branch itself.
				Instruction jump = entering(listing.getInstructionAt(ref.getFromAddress()), label.getMinAddress());
				if (jump == null || ref.getReferenceType().isCall() || entryDepth == 0 || jumps.size() == ENTRY_PATHS ||
					(external == null ? (external = externalEntry(label)) : external)) {
					trace.forget();
					return 0;
				}
				jumps.add(jump);
			}
			if (jumps.isEmpty() && hid && !only) return 0;
			if (jumps.isEmpty()) {
				// A function or program entry, or an address held as data: how it is reached is not known.
				trace.forget();
				return 0;
			}
			Instruction savedVia = viaInsn;
			Address savedReturn = backwardReturn;
			// Only a nested arrival's trace is read back (writtenSince), and only by the level above.
			boolean topLevel = entryDepth == ENTRY_DEPTH;
			entryDepth--;
			try {
				for (Instruction jump : jumps) {
					// Nothing known to merge: another entering jump could only forget nothing.
					if (!only && topLevel && trace.holdsNothing()) break;
					// Only the registers at the landing matter here, whatever else is in flight with the jump.
					boolean saved = targetOnly;
					targetOnly = false;
					Arrival other = arrive(jump, true);
					targetOnly = saved;
					if (other == null) {
						trace.forget();
						return 0;
					}
					// The jump arrives with another transfer of its window still in flight.
					if (only || flying > 0) flying = Math.max(flying, other.landed().flying());
					List<Instruction> issued = other.landed().issued();
					int since = -1;
					for (int i = 0; i < issued.size(); i++) if (issued.get(i).getMinAddress().equals(label.getMinAddress())) since = i;
					if (only) {
						trace.forget();
						for (var entry : other.landed().values().entrySet()) if (entry.getValue()[1] == FULL) regs.put(entry.getKey(), entry.getValue().clone());
						only = false;
						continue;
					}
					// A back edge whose look-back does not reach the label: every instruction from the label
					// to the end of what the jump issues is a superset of the loop body's writes.
					List<Register> body = since < 0 ? writesBetween(label, issued.get(issued.size() - 1)) : null;
					Map<Register, long[]> theirs = other.landed().values();
					for (Register r : new ArrayList<>(regs.keySet())) {
						long[] mine = regs.get(r), value = theirs.get(r);
						if (value != null && value[0] == mine[0] && value[1] == mine[1]) continue;
						boolean written = since >= 0 ? other.trace().writtenSince(r, since) :
							body == null || body.stream().anyMatch(w -> overlaps(w, r));
						if (written) regs.remove(r);
					}
				}
			}
			finally {
				entryDepth++;
				viaInsn = savedVia;
				backwardReturn = savedReturn;
			}
			return flying;
		}

		/**
		 * Set by {@link #recognize}: an address in the branch's own function that B3 holds on the path
		 * falling into a label before the branch, where another way into that label brings something
		 * else. A jump into another function from there returns to that address on one path and to
		 * the caller on another, which one lifting of the jump cannot be (issue #151).
		 */
		Address splitLink;

		private void noteSplitLink(Instruction branch, long[] before, Map<Register, long[]> regs) {
			if (before == null || before[1] != FULL) return;
			long[] after = regs.get(program.getRegister("B3"));
			if (after != null && after[1] == FULL && after[0] == before[0]) return;
			Address to = branch.getMinAddress().getNewAddress(before[0] & 0xffffffffL);
			// Its own code, or code no function owns yet: lifted as a tail jump, the branch ends the
			// body before the address the link names.
			Function mine = program.getFunctionManager().getFunctionContaining(branch.getMinAddress());
			Function owner = program.getFunctionManager().getFunctionContaining(to);
			if (mine == null || owner != null && !owner.equals(mine) || !program.getMemory().contains(to)) return;
			// Where the branch goes gives B3 a new value before anything can leave through it: the
			// link it was entered with, whichever, is never used (an epilogue that reloads B3).
			Address[] flows = C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows();
			if (branch.getRegister(0) == null && flows.length == 1 && dropsEntryLink(flows[0])) return;
			splitLink = to;
		}

		/**
		 * The code in {@code branch}'s own delay slots writes B3 whenever {@code branch} goes: where it lands, B3 holds
		 * that, on whatever path the branch was reached (SPRUFE8B 3.4, 4.2.6), and not {@link #splitLink}.
		 */
		boolean writesLink(Instruction branch) {
			List<Instruction> slots = window(branch);
			if (slots == null) return false;
			Register b3 = program.getRegister("B3");
			List<Instruction> path = new ArrayList<>(List.of(branch));
			path.addAll(slots);
			List<PredicateFact> facts = new ArrayList<>();
			addFact(facts, 0, branch, true);
			for (int i = 1; i < path.size(); i++)
				if (definesLink(path.get(i), b3) && Boolean.TRUE.equals(executes(path, i, facts))) return true;
			return false;
		}

		/** The straight-line code at {@code target} writes B3, without reading it, and the write has landed before its first transfer issues. */
		private boolean dropsEntryLink(Address target) {
			Register b3 = program.getRegister("B3");
			List<Instruction> path = new ArrayList<>();
			for (Instruction insn = decode(target); insn != null && path.size() < 2 * MAX_WINDOW; insn = next(insn)) {
				path.add(insn);
				if (transfer(insn)) break;
			}
			if (path.isEmpty() || !transfer(path.get(path.size() - 1))) return false;
			int[] cycles = issueCycles(path);
			for (int k = 0; k < path.size() - 1; k++) {
				if (!definesLink(path.get(k), b3)) continue;
				int delay = loadDestination(path.get(k)) != null ? 4 : 0;
				if (cycles[path.size() - 1] - cycles[k] > delay) return true;
			}
			return false;
		}

		private Set<Address> hidden = Set.of();

		/**
		 * The jumps into {@code branch} that bring another B3 than the link its function wrote, where
		 * each can go straight on to where {@code branch} goes instead (issue #151). {@code branch} is
		 * an unpredicated jump into another function with nothing but idle cycles in its window, so a
		 * jump that lands on it with nothing else in flight only waits six cycles more and lands at
		 * that function with B3 as it brought it (SPRUFE8B 3.5, 4.2.6): a tail call of its own. With
		 * those jumps taken away, {@code branch} is reached with the one link and is a call. Null
		 * when no set of such jumps makes it one.
		 */
		List<Instruction> threadSplit(Instruction branch) {
			if (recognize(branch) != null || splitLink == null) return null;
			try {
				if (predicate(branch) != null || branch.getRegister(0) != null || C6000PacketStagingAnalyzer.inert(branch)) return null;
				Instruction before = listing.getInstructionBefore(branch.getMinAddress());
				if (before != null && adjacent(before, branch) && parallelWithNext(before)) return null;
				List<Instruction> window = window(branch);
				if (window == null) return null;
				for (Instruction slot : window) if (!idle(slot)) return null;
				List<Instruction> entries = new ArrayList<>();
				for (Reference ref : program.getReferenceManager().getReferencesTo(branch.getMinAddress())) {
					if (!ref.getReferenceType().isJump()) continue;
					Instruction jump = listing.getInstructionAt(ref.getFromAddress());
					// One that lands here alone: no transfer in its window, and it in no other's.
					if (jump == null || C6000PacketStagingAnalyzer.inert(jump) || jump.getRegister(0) != null || !baseName(jump).startsWith("B") ||
						baseName(jump).startsWith("BDEC") || baseName(jump).startsWith("BPOS") ||
						jump.getFlowOverride() != FlowOverride.NONE || nestedTransfer(jump) != null || settled(jump) != jump) continue;
					entries.add(jump);
				}
				// ponytail: every subset of at most ENTRY_PATHS jumps, smallest first.
				if (entries.isEmpty() || entries.size() > ENTRY_PATHS) return null;
				List<Instruction> best = null;
				for (int mask = 1; mask < 1 << entries.size(); mask++) {
					if (best != null && Integer.bitCount(mask) >= best.size()) continue;
					List<Instruction> tried = new ArrayList<>();
					Set<Address> hide = new HashSet<>();
					for (int k = 0; k < entries.size(); k++) if ((mask >> k & 1) != 0) { tried.add(entries.get(k)); hide.add(entries.get(k).getMinAddress()); }
					hidden = hide;
					try {
						if (recognize(branch) != null) best = tried;
					}
					finally {
						hidden = Set.of();
					}
				}
				return best;
			}
			catch (MemoryAccessException e) {
				return null;
			}
		}

		Call recognize(Instruction branch) {
			splitLink = null;
			Arrival arrival = arrive(branch);
			if (arrival == null) return null;
			Landed landed = arrival.landed();
			Long target = arrival.target();
			List<PredicateFact> facts = arrival.facts();
			int branchIndex = arrival.branchIndex();
			Register b3 = program.getRegister("B3");
			Instruction partner = landed.partner();
			if (partner != null && jumpArm(branch, partner)) return null;
			// A B B3 that still holds the caller's link as it issues returns: the link set in its window is the other arm's (SPRUFE8B 3.5, 4.2.6).
			if (partner != null && b3.equals(C6000PacketStagingAnalyzer.hardware(branch).getRegister(0)) && incomingLink(branch, partner)) return null;
			long[] ret = landed.values().get(b3);
			// B3 may also be set on the look-back path.
			if (ret == null || ret[1] != FULL) return null;
			long branchAt = branch.getMinAddress().getOffset();
			long windowEnd = landed.end();
			Address callee = target == null ? null :
				branch.getMinAddress().getNewAddress(target & 0xffffffffL);
			if (callee != null && !program.getMemory().contains(callee)) callee = null;
			if (predicate(branch) != null && partner == null && branch.getRegister(0) == null && ret[0] <= branchAt) {
				// A predicated call needs two fall-throughs, the return and the not-taken path (issue #66).
				backwardReturn = loopReturn(branch, ret[0]);
				return null;
			}
			if (ret[0] < branchAt) {
				// A register call has no native window.
				timedPath = landed.issued();
				timedCycles = landed.cycles();
				try {
					Address loop = partner == null && predicate(branch) == null && branch.getRegister(0) == null &&
						freshLink(landed.issued(), branchIndex, b3, facts) ? loopReturn(branch, ret[0]) : null;
					return loop == null ? null : new Call(null, loop, loop);
				}
				finally {
					timedPath = null;
				}
			}
			// B3 already held the return address when the B read it: a computed jump
			// to the fall-through, not a call (issue #39).
			if (target != null && (target & 0xffffffffL) == (ret[0] & 0xffffffffL)) return null;
			// A call returns to where its caller goes on: right after what this arm issued before it
			// landed, or after what the other arm of its if/else pair issued, where the two join. Only
			// a fetch-packet header, which never issues, may lie before that point.
			if (!joins(branch, windowEnd, ret[0])) {
				Instruction saved = viaInsn;
				Arrival other = partner == null ? null : arrive(partner);
				viaInsn = saved;
				if (other == null || !joins(branch, other.landed().end(), ret[0])) return null;
			}
			return new Call(callee, null, branch.getMinAddress().getNewAddress(ret[0] & 0xffffffffL));
		}

		/** Nothing from {@code branch}'s function entry to it, in address order, writes B3 or is entered from elsewhere, and only {@code partner} transfers. */
		private boolean incomingLink(Instruction branch, Instruction partner) {
			Function function = program.getFunctionManager().getFunctionContaining(branch.getMinAddress());
			if (function == null) return false;
			Register b3 = program.getRegister("B3");
			Instruction insn = listing.getInstructionAt(function.getEntryPoint());
			for (int n = 0; insn != null && n < LOOK_BACK; n++) {
				if (insn.getMinAddress().equals(branch.getMinAddress())) return true;
				if (n > 0 && enteredFromElsewhere(insn)) return false;
				if (transfer(insn) && !insn.getMinAddress().equals(partner.getMinAddress())) return false;
				Register load = loadDestination(insn);
				if (load != null ? overlaps(load, b3) : issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3))) return false;
				insn = next(insn);
			}
			return false;
		}

		/** Where the callee of a recognised call returns to: the address B3 holds when the call lands; else null. */
		Address returnPoint(Instruction branch) {
			Call call = recognize(branch);
			return call == null ? null : call.link();
		}

		/** {@code ret} is {@code end}, or the first instruction past a fetch-packet header at {@code end}. */
		private boolean joins(Instruction near, long end, long ret) {
			return ret == end || ((end & 31) == 28 && headerAt(near, end) && ret == end + 4);
		}

		private Arrival arrive(Instruction branch) {
			return arrive(branch, false);
		}

		/**
		 * The address a register branch reads from its register at E1, before any write in its own
		 * execute packet commits (SPRUFE8B 3.5, Table 4-11), when the look-back proves it; else null.
		 */
		Long issueTarget(Instruction branch) {
			if (branch.getRegister(0) == null || !transfer(branch)) return null;
			Instruction savedVia = viaInsn;
			targetOnly = true;
			try {
				Arrival arrival = arrive(branch, false);
				return arrival == null || arrival.target() == null ? null : arrival.target() & 0xffffffffL;
			}
			finally {
				targetOnly = false;
				viaInsn = savedVia;
			}
		}

		private boolean targetOnly;

		/**
		 * The constant {@code register} holds where {@code insn} reads it at E1, on every way to it the look-back can
		 * follow, however far back it was written; null when that is not proven.
		 */
		Long issueConstant(Instruction insn, Register register) {
			Instruction savedVia = viaInsn;
			targetOnly = true;
			wanted = register;
			try {
				Arrival arrival = arrive(insn, false);
				return arrival == null || arrival.target() == null ? null : arrival.target() & 0xffffffffL;
			}
			finally {
				wanted = null;
				targetOnly = false;
				viaInsn = savedVia;
			}
		}

		/** The register {@link #issueConstant} asks for: a look-back that does not write it is followed farther. */
		private Register wanted;

		/** {@code valuesOnly}: other transfers may issue in the window; only the registers at the landing are wanted. */
		private Arrival arrive(Instruction branch, boolean valuesOnly) {
			return arrive(branch, valuesOnly, true);
		}

		private Arrival arrive(Instruction branch, boolean valuesOnly, boolean throughJump) {
			Map<Register, long[]> regs = new HashMap<>();
			Instruction partner = null;
			List<Instruction> path = lookBack(branch);
			List<Instruction> via = throughJump ? viaJump(branch, path) : null;
			if (via != null) path = via;
			// A link may be set any distance before its branch (issue #129).
			Register link = program.getRegister("B3");
			if (!path.isEmpty() && path.stream().noneMatch(insn -> definesLink(insn, link))) {
				List<Instruction> more = linkReach(path.get(0));
				if (!more.isEmpty()) {
					path = new ArrayList<>(path);
					path.addAll(0, more);
				}
			}
			Register sought = wanted;
			if (sought != null && !path.isEmpty() && path.stream().noneMatch(insn -> !transfer(insn) && writes(insn, sought))) {
				path = new ArrayList<>(path);
				path.addAll(0, writeReach(path.get(0), sought));
			}
			List<Instruction> execution = new ArrayList<>(path);
			int branchIndex = execution.size();
			execution.add(branch);
			int[] issue = issueCycles(execution);
			Constants trace = new Constants(regs);
			// The branch is taken with nothing else in flight. An earlier transfer still in flight is
			// lifted as an immediate jump, so the lifted code reaches the branch only when that one is not
			// taken; the path where both are is the nested-window check's to compare.
			List<PredicateFact> facts = new ArrayList<>();

			// Code a jump from elsewhere enters is also reached without what the look-back saw before it:
			// neither a fall-through fact nor a register constant from before the entry holds there. Before
			// it they do, and say which of the writes that the entries are compared by have run (issue #135).
			boolean[] entered = new boolean[execution.size()];
			for (int i = 0; i < execution.size(); i++)
				entered[i] = !(via != null && i == branchIndex) && enteredFromElsewhere(execution.get(i));
			for (int i = 0; i < path.size(); i++) {
				Instruction insn = path.get(i);
				if (isFlow(insn) && predicate(insn) == null) facts.clear();
				if (via == null && predicate(insn) != null && C6000PacketStagingAnalyzer.flow(insn).isJump() &&
					!C6000PacketStagingAnalyzer.flow(insn).isCall() && !C6000PacketStagingAnalyzer.flow(insn).isTerminal() &&
					!inWindow(insn, branch)) {
					// The straight-line path reaches branch only on this fall-through.
					addFact(facts, i, insn, false);
				}
			}
			// Taken-edge constraints take precedence over speculative physical look-back.
			if (via != null) addFact(facts, slotIndex(path, viaInsn), viaInsn, true);
			addFact(facts, branchIndex, branch, true);
			java.util.Collections.reverse(facts);
			// Each earlier call: the cycle it lands, and the address its callee returns to.
			List<long[]> returns = new ArrayList<>();
			// What an entering jump finds on its own way is kept as it is.
			boolean own = entryDepth == ENTRY_DEPTH;
			int dead = Integer.MAX_VALUE;
			long cut = Long.MAX_VALUE;
			Address cutTo = null;
			for (int i = 0; i < path.size(); i++) {
				Instruction insn = path.get(i);
				if (via == null && entered[i]) dropFacts(facts, i);
				trace.before(issue[i]);
				// A callee may change every register the ABI does not make it preserve. That is done
				// when it returns, before the return point's own writes.
				for (var back = returns.iterator(); back.hasNext();) {
					long[] call = back.next();
					if (call[0] <= issue[i]) { back.remove(); trace.returned(callClobbered(), call[1]); }
				}
				// Also where the label's own instruction does not run on the path that falls in.
				if (entered[i]) {
					// Reached only with another transfer in flight: nothing from there is known until that has
					// landed, or not, before the branch issues (SPRUFE8B 4.2.6; issue #137).
					long[] linkBefore = regs.get(program.getRegister("B3"));
					// Behind the window of a jump or return that always goes nothing falls in: no label before
					// this one is on the way to the branch (SPRUFE8B 4.2.6). What the jumps that enter here
					// find on their own way still is.
					boolean over = dead <= issue[i];
					if (over && own) splitLink = null;
					if (meetEntries(insn, regs, trace, over) > issue[branchIndex] - issue[i]) trace.forget();
					if (!over || !own) noteSplitLink(branch, linkBefore, regs);
					dead = Integer.MAX_VALUE;
				}
				Boolean runs = executes(execution, i, facts);
				// Whether a transfer goes decides what is in flight: look harder for that.
				if (runs == null && isFlow(insn)) runs = decided(execution, i, facts, 0);
				// A transfer in the window of the jump this came in through that goes is still in
				// flight when the jump lands: nothing is known through that jump, and the branch is
				// judged by the code before it alone, as when no jump is followed. One that may go
				// leaves B3 unknown; the path where it does is the nested-window check's to compare,
				// as for a transfer in flight on the straight-line path.
				if (via != null && insn != viaInsn && isFlow(insn) && (predicate(insn) == null || Boolean.TRUE.equals(runs)) && i > slotIndex(path, viaInsn) &&
					!targetOnly && !valuesOnly) return arrive(branch, valuesOnly, false);
				if (Boolean.FALSE.equals(runs)) {
					if (via == null && isFlow(insn) && complementary(insn, branch) &&
						stable(execution, i, branchIndex, predicate(branch), true) &&
						// The other arm is still in flight when this one issues (SPRUFE8B 3.5).
						issue[branchIndex] - issue[i] <= DELAY_CYCLES) partner = insn;
					continue;
				}
				// An earlier jump that goes whenever this branch does, still in flight as it issues,
				// lands inside this branch's delay cycles: from then on the jump's target issues, not
				// the code after the branch (SPRUFE8B 3.5, 4.2.6). A link written after the branch
				// past that point is not its link; one the target writes is.
				// Only on the branch's own predicate: that it goes because the straight line was
				// followed past another jump is a guess about how the branch is reached.
				if (insn != viaInsn && isFlow(insn) && predicate(insn) != null && predicate(insn).equals(predicate(branch)) &&
					stable(execution, i, branchIndex, predicate(branch), true) &&
					!C6000PacketStagingAnalyzer.flow(insn).isCall() && issue[branchIndex] - issue[i] <= DELAY_CYCLES &&
					issue[branchIndex] > issue[i] && issue[i] + 1L + DELAY_CYCLES < cut) {
					cut = issue[i] + 1L + DELAY_CYCLES;
					Address[] to = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
					cutTo = insn.getRegister(0) == null && to.length == 1 ? to[0] : null;
				}
				if (insn != viaInsn && isFlow(insn)) {
					trace.write(issue[i], program.getRegister("B3"), null, i);
					if (C6000PacketStagingAnalyzer.flow(insn).isCall()) {
						Instruction listed = listing.getInstructionAt(insn.getMinAddress());
						// B3 holds the return address afterwards only if the callee came back through B3.
						Address back = listed == null || !returnsThroughB3(listed) ? null : listed.getFallThrough();
						returns.add(new long[] { issue[i] + 1 + DELAY_CYCLES, back == null ? -1 : back.getOffset() });
					}
					// Past the window of a jump or return that always goes, nothing falls through.
					if (!C6000PacketStagingAnalyzer.flow(insn).isCall() && predicate(insn) == null) dead = issue[i] + 1 + DELAY_CYCLES;
				}
				trace.instruction(insn, runs, issue[i], i);
			}

			if (via == null && entered[branchIndex]) dropFacts(facts, branchIndex);

			// SPRUFE8B 3.5 / Tables 4-6 and 4-11: all members of a
			// packet read the same E1 snapshot, before any E1 writer commits.
			trace.before(issue[branchIndex]);
			for (long[] call : returns) if (call[0] <= issue[branchIndex]) trace.returned(callClobbered(), call[1]);
			// A branch reached only by a jump with another transfer in flight does not arrive alone.
			if (entered[branchIndex]) {
				long[] linkBefore = regs.get(program.getRegister("B3"));
				boolean over = dead <= issue[branchIndex];
				if (over && own) splitLink = null;
				long flying = meetEntries(branch, regs, trace, over);
				if (!over || !own) noteSplitLink(branch, linkBefore, regs);
				if (flying > 0 && !targetOnly && !valuesOnly) return null;
			}
			Register source = wanted != null ? wanted : branch.getRegister(0);
			Long target = null;
			if (source != null) {
				long[] value = regs.get(source);
				if (value != null && value[1] == FULL) target = value[0];
			}

			if (targetOnly) return new Arrival(null, target, facts, branchIndex, trace);
			// What the hardware has issued when the branch lands: B3 then is where the callee returns to.
			windowCut = cut;
			windowTarget = cutTo;
			Landed landed;
			try {
				landed = land(branch, execution, issue, branchIndex, regs, trace, facts, partner, valuesOnly);
			}
			finally {
				windowCut = Long.MAX_VALUE;
			}
			if (landed == null) return null;
			return new Arrival(landed, target, facts, branchIndex, trace);
		}

		/** At a label the path that falls in meets the others: what it was followed past holds before it only (issue #135). */
		private static void dropFacts(List<PredicateFact> facts, int label) {
			facts.removeIf(fact -> fact.index() < label);
		}

		/** Every register an instruction from {@code from} to {@code to}, in address order, can write; null when unknown. */
		private List<Register> writesBetween(Instruction from, Instruction to) {
			if (to.getMinAddress().compareTo(from.getMinAddress()) < 0) return null;
			List<Register> writes = new ArrayList<>();
			Instruction insn = from;
			for (int guard = 0; guard < 1024; guard++) {
				if (insn == null) return null;
				writes.addAll(issueWrites(insn));
				Register load = loadDestination(insn);
				if (load != null) writes.add(load);
				if (insn.getMinAddress().compareTo(to.getMinAddress()) >= 0) return writes;
				insn = next(insn);
			}
			return null;
		}

		private List<Register> clobbered;

		/** The registers a callee need not preserve: all but A10-A15 and B10-B15 (C6000 EABI, SPRAB89 3.2). */
		private List<Register> callClobbered() {
			if (clobbered == null) {
				clobbered = new ArrayList<>();
				for (char side : new char[] { 'A', 'B' }) {
					for (int n = 0; n < 32; n++) {
						Register r = n >= 10 && n <= 15 ? null : program.getRegister(side + Integer.toString(n));
						if (r != null) clobbered.add(r);
					}
				}
			}
			return clobbered;
		}

		/**
		 * Reached in ways this cannot see: a function or program entry, or an address something holds as
		 * data, other than a latched branch its own target's, at any byte of {@code insn}.
		 */
		boolean externalEntry(Instruction insn) {
			return entryFact(externalEntries, insn, false);
		}

		/** A jump, branch or call from another address targets {@code insn}, or it is an entry. */
		private boolean enteredFromElsewhere(Instruction insn) {
			return entryFact(enteredElsewhere, insn, true);
		}

		// Both answers ask the database three times for every byte of the instruction (symbol table,
		// function manager, references); the look-backs ask them again for the same instructions on
		// every branch, which made externalEntry the walker's largest source of garbage (about 44% of
		// what recognize() allocates). They depend only on program state: memoize per address and
		// length, cleared on any program change and capped like the other caches. Address keys keep
		// no instruction alive; the values are small cached Integers, so a hit allocates nothing.
		private final Map<Address, Integer> externalEntries = new HashMap<>(), enteredElsewhere = new HashMap<>();
		private long entryStamp = -1;

		private boolean entryFact(Map<Address, Integer> memo, Instruction insn, boolean flowIn) {
			long stamp = program.getModificationNumber();
			if (entryStamp != stamp || externalEntries.size() + enteredElsewhere.size() > 200_000) {
				externalEntries.clear();
				enteredElsewhere.clear();
				entryStamp = stamp;
			}
			int length = insn.getLength();
			Integer known = memo.get(insn.getMinAddress());
			if (known != null && known >> 1 == length) return (known & 1) != 0;
			boolean fact = flowIn ? enteredFromElsewhereNow(insn) : externalEntryNow(insn);
			memo.put(insn.getMinAddress(), length << 1 | (fact ? 1 : 0));
			return fact;
		}

		private boolean externalEntryNow(Instruction insn) {
			for (Address at = insn.getMinAddress(); at.compareTo(insn.getMaxAddress()) <= 0; at = at.next()) {
				if (program.getSymbolTable().isExternalEntryPoint(at) || program.getFunctionManager().getFunctionAt(at) != null) return true;
				for (Reference ref : program.getReferenceManager().getReferencesTo(at)) if (ref.getReferenceType().isData() && !latchedJump(ref)) return true;
			}
			return false;
		}

		/**
		 * {@code ref} is what a latched branch keeps to its own target, as data since it does not go there
		 * itself: the instruction it lands behind has the flow, so that way in is known.
		 */
		private boolean latchedJump(Reference ref) {
			Instruction from = listing.getInstructionAt(ref.getFromAddress());
			if (from == null || !C6000PacketStagingAnalyzer.inert(from) || !transfer(from)) return false;
			for (Reference flow : program.getReferenceManager().getReferencesTo(ref.getToAddress())) {
				if (!flow.getReferenceType().isFlow() || flow.getReferenceType().isFallthrough()) continue;
				Instruction jump = entering(listing.getInstructionAt(flow.getFromAddress()), ref.getToAddress());
				if (jump != null && jump.getMinAddress().equals(from.getMinAddress())) return true;
			}
			return false;
		}

		private boolean enteredFromElsewhereNow(Instruction insn) {
			if (externalEntry(insn)) return true;
			for (Reference ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress())) {
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return true;
			}
			return false;
		}

		/**
		 * The registers when the branch lands, the address after the last instruction issued before that, the
		 * issue order, and how many cycles after the landing the last other transfer of the window may land.
		 */
		private record Landed(Map<Register, long[]> values, long end, Instruction partner, List<Instruction> issued, int[] cycles,
				long flying) {}

		/**
		 * Issue what the hardware issues from {@code branch}'s packet until {@code branch}, taken, lands six
		 * cycles later: the rest of its packet, then each next packet (SPRUFE8B 3.5, 4.2.6). Constants and
		 * predicates follow that order. Null when it does not decode, cannot be timed, or issues a transfer
		 * that may be taken with the branch.
		 */
		/** The cycle from which the code after the branch at hand no longer issues: an earlier jump has landed, at {@link #windowTarget}. */
		private long windowCut = Long.MAX_VALUE;
		private Address windowTarget;

		private Landed land(Instruction branch, List<Instruction> prefix, int[] prefixCycles, int branchIndex,
				Map<Register, long[]> values, Constants trace, List<PredicateFact> facts, Instruction partner, boolean valuesOnly) {
			List<Instruction> issued = new ArrayList<>(prefix);
			int[] cycles = java.util.Arrays.copyOf(prefixCycles, prefix.size() + MAX_WINDOW + 1);
			List<Instruction> outerPath = timedPath;
			int[] outerCycles = timedCycles;
			timedPath = issued;
			timedCycles = cycles;
			try {
				int cycle = cycles[branchIndex];
				long ours = cycle + 1 + DELAY_CYCLES;
				int span = 1;
				for (int i = branchIndex; i >= 0 && cycles[i] == cycle; i--) {
					if (untimed(program, prefix.get(i))) return null;
					span = Math.max(span, 1 + extraCycles(prefix.get(i)));
				}
				Instruction last = branch;
				boolean turned = false;
				long flying = 0;
				long end = branch.getMaxAddress().getOffset() + 1;
				Instruction at = parallelWithNext(branch) ? next(branch) : null;
				if (at == null && parallelWithNext(branch)) return null;
				while (true) {
					for (Instruction insn = at; insn != null;) {
						int index = issued.size();
						if (index - prefix.size() >= MAX_WINDOW || untimed(program, insn)) return null;
						issued.add(insn);
						cycles[index] = cycle;
						Boolean runs = executes(issued, index, facts);
						if (transfer(insn)) {
							// One that may be taken with the branch lands in the callee: no call to place here.
							if (!Boolean.FALSE.equals(runs)) {
								if (!valuesOnly) return null;
								// A callee's return is not followed: nothing is known behind a call.
								flying = C6000PacketStagingAnalyzer.flow(insn).isCall() ? Integer.MAX_VALUE : Math.max(flying, cycle + 1 + DELAY_CYCLES - ours);
							}
							if (partner == null && complementary(branch, insn)) partner = insn;
						}
						trace.before(cycle);
						trace.instruction(insn, runs, cycle, index);
						span = Math.max(span, 1 + extraCycles(insn));
						last = insn;
						end = insn.getMaxAddress().getOffset() + 1;
						if (!parallelWithNext(insn)) break;
						insn = next(insn);
						if (insn == null) return null;
					}
					long nextCycle = cycle + (long) span;
					if (ours <= nextCycle) break;
					// ponytail: the cut is taken at a packet boundary; a multi-cycle NOP across it is not split.
					boolean turn = !turned && nextCycle >= windowCut;
					at = turn ? (windowTarget == null ? null : decode(windowTarget)) : next(last);
					turned |= turn;
					cycle = (int) nextCycle;
					if (at == null) return null;
					span = 1;
				}
				// Retire every pending write: a load's E5 or a later multi-cycle result supersedes an
				// earlier E1 link even after the callee is entered.
				trace.before(Integer.MAX_VALUE);
				return new Landed(values, end, partner, issued, cycles, flying);
			}
			catch (MemoryAccessException e) {
				return null;
			}
			finally {
				timedPath = outerPath;
				timedCycles = outerCycles;
			}
		}

		/** B3 was last written after every earlier branch's window, so it is not an earlier call's link. */
		private boolean freshLink(List<Instruction> execution, int branchIndex, Register b3, List<PredicateFact> facts) {
			int writer = -1, after = -1;
			for (int i = 0; i < execution.size(); i++) {
				Instruction insn = execution.get(i);
				if (i < branchIndex && insn != viaInsn && isFlow(insn)) {
					List<Instruction> slots = window(insn, delayCycles(insn));
					if (slots == null) return false;
					after = i + slots.size();
				}
				// A nullified write leaves the old link, and MVKH keeps its low half.
				if (Boolean.FALSE.equals(executes(execution, i, facts)) || baseName(insn).startsWith("MVKH")) continue;
				Register load = loadDestination(insn);
				if ((load != null && overlaps(load, b3)) ||
					issueWrites(insn).stream().anyMatch(r -> overlaps(r, b3))) writer = i;
			}
			return writer > after;
		}

		/** Return address of a call to another function whose B3 is the caller's earlier code (SPRUFE8B 4.2.6, B). */
		private Address loopReturn(Instruction branch, long ret) {
			Function caller = listing.getFunctionContaining(branch.getMinAddress());
			if (caller == null) return null;
			Address to = branch.getMinAddress().getNewAddress(ret & 0xffffffffL);
			Instruction back = listing.getInstructionAt(to);
			if (!caller.getBody().contains(to) || back == null || back.isInDelaySlot()) return null;
			Address[] flows = branch.getFlows();
			Function callee = flows.length == 1 ? program.getFunctionManager().getFunctionAt(flows[0]) : null;
			return callee == null || callee.equals(caller) ? null : to;
		}

		/** A displacement B that Ghidra types as a jump; its target is the encoded one. */
		static boolean displacementJump(Instruction insn) {
			String op = baseName(insn);
			if (!(op.equals("B.S1") || op.equals("B.S2"))) return false;
			var flow = C6000PacketStagingAnalyzer.flow(insn);
			// A latched branch transfers behind another instruction: it is no jump to continue or re-lay.
			return !C6000PacketStagingAnalyzer.inert(insn) && insn.getLength() == 4 &&
				insn.getRegister(0) == null && !insn.isInDelaySlot() &&
				insn.getFlowOverride() == FlowOverride.NONE && flow.isJump() && !flow.isCall() &&
				!flow.isTerminal() && C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows().length == 1;
		}

		/** Any branch: a transfer in flight decides where execution continues. */
		static boolean transfer(Instruction insn) {
			String op = baseName(insn);
			return isFlow(insn) || op.startsWith("B.") || op.startsWith("BNOP.") || op.startsWith("CALLP.");
		}

		/**
		 * The transfer that preempts {@code jump}, or null. Every other transfer
		 * in the window must be the opposite arm, not taken with the jump.
		 */
		Preemption preemption(Instruction jump) {
			if (!displacementJump(jump)) return null;
			Address target = C6000PacketStagingAnalyzer.hardware(jump).getDefaultFlows()[0];
			// The target must idle while the transfer is in flight: most jumps stop here, before the window is decoded.
			Instruction first = decode(target);
			if (first == null || !baseName(first).equals("NOP")) return null;
			try {
				for (Address at : C6000ExecutionPackets.issuePrefix(program, jump.getMinAddress())) {
					Instruction prior = decode(at);
					if (prior == null || transfer(prior)) return null;
				}
			}
			catch (MemoryAccessException e) {
				return null;
			}
			List<Instruction> slots = window(jump);
			if (slots == null || slots.isEmpty()) return null;
			for (Instruction slot : slots) if (untimed(program, slot)) return null;
			List<Instruction> execution = new ArrayList<>(lookBack(jump));
			int at = execution.size();
			execution.add(jump);
			execution.addAll(slots);
			int[] issue = issueCycles(execution);
			String guard = predicate(jump);
			int found = -1;
			for (int i = at + 1; i < execution.size(); i++) {
				Instruction slot = execution.get(i);
				if (!transfer(slot)) continue;
				if (issue[i] == issue[at]) return null;
				if (complementary(jump, slot) && stable(execution, i, at, guard, true)) continue;
				if (found >= 0) return null;
				found = i;
			}
			if (found < 0) return null;
			Instruction transfer = execution.get(found);
			int cycle = issue[found] - issue[at];
			int end = execution.size() - 1;
			Address windowEnd = execution.get(end).getMaxAddress();
			if (target.compareTo(jump.getMinAddress()) >= 0 && target.compareTo(windowEnd) <= 0) return null;
			// Where the transfer lands in the jump's target, once its remaining cycles idle there.
			Address landing = idle(decode(target), cycle);
			if (landing == null) return null;
			// Exact when the proposed lifting runs what the hardware runs on every path.
			boolean exact = compare(jump, jump, new Proposal(jump, transfer, windowEnd)) == null;
			return new Preemption(jump, transfer, cycle, windowEnd, landing, exact);
		}

		/** The address after {@code cycles} cycles of NOP-only execute packets from {@code start}, else null. */
		private Address idle(Instruction start, int cycles) {
			Instruction current = start;
			try {
				while (current != null) {
					int span = 1;
					while (true) {
						if (!baseName(current).equals("NOP")) return null;
						span = Math.max(span, 1 + extraCycles(current));
						if (!parallelWithNext(current)) break;
						current = next(current);
						if (current == null) return null;
					}
					cycles -= span;
					if (cycles <= 0) return current.getMaxAddress().next();
					current = next(current);
				}
			}
			catch (MemoryAccessException e) {
				return null;
			}
			return null;
		}

		/**
		 * The preemption whose transfer is {@code transfer}, from a decoded jump
		 * before it; the code between may still be undecoded.
		 */
		Preemption preempting(Instruction transfer) {
			Address at = transfer.getMinAddress();
			for (int i = 1; i <= MAX_WINDOW && at.getOffset() >= 4L * i; i++) {
				Instruction jump = listing.getInstructionAt(at.subtract(4L * i));
				if (jump == null || !displacementJump(jump)) continue;
				Preemption found = preemption(jump);
				if (found != null && found.transfer().getMinAddress().equals(at)) return found;
			}
			return null;
		}

		/** Relative E1 cycle of each physical instruction, including idle spans. */
		int[] issueCycles(List<Instruction> path) {
			// A sequence built in issue order (land) carries its own cycles; address order says nothing there.
			if (path == timedPath) return timedCycles;
			return timed(path).cycles;
		}

		/**
		 * A path's timing and what stable() asks of each of its instructions. The predicate proofs time the same
		 * paths again for every fact and every query (stable, holdsDirect, zeroAt). Kept per path object with the
		 * instructions it held, until the program changes: a list that holds others since is timed again.
		 */
		private final class Timed {
			final Instruction[] held;
			final int[] cycles;
			private int[] delays;
			private Register[] loads;

			Timed(List<Instruction> path) {
				held = path.toArray(new Instruction[0]);
				cycles = issueCyclesNow(path);
			}

			boolean holds(List<Instruction> path) {
				if (path.size() != held.length) return false;
				for (int i = 0; i < held.length; i++) if (path.get(i) != held[i]) return false;
				return true;
			}

			int delay(int i) {
				if (delays == null) {
					delays = new int[held.length];
					for (int j = 0; j < held.length; j++) delays[j] = resultDelay(held[j]);
				}
				return delays[i];
			}

			Register load(int i) {
				if (loads == null) {
					loads = new Register[held.length];
					for (int j = 0; j < held.length; j++) loads[j] = loadDestination(held[j]);
				}
				return loads[i];
			}

			private final Map<Register, int[]> landing = new HashMap<>(), writing = new HashMap<>();

			/** The instructions whose result lands in {@code register}: a load's E5 destination, else what it writes. */
			int[] landing(Register register) {
				return landing.computeIfAbsent(register, r -> indices(j -> load(j) != null ? overlaps(load(j), r) :
					issueWrites(held[j]).stream().anyMatch(w -> overlaps(w, r))));
			}

			/** The instructions that write {@code register} in issue (issueWrites). */
			int[] writing(Register register) {
				return writing.computeIfAbsent(register, r -> indices(j -> issueWrites(held[j]).stream().anyMatch(w -> overlaps(w, r))));
			}

			private int[] indices(java.util.function.IntPredicate take) {
				return java.util.stream.IntStream.range(0, held.length).filter(take).toArray();
			}
		}

		private java.util.IdentityHashMap<List<Instruction>, Timed> timedMemo = new java.util.IdentityHashMap<>();
		private long timedStamp = -1;

		/** The path's Timed (never for the path being timed, timedPath). */
		private Timed timed(List<Instruction> path) {
			long stamp = program.getModificationNumber();
			if (timedStamp != stamp || timedMemo.size() > 4_096) {
				if (!timedMemo.isEmpty()) timedMemo = new java.util.IdentityHashMap<>();
				timedStamp = stamp;
			}
			Timed known = timedMemo.get(path);
			if (known == null || !known.holds(path)) timedMemo.put(path, known = new Timed(path));
			return known;
		}

		private int[] issueCyclesNow(List<Instruction> path) {
			int[] cycles = new int[path.size()];int cycle = 0, span = 1;
			for (int i = 0; i < path.size(); i++) {
				if (i > 0) {
					Instruction prior = path.get(i - 1), current = path.get(i);
					long next = prior.getMaxAddress().getOffset() + 1;
					if ((next & 31) == 28 && headerAt(prior, next)) next += 4;
					boolean parallel;
					try { parallel = parallelWithNext(prior) && next == current.getMinAddress().getOffset(); }
					catch (MemoryAccessException unavailable) { parallel = false; }
					if (!parallel) { cycle += span;span = 1; }
				}
				cycles[i] = cycle;span = Math.max(span, 1 + extraCycles(path.get(i)));
			}
			return cycles;
		}

		private static boolean overlaps(Register a, Register b) {
			return a.getAddress().getAddressSpace().equals(b.getAddress().getAddressSpace()) &&
				a.getOffset() < b.getOffset() + b.getMinimumByteSize() && b.getOffset() < a.getOffset() + a.getMinimumByteSize();
		}

		/** LD*, and LL/CMTL, which also write in E5 (SPRU732, LL and CMTL). */
		static Register loadDestination(Instruction insn) {
			String name = baseName(insn);
			return loadDestinationName(name) && insn.getNumOperands() >= 2 ? insn.getRegister(insn.getNumOperands() - 1) : null;
		}

		/** An updating load writes its base in E1, even when it aliases its E5 destination. */
		private Register updatingBase(Instruction insn) {
			String memory = insn.getDefaultOperandRepresentation(0);
			if (memory == null || (!memory.contains("++") && !memory.contains("--"))) return null;
			var match = java.util.regex.Pattern.compile("\\*\\s*(?:\\+\\+|--)?\\s*([AB][0-9]+)").matcher(memory);
			return match.find() ? program.getRegister(match.group(1)) : null;
		}

		private List<Register> issueWrites(Instruction insn) {
			// Called from many scans, several per instruction, each rebuilding the list and iterating
			// hardware().getResultObjects(). Memoize by instruction, cleared on any program change (as
			// hardware()/flow() do). The result is read-only to every caller, so share it.
			long stamp = program.getModificationNumber();
			// Capped like hardware()'s cache: a long read-only pass with one Walker must not hold every instruction.
			if (issueWritesStamp != stamp || issueWritesCache.size() > 200_000) { issueWritesCache.clear(); issueWritesStamp = stamp; }
			List<Register> known = issueWritesCache.get(insn);
			if (known != null) return known;
			List<Register> computed = java.util.Collections.unmodifiableList(issueWritesNow(insn));
			issueWritesCache.put(insn, computed);
			return computed;
		}

		private final java.util.IdentityHashMap<Instruction, List<Register>> issueWritesCache = new java.util.IdentityHashMap<>();
		private long issueWritesStamp = -1;

		private List<Register> issueWritesNow(Instruction insn) {
			List<Register> writes = new ArrayList<>();
			// Native delay carriers include their followers' results; those have
			// their own physical instruction and issue time in this walk.
			// By the prototype: the slot depth is 0 for some windows that hold compact slots or a header.
			if (insn.getPrototype().hasDelaySlots()) {
				Register counter = C6000SamePacketHazardAnalyzer.counted(insn);
				if (counter != null) writes.add(counter);
				return writes;
			}
			Register load = loadDestination(insn);
			for (Object result : C6000PacketStagingAnalyzer.hardware(insn).getResultObjects()) if (result instanceof Register r && (load == null || !overlaps(r, load))) writes.add(r);
			if (load != null) { Register base = updatingBase(insn);if (base != null && !writes.contains(base)) writes.add(base); }
			return writes;
		}

		private record Write(Register register, long[] value, int owner) {}

		private List<Instruction> timedPath;
		private int[] timedCycles;

		/** Constants visible before E1 reads, with atomic packet commits and E5 invalidations. */
		private final class Constants {
			private final Map<Register, long[]> values;
			private final TreeMap<Integer, List<Write>> pending = new TreeMap<>();
			Constants(Map<Register, long[]> values) { this.values = values; }
			private final Map<Register, Integer> lastWriter = new HashMap<>();
			private int forgotten = -1, at = -1;
			/** True when {@code register} may have been written at or after issue-order index {@code since}. */
			boolean writtenSince(Register register, int since) {
				if (forgotten >= since) return true;
				for (var entry : lastWriter.entrySet()) if (entry.getValue() >= since && overlaps(entry.getKey(), register)) return true;
				return false;
			}
			/** The values of {@code registers}, held or still to land, become unknown. */
			void forget(List<Register> registers) {
				values.keySet().removeIf(r -> registers.stream().anyMatch(c -> overlaps(c, r)));
				for (List<Write> writes : pending.values())
					writes.replaceAll(w -> registers.stream().anyMatch(c -> overlaps(c, w.register())) ? new Write(w.register(), null, w.owner()) : w);
				for (Register r : registers) lastWriter.merge(r, at, Math::max);
			}
			/**
			 * A callee has returned: what it may change is unknown. Where it came back through B3
			 * itself ({@link #returnsThroughB3}), {@code back} is that address and B3 holds it until
			 * something writes it (SPRUFE8B 4.2.6 B); else {@code back} is negative and B3 is unknown.
			 */
			void returned(List<Register> changed, long back) {
				forget(changed);
				if (back >= 0) values.put(program.getRegister("B3"), new long[] { back, FULL });
			}
			/** No value is held or still to land. */
			boolean holdsNothing() {
				if (!values.isEmpty()) return false;
				for (List<Write> writes : pending.values()) for (Write w : writes) if (w.value() != null) return false;
				return true;
			}
			/** Every value, held or still to land, becomes unknown; the writes still land. */
			void forget() {
				forgotten = at;
				values.clear();
				for (List<Write> writes : pending.values()) writes.replaceAll(w -> new Write(w.register(), null, w.owner()));
			}

			void write(int cycle, Register register, long[] value, int owner) {
				lastWriter.merge(register, owner, Math::max);
				at = Math.max(at, owner);
				pending.computeIfAbsent(cycle, k -> new ArrayList<>()).add(new Write(register, value == null ? null : value.clone(), owner));
			}
			void before(int cycle) {
				while (!pending.isEmpty() && pending.firstKey() < cycle) {
					List<Write> writes = pending.pollFirstEntry().getValue();
					for (Write write : writes) values.keySet().removeIf(r -> overlaps(r, write.register()));
					for (Write write : writes) if (write.value() != null && writes.stream().noneMatch(other ->
						other.owner() != write.owner() && overlaps(other.register(), write.register()))) values.put(write.register(), write.value());
				}
			}
			void instruction(Instruction insn, Boolean runs, int cycle, int owner) {
				at = Math.max(at, owner);
				if (Boolean.FALSE.equals(runs)) return;
				Register load = loadDestination(insn);
				if (load != null) {
					// SPRUFE8B 4.2.5 / Table 4-10: E1 address update,
					// E5 data write, independent of later ADDKPC/MVK writers.
					write(cycle + 4, load, null, owner);
					for (Register r : issueWrites(insn)) write(cycle, r, null, owner);
					return;
				}
				int delay = resultDelay(insn);
				if (delay > 0) {
					// The old value stays until the last result write; neither is a constant.
					for (Register r : issueWrites(insn)) { write(cycle, r, null, owner);write(cycle + delay, r, null, owner); }
					return;
				}
				Map<Register, long[]> result = new HashMap<>(values);
				Register known = Boolean.TRUE.equals(runs) ? track(insn, result) : null;
				for (Register r : issueWrites(insn)) write(cycle, r, r.equals(known) ? result.get(r) : null, owner);
			}
		}

		/**
		 * The straight-line code before a branch, oldest first. It is decoded
		 * forward from a fetch packet about {@link #LOOK_BACK} words back, so
		 * the delay slots of an earlier jump, which Ghidra leaves undecoded,
		 * still count; if that walk does not land on the branch, fall back to
		 * the adjacent listing instructions.
		 * ponytail: no flow merge; a far-call constant is almost always loaded
		 * a few packets before the B.
		 */
		List<Instruction> lookBack(Instruction branch) {
			Address at = branch.getMinAddress();
			MemoryBlock block = program.getMemory().getBlock(at);
			List<Instruction> before = new ArrayList<>();
			if (block != null) {
				long start = Math.max(block.getStart().getOffset(),
					(at.getOffset() - LOOK_BACK * 4L) & ~31L);
				throughData = true;
				Instruction insn;
				try {
					insn = decode(at.getNewAddress(start));
					if (insn != null && baseName(insn).equals("CPKT")) insn = next(insn);
					while (insn != null && insn.getMinAddress().compareTo(at) < 0) {
						before.add(insn);
						insn = next(insn);
					}
				}
				finally {
					throughData = false;
				}
				if (insn != null && insn.getMinAddress().equals(at)) return before;
				before.clear();
			}
			Instruction back = branch;
			for (int i = 0; i < LOOK_BACK; i++) {
				Instruction prior = listing.getInstructionBefore(back.getMinAddress());
				if (prior == null || !adjacent(prior, back)) break;
				before.add(0, prior);
				back = prior;
			}
			return before;
		}

		/**
		 * Apply one instruction, assumed to run, to the constant map, from its p-code with the known
		 * registers as inputs; returns the register it writes a constant to, else null.
		 */
		Register track(Instruction insn, Map<Register, long[]> regs) {
			// A compact branch folds its parallel followers into its own p-code
			// as delay slots; they are tracked separately, so skip its writes.
			if (insn.getPrototype().hasDelaySlots() || transfer(insn)) {
				// BDEC's own write: its counter is not known past it (SPRUFE8B 4.2.6).
				Register counter = C6000SamePacketHazardAnalyzer.counted(insn);
				if (counter != null) regs.keySet().removeIf(known -> overlaps(known, counter));
				return null;
			}
			List<Register> written = new ArrayList<>();
			for (Object result : C6000PacketStagingAnalyzer.hardware(insn).getResultObjects()) if (result instanceof Register r) written.add(r);
			Long value = written.size() == 1 ? constantWrite(insn, written.get(0), regs) : null;
			for (Register r : written) regs.keySet().removeIf(known -> overlaps(known, r));
			if (value == null) return null;
			regs.put(written.get(0), new long[] { value, FULL });
			return written.get(0);
		}


		/**
		 * True when the register {@code branch} goes through holds the link its function was entered
		 * with: an unpredicated instruction on the entry's straight-line code, up to the end of its first
		 * transfer's delay slots, leaves B3's entry value in it, nothing else in the function writes it,
		 * and it survives the function's calls: it is preserved (SPRAB89 3.3: A10-A15 and B10-B15) or no
		 * call can run code that writes it ({@link #leavesAlone}), as cl6x relies on between functions of
		 * one file and for its helpers (SPRAB89B 3.7). Such a branch returns.
		 */
		boolean holdsEntryLink(Instruction branch) {
			// What issues in the first branch's delay slots runs whatever it does (SPRUFE8B 4.2.6): a copy there is one.
			if (!copiesEntryLink(branch, true)) return false;
			Register through = C6000PacketStagingAnalyzer.hardware(branch).getRegister(0);
			if (through.getName().matches("[AB]1[0-5]")) return true;
			Function function = program.getFunctionManager().getFunctionContaining(branch.getMinAddress());
			for (Instruction other : listing.getInstructions(function.getBody(), true)) {
				// A latched call is made where it lands, beside whatever else that row does.
				boolean lands = false;
				for (Landing land : landingsAt(other.getMinAddress())) {
					if (land.kind() != 2) continue;
					lands = true;
					if (land.target() == null || !leavesAlone(land.target(), through) && !returnsThroughLink(land.target(), through)) return false;
				}
				if (lands && !transfer(other)) continue;
				if (!C6000PacketStagingAnalyzer.flow(other).isCall()) continue;
				Address[] flows = C6000PacketStagingAnalyzer.hardware(other).getDefaultFlows();
				// A register call counts where its constant is proven, not where a reference was guessed.
				Long value = flows.length == 0 ? issueTarget(other) : null;
				Address callee = flows.length == 1 ? flows[0] : value == null ? null : other.getMinAddress().getNewAddress(value);
				if (callee == null || !leavesAlone(callee, through) && !returnsThroughLink(callee, through)) return false;
			}
			return true;
		}

		/**
		 * No instruction a call of {@code callee} can run writes {@code kept}: then it holds its value when the call
		 * comes back, whatever way that took. Every transfer's target is followed, its callees' code among them, and
		 * the code behind it up to the end of the window of one that always goes, so branches issued in each
		 * other's windows need no order. Code that a link names is reached by the ADDKPC that makes it, or behind
		 * a CALLP. Not shown for a branch through a register other than B3 that holds no constant (a far-call
		 * trampoline's does, SPRAB89B 5.3.2), nor where B3 is given an address in some other way.
		 */
		private boolean leavesAlone(Address callee, Register kept) {
			Register b3 = program.getRegister("B3");
			java.util.Deque<Address> work = new java.util.ArrayDeque<>(List.of(callee));
			Set<Address> seen = new HashSet<>();
			// ponytail: a bound on the walk; code larger than this is taken as not followed.
			int budget = 64 * MAX_WINDOW;
			while (!work.isEmpty()) {
				Instruction insn = decode(work.pop());
				Address until = null;
				while (true) {
					if (insn == null || budget-- < 0) return false;
					if (!seen.add(insn.getMinAddress())) break;
					if (mayWrite(insn, kept)) return false;
					String name = baseName(insn);
					if (name.startsWith("ADDKPC")) {
						Address link = insn.getAddress(0);
						if (link == null && insn.getScalar(0) != null) link = insn.getMinAddress().getNewAddress(insn.getScalar(0).getUnsignedValue());
						if (link == null) return false;
						work.push(link);
					}
					else if (name.startsWith("MVK") && mayWrite(insn, b3)) return false;
					if (transfer(insn)) {
						boolean counted = name.startsWith("BDEC") || name.startsWith("BPOS"), callp = name.startsWith("CALLP");
						Register through = counted ? null : insn.getRegister(0);
						Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
						if (through != null && flows.length == 0) {
							if (!b3.equals(through)) {
								Address to = trampoline(insn);
								if (to == null) return false;
								work.push(to);
							}
						}
						else if (flows.length == 1) work.push(flows[0]);
						else return false;
						// A CALLP comes back behind its packet; its link register is its own to write.
						if (predicate(insn) == null && !counted && !callp) {
							List<Instruction> window = window(insn);
							if (window == null) return false;
							Address end = window.isEmpty() ? insn.getMinAddress() : window.get(window.size() - 1).getMinAddress();
							if (until == null || end.compareTo(until) > 0) until = end;
						}
					}
					if (until != null && insn.getMinAddress().compareTo(until) >= 0) break;
					insn = next(insn);
				}
			}
			return true;
		}

		/** {@code insn} writes {@code register} or part of it, when it issues or later. */
		private boolean mayWrite(Instruction insn, Register register) {
			Register load = loadDestination(insn);
			return load != null && overlaps(load, register) || issueWrites(insn).stream().anyMatch(r -> overlaps(r, register));
		}

		/** {@link #holdsEntryLink} but for the calls: the function's only write to the register is the entry's copy of B3. */
		private boolean copiesEntryLink(Instruction branch) {
			return copiesEntryLink(branch, false);
		}

		/**
		 * The register {@code branch} goes through held the link its function was entered with, and only a callee
		 * may have changed it. Unlike {@link #holdsEntryLink} this is no proof: the calls are not looked at.
		 */
		boolean mayHoldEntryLink(Instruction branch) {
			return copiesEntryLink(branch, true);
		}

		private boolean copiesEntryLink(Instruction branch, boolean window) {
			Register through = C6000PacketStagingAnalyzer.hardware(branch).getRegister(0);
			Register b3 = program.getRegister("B3");
			Function function = program.getFunctionManager().getFunctionContaining(branch.getMinAddress());
			if (through == null || through.equals(b3) || function == null) return false;
			// B3's entry value, as a constant no code computes.
			final long link = 0x5ac3e971L;
			Map<Register, long[]> regs = new HashMap<>();
			regs.put(b3, new long[] { link, FULL });
			Address copy = null;
			Instruction insn = listing.getInstructionAt(function.getEntryPoint());
			Address last = null;
			for (int n = 0; insn != null && n < LOOK_BACK; n++, insn = next(insn)) {
				if (last != null && insn.getMinAddress().compareTo(last) > 0) break;
				if (transfer(insn)) {
					List<Instruction> slots = window && last == null ? window(insn) : null;
					if (slots == null || slots.isEmpty()) break;
					last = slots.get(slots.size() - 1).getMinAddress();
					continue;
				}
				if (n > 0 && externalEntry(insn)) return false;
				boolean writes = mayWrite(insn, through);
				track(insn, regs);
				if (!writes) continue;
				long[] value = regs.get(through);
				if (copy != null || predicate(insn) != null || value == null || value[1] != FULL || value[0] != link) return false;
				copy = insn.getMinAddress();
			}
			if (copy == null) return false;
			for (Instruction other : listing.getInstructions(function.getBody(), true)) {
				if (other.getMinAddress().equals(copy) || other.getPrototype().hasDelaySlots()) continue;
				for (Object written : C6000PacketStagingAnalyzer.hardware(other).getResultObjects())
					if (written instanceof Register r && overlaps(r, through)) return false;
			}
			return true;
		}

		/** The index, in the last {@link #entryPath}, of the jump it came in through; -1 for a straight line. */
		int enteredBy = -1;

		/**
		 * The code that runs before {@code branch}, oldest first: {@code linear}, its straight-line
		 * look-back, unless the nearest label before it is reached only by one jump, with nothing
		 * falling into it. Then it is what runs before that jump, the jump, what issues until it lands,
		 * and the code from the label on. A jump latched with others enters where it lands. Any other
		 * transfer on the way must land before {@code branch} issues, so that reaching it means none was
		 * taken.
		 */
		List<Instruction> entryPath(Instruction branch, List<Instruction> linear) {
			return entryPath(branch, linear, false);
		}

		/** {@code anyBranch}: {@code branch} need not be a register branch. */
		List<Instruction> entryPath(Instruction branch, List<Instruction> linear, boolean anyBranch) {
			enteredBy = -1;
			for (int k = linear.size() - 1; k > 0; k--) {
				Instruction label = listing.getInstructionAt(linear.get(k).getMinAddress());
				if (label == null) return linear;
				List<Instruction> jumps = new ArrayList<>();
				for (Reference ref : program.getReferenceManager().getReferencesTo(label.getMinAddress())) {
					if (ref.getReferenceType().isData() && !latchedJump(ref)) return linear;
					if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
					Instruction jump = entering(listing.getInstructionAt(ref.getFromAddress()), label.getMinAddress());
					if (jump == null || ref.getReferenceType().isCall() || !transfer(jump)) return linear;
					jumps.add(jump);
				}
				if (externalEntry(label)) return linear;
				if (jumps.isEmpty()) continue;
				// Something falls into the label too: the straight line is one of two ways in.
				Instruction prior = listing.getInstructionBefore(label.getMinAddress());
				Instruction owner = prior == null ? null : C6000DelaySlots.unitOwner(program, prior);
				boolean falls = owner == null || !transfer(owner) || predicate(owner) != null ||
					C6000PacketStagingAnalyzer.flow(owner).isCall();
				// Nor does anything fall in past two jumps on opposite outcomes of one flag, both
				// landed by the label, with the flag unchanged between them (SPRUFE8B 3.6, 4.2.6).
				if (falls && owner != null && transfer(owner) && predicate(owner) != null && !C6000PacketStagingAnalyzer.flow(owner).isCall()) {
					List<Instruction> upTo = new ArrayList<>(linear.subList(0, k + 1));
					int[] cycles = issueCycles(upTo);
					int second = -1;
					for (int j = 0; j < upTo.size(); j++) if (upTo.get(j).getMinAddress().equals(owner.getMinAddress())) second = j;
					Register flag = program.getRegister(predicate(owner).replace("!", ""));
					for (int j = 0; second > 0 && j < second && falls; j++) {
						Instruction other = upTo.get(j);
						falls = !(transfer(other) && complementary(other, owner) && !C6000PacketStagingAnalyzer.flow(listing.getInstructionAt(other.getMinAddress()) == null ? other : listing.getInstructionAt(other.getMinAddress())).isCall() &&
							cycles[second] + 1 + DELAY_CYCLES <= cycles[k] && unchanged(upTo, cycles, j, second, flag));
					}
				}
				if (jumps.size() != 1 || falls) return linear;
				Instruction jump = jumps.get(0);
				List<Instruction> taken = window(jump);
				if (taken == null || (!anyBranch && branch.getRegister(0) == null)) return linear;
				List<Instruction> path = new ArrayList<>(lookBack(jump));
				int at = path.size();
				path.add(jump);
				path.addAll(taken);
				path.addAll(linear.subList(k, linear.size()));
				path.add(branch);
				int[] issue = issueCycles(path);
				for (int i = at + 1; i < path.size() - 1; i++)
					if (transfer(path.get(i)) && issue[i] + 1 + DELAY_CYCLES > issue[path.size() - 1]) return linear;
				path.remove(path.size() - 1);
				enteredBy = at;
				return path;
			}
			return linear;
		}

		/** The jump the last {@link #viaJump} path went through. */
		private Instruction viaInsn;

		/** Look-back via the one B into a branch nothing falls into, plus its taken slots; else null. */
		List<Instruction> viaJump(Instruction branch, List<Instruction> linear) {
			viaInsn = null;
			Instruction last = null;
			for (Instruction insn : linear) if (isFlow(insn)) last = insn;
			if (last == null || last.getFallThrough() != null ||
				program.getSymbolTable().isExternalEntryPoint(branch.getMinAddress()) ||
				explicitFunctionEntry(branch.getMinAddress())) return null;
			List<Instruction> trailing = window(last);
			if (trailing == null || trailing.isEmpty() ||
				!adjacent(trailing.get(trailing.size() - 1), branch)) return null;
			for (Instruction slot : trailing) if (alternateEntry(slot)) return null;
			Instruction jump = null;
			for (Reference ref : program.getReferenceManager().getReferencesTo(branch.getMinAddress())) {
				if (ref.getReferenceType().isData()) return null;
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
				if (jump != null || !ref.getReferenceType().isJump()) return null;
				// A latched jump enters where it lands.
				jump = entering(listing.getInstructionAt(ref.getFromAddress()), branch.getMinAddress());
				if (jump == null) return null;
			}
			if (jump == null || !baseName(jump).startsWith("B.S")) return null;
			List<Instruction> taken = window(jump);
			if (taken == null) return null;
			// A transfer in the jump's window is for the arrival to judge: one whose predicate is false
			// on this path does nothing (issue #114), and any other leaves B3 unknown there.
			List<Instruction> path = new ArrayList<>(lookBack(jump));
			path.add(jump);
			path.addAll(taken);
			viaInsn = jump;
			return path;
		}


		private boolean explicitFunctionEntry(Address at) {
			Function function = listing.getFunctionAt(at);
			if (function == null) return false;
			SourceType source = function.getSymbol().getSource();
			return source == SourceType.USER_DEFINED || source == SourceType.IMPORTED;
		}

		/** An entry into physical delay slots invalidates the dead-linear-predecessor proof. */
		private boolean alternateEntry(Instruction insn) {
			for (int offset = 0; offset < insn.getLength(); offset++) {
				Address at = insn.getMinAddress().add(offset);
				if (program.getSymbolTable().isExternalEntryPoint(at) || listing.getFunctionAt(at) != null) return true;
				for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
					if (ref.getReferenceType().isData()) return true;
					if (ref.getReferenceType().isFlow() &&
						(offset != 0 || !ref.getReferenceType().isFallthrough())) return true;
				}
			}
			return false;
		}

		private static int slotIndex(List<Instruction> slots, Instruction instruction) {
			for (int i = 0; i < slots.size(); i++) {
				if (slots.get(i).getMinAddress().equals(instruction.getMinAddress())) return i;
			}
			throw new IllegalArgumentException("instruction outside proved delay window");
		}

		private record PredicateFact(int index, String predicate, boolean taken) {}

		private static void addFact(List<PredicateFact> facts, int index, Instruction insn, boolean taken) {
			String p = predicate(insn);
			if (p != null) facts.add(new PredicateFact(index, p, taken));
		}

		/** Null means a conditional write cannot supply a constant on the selected path. */
		private Boolean executes(List<Instruction> path, int index, List<PredicateFact> facts) {
			String p = predicate(path.get(index));
			if (p == null) return true;
			for (PredicateFact fact : facts) {
				if (p.replace("!", "").equals(fact.predicate().replace("!", "")) &&
					stable(path, index, fact.index(), fact.predicate(), fact.taken())) {
					return p.equals(fact.predicate()) == fact.taken();
				}
			}
			return null;
		}

		/** Follow a captured predicate forward; backwards only past writes that would have falsified it. */
		private boolean stable(List<Instruction> path, int query, int anchor, String predicate, boolean taken) {
			if (predicate == null) return false;
			Register register = program.getRegister(predicate.replace("!", ""));
			boolean nonzero = predicate.startsWith("!") != taken;
			Timed timed = path == timedPath ? null : timed(path);
			if (timed != null) return stable(timed, path, query, anchor, predicate, taken, register, nonzero);
			int[] cycles = issueCycles(path);
			int first = cycles[Math.min(query, anchor)], last = cycles[Math.max(query, anchor)];
			for (int i = 0; i < path.size(); i++) {
				Instruction insn = path.get(i);
				int delay = timed == null ? resultDelay(insn) : timed.delay(i);
				Register load = timed == null ? loadDestination(insn) : timed.load(i);
				if (delay == 0 || cycles[i] + delay < first || cycles[i] + delay >= last ||
					(load != null ? !overlaps(load, register) : issueWrites(insn).stream().noneMatch(r -> overlaps(r, register)))) continue;
				String guard = predicate(insn);
				boolean skipped = query >= anchor && guard != null &&
					guard.replace("!", "").equals(register.getName()) && (guard.startsWith("!") ? !nonzero : nonzero) == false &&
					(cycles[i] >= first || stable(path, i, anchor, predicate, taken));
				if (!skipped) return false;
			}

			for (int i = Math.min(query, anchor); i < Math.max(query, anchor); i++) {
				Instruction instruction = path.get(i);
				// A packet reads predicates before any of its writes commit.
				if (cycles[i] == last) continue;
				String p = predicate(instruction);
				if (query >= anchor && p != null && p.replace("!", "").equals(register.getName()) &&
					(p.startsWith("!") ? !nonzero : nonzero) == false) continue;
				// Only a write to the register can falsify the fact; skip the p-code evaluation below for
				// everything else (whatever constantWrite returned, such an instruction changed nothing here).
				boolean writes = false;
				for (Register r : issueWrites(instruction)) if (overlaps(r, register)) { writes = true; break; }
				if (!writes) continue;
				// A constant replacement can preserve the predicate's truth value,
				// even when the instruction's own predicate is not known.
				// Backwards, one that would falsify the fact cannot have run (SPRUFE8B 3.12 MVK, 4.2.1).
				Long value = constantWrite(instruction, register);
				if (value != null && ((value != 0) == nonzero) == (query >= anchor)) continue;
				for (Register r : issueWrites(instruction)) if (overlaps(r, register)) return false;
			}
			return true;
		}

		/**
		 * stable() on a kept path: the same two loops, over the instructions that write {@code register} only. Every
		 * other instruction is skipped in both, so the outcome is the same.
		 */
		private boolean stable(Timed timed, List<Instruction> path, int query, int anchor, String predicate, boolean taken,
				Register register, boolean nonzero) {
			int[] cycles = timed.cycles;
			int first = cycles[Math.min(query, anchor)], last = cycles[Math.max(query, anchor)];
			for (int i : timed.landing(register)) {
				int delay = timed.delay(i);
				if (delay == 0 || cycles[i] + delay < first || cycles[i] + delay >= last) continue;
				String guard = predicate(path.get(i));
				boolean skipped = query >= anchor && guard != null &&
					guard.replace("!", "").equals(register.getName()) && (guard.startsWith("!") ? !nonzero : nonzero) == false &&
					(cycles[i] >= first || stable(path, i, anchor, predicate, taken));
				if (!skipped) return false;
			}
			int low = Math.min(query, anchor), high = Math.max(query, anchor);
			for (int i : timed.writing(register)) {
				if (i < low) continue;
				if (i >= high) break;
				Instruction instruction = path.get(i);
				if (cycles[i] == last) continue;
				String p = predicate(instruction);
				if (query >= anchor && p != null && p.replace("!", "").equals(register.getName()) &&
					(p.startsWith("!") ? !nonzero : nonzero) == false) continue;
				Long value = constantWrite(instruction, register);
				if (value != null && ((value != 0) == nonzero) == (query >= anchor)) continue;
				return false;
			}
			return true;
		}

		/** The constant {@code insn} writes to {@code register} when it runs, from its p-code; null if none. */
		private Long constantWrite(Instruction insn, Register register) {
			return constantWrite(insn, register, Map.of());
		}

		/** The same, with the registers in {@code known} holding their full values. */
		private Long constantWrite(Instruction insn, Register register, Map<Register, long[]> known) {
			if (transfer(insn)) return null;
			List<long[]> seeds = new ArrayList<>();
			for (var entry : known.entrySet()) {
				if (entry.getValue()[1] != FULL) continue;
				Register r = entry.getKey();
				seeds.add(new long[] { r.getAddress().getOffset(), r.getMinimumByteSize(), entry.getValue()[0] });
			}
			// Running means its predicate held: the register is zero under [!R], and under [R] only not
			// zero. A result that then depends on which nonzero value it holds ([B0] SUB B0,1,B0, or
			// [A0] CMPEQ 2,A0,A0, which two samples other than 2 both give 0) is no constant: the
			// p-code reads the guard once for the predicate's test, and a write that reads it again
			// depends on its value.
			String p = predicate(insn);
			Register guard = p == null ? null : program.getRegister(p.replace("!", ""));
			// A guard whose whole value is already known needs no sample.
			long[] held = guard == null ? null : known.get(guard);
			if (held != null && held[1] == FULL) guard = null;
			ghidra.program.model.pcode.PcodeOp[] pcode = C6000PacketStagingAnalyzer.hardwarePcode(insn);
			if (guard != null && !p.startsWith("!")) {
				int reads = 0;
				for (ghidra.program.model.pcode.PcodeOp op : pcode)
					for (var in : op.getInputs())
						if (in.isRegister() && in.getOffset() < guard.getAddress().getOffset() + guard.getMinimumByteSize() &&
							guard.getAddress().getOffset() < in.getOffset() + in.getSize()) reads++;
				if (reads > 1) return null;
			}
			long[] samples = guard == null ? new long[] { 0 } : p.startsWith("!") ? new long[] { 0 } : new long[] { 1, 0x5a5aa5a7L };
			Long value = null;
			for (int k = 0; k < samples.length; k++) {
				List<long[]> seeded = new ArrayList<>(seeds);
				if (guard != null) seeded.add(new long[] { guard.getAddress().getOffset(), guard.getMinimumByteSize(), samples[k] });
				Long one = C6000LoopCounterProof.constantOutput(program.getLanguage(), pcode,
					register.getAddress().getOffset(), register.getMinimumByteSize(), seeded);
				if (one == null || (k > 0 && !one.equals(value))) return null;
				value = one;
			}
			return value == null ? null : value & 0xffffffffL;
		}

		/** True when {@code later} is in {@code jump}'s execute packet or five delay cycles. */
		private boolean inWindow(Instruction jump, Instruction later) {
			List<Instruction> slots = window(jump);
			if (slots == null) return true; // no complete fall-through proof
			for (Instruction insn : slots) {
				if (insn.getMinAddress().equals(later.getMinAddress())) return true;
			}
			return false;
		}

		/** The rest of {@code jump}'s execute packet and its delay cycles (delayCycles); null on an incomplete window. */
		List<Instruction> window(Instruction jump) {
			return window(jump, delayCycles(jump));
		}

		/** The rest of {@code jump}'s execute packet and {@code delay} cycles after it; null on an incomplete window. */
		private List<Instruction> window(Instruction jump, int delay) {
			if (delay < 0) return null;
			List<Instruction> slots = new ArrayList<>();
			Instruction current = jump;
			int cycles = 0;
			boolean branchPacket = true;
			try {
				do {
					int packetCycles = 1;
					do {
						if (branchPacket && !parallelWithNext(current)) break;
						Instruction next = next(current);
						if (next == null || slots.size() >= MAX_WINDOW || untimed(program, next)) return null;
						slots.add(next);
						packetCycles = Math.max(packetCycles, 1 + extraCycles(next));
						current = next;
					} while (parallelWithNext(current));
					if (!branchPacket) cycles += packetCycles;
					branchPacket = false;
				} while (cycles < delay);
			}
			catch (MemoryAccessException e) {
				return null;
			}
			return slots;
		}

		/** Delay cycles left for physical slots: none after CALLP, 5 - n after BNOP n (SPRUFE8B 3.12 BNOP, CALLP). */
		private static int delayCycles(Instruction insn) {
			String op = baseName(insn);
			if (op.startsWith("CALLP")) return 0;
			if (!op.startsWith("BNOP")) return DELAY_CYCLES;
			// A compact form's fixed count is no operand (C6000ExecutionPackets.bnopCount).
			try {
				return Math.max(0, DELAY_CYCLES - C6000ExecutionPackets.bnopCount(insn.getProgram(), insn));
			}
			catch (MemoryAccessException | IllegalArgumentException e) {
				return -1;
			}
		}

		/** The instructions issued in {@code jump}'s delay window, in issue order; null where it does not decode. */
		List<Instruction> delayWindow(Instruction jump) {
			return window(jump);
		}

		/** The address just past {@code jump}'s delay window. */
		private long windowEnd(Instruction jump) {
			List<Instruction> slots = window(jump);
			if (slots == null) return -1;
			Instruction last = slots.isEmpty() ? jump : slots.get(slots.size() - 1);
			return last.getMaxAddress().getOffset() + 1;
		}

		/** True only when {@code at} itself is a physical fetch header. */
		private boolean headerAt(Instruction near, long at) {
			try {
				Address base = near.getMinAddress().getNewAddress(at);
				return (program.getMemory().getInt(base) >>> 28) == 0xe;
			}
			catch (MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException e) {
				return false;
			}
		}

		private Instruction next(Instruction current) {
			Instruction next = decode(current.getMaxAddress().next());
			// A header decoded in a laid delay window is "_CPKT": skip it as well, or it takes a cycle
			// (SPRUFE8B 3.10).
			while (next != null && baseName(next).equals("CPKT")) {
				next = decode(next.getMaxAddress().next());
			}
			return next;
		}

		private Instruction decode(Address at) {
			if (at == null) return null;
			Instruction existing = listing.getInstructionAt(at);
			if (existing != null) return existing;
			if ((!throughData && listing.getDefinedDataContaining(at) != null) ||
				listing.getInstructionContaining(at) != null) return null;
			// lookBack() decodes through words Ghidra left undecoded (an earlier jump's delay slots, data),
			// starting LOOK_BACK words before each branch; neighbouring branches' windows overlap, so the
			// same words were disassembled again for every nearby branch (~15% of recognize()'s allocation
			// on delayed-call). Remember the outcome per address, failures included, cleared on any program
			// change. Capped lower than the other caches: a pseudo-instruction carries its own buffer and
			// context, and the reuse is local to overlapping windows.
			long stamp = program.getModificationNumber();
			if (decodedStamp != stamp || decoded.size() > 8_192) { decoded.clear(); decodedStamp = stamp; }
			if (decoded.containsKey(at)) return decoded.get(at);
			Instruction made;
			try {
				made = pseudo.disassemble(at);
			}
			catch (Exception e) {
				made = null;
			}
			decoded.put(at, made);
			return made;
		}

		private final Map<Address, Instruction> decoded = new HashMap<>();
		private long decodedStamp = -1;

		private boolean parallelWithNext(Instruction instruction) throws MemoryAccessException {
			// issueCycles() asks this for every pair on every path it times, and the proof checks time the
			// same paths again and again: on the real image this memory read was ~17% of all CPU. Memoize
			// by instruction, cleared on any program change and capped like the walker's other caches; a
			// failure (no compact header) is remembered and thrown again, so callers see what they did.
			long stamp = program.getModificationNumber();
			if (parallelStamp != stamp || parallelBits.size() > 200_000) { parallelBits.clear(); parallelStamp = stamp; }
			Object known = parallelBits.get(instruction);
			if (known == null) {
				try { known = parallelWithNextNow(instruction); }
				catch (MemoryAccessException e) { known = e; }
				parallelBits.put(instruction, known);
			}
			if (known instanceof MemoryAccessException e) throw e;
			return (Boolean) known;
		}

		/**
		 * The cycles an instruction adds past its own (NOP and BNOP counts, CALLP, protected loads), as
		 * C6000CallAnalyzer.extraCycles gives them: issueCycles() and the packet walks ask again for every
		 * instruction on every path (~11% of CPU on our cl6x-compiled image, through baseName and a header read).
		 * Memoized by instruction, cleared on any program change and capped like parallelWithNext.
		 */
		private int extraCycles(Instruction insn) {
			long stamp = program.getModificationNumber();
			if (extraStamp != stamp || extraCycleMemo.size() > 200_000) { extraCycleMemo.clear(); extraStamp = stamp; }
			Integer known = extraCycleMemo.get(insn);
			if (known == null) extraCycleMemo.put(insn, known = C6000CallAnalyzer.extraCycles(program, insn));
			return known;
		}

		private final java.util.IdentityHashMap<Instruction, Integer> extraCycleMemo = new java.util.IdentityHashMap<>();
		private long extraStamp = -1;

		private final java.util.IdentityHashMap<Instruction, Object> parallelBits = new java.util.IdentityHashMap<>();
		private long parallelStamp = -1;

		private boolean parallelWithNextNow(Instruction instruction) throws MemoryAccessException {
			Address address = instruction.getMinAddress();
			if (instruction.getLength() == 4) {
				return (program.getMemory().getInt(address) & 1) != 0;
			}
			long base = address.getOffset() & ~31L;
			int header = program.getMemory().getInt(address.getNewAddress(base + 28));
			if ((header >>> 28) != 0xe) {
				throw new MemoryAccessException("missing compact header at " + address);
			}
			return ((header >>> ((address.getOffset() - base) / 2)) & 1) != 0;
		}
	}

	private static Address packetEnd(Program program, Instruction insn) {
		try {
			while (insn != null && C6000ExecutionPackets.parallelWithNext(program, insn)) {
				insn = program.getListing().getInstructionAt(insn.getMaxAddress().next());
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return insn == null ? null : insn.getMaxAddress().next();
	}

	private static boolean isFlow(Instruction insn) {
		var flow = C6000PacketStagingAnalyzer.flow(insn);
		return flow.isJump() || flow.isCall() || flow.isTerminal();
	}

	/**
	 * In an if/else pair sharing one B3 ("call Y if p, else jump to X") only
	 * one arm is a call. A register arm is the call; between two immediate
	 * arms the nearer target is the local else-block, so that arm is the
	 * jump. Both arms to one target (one callee either way) stay calls.
	 */
	static boolean jumpArm(Instruction branch, Instruction partner) {
		Long mine = targetDistance(branch), theirs = targetDistance(partner);
		// A branch through B3 reads the caller's return address as it issues: beside an arm that
		// targets another function, the link set in the window is that arm's, and this one returns.
		Register through = C6000PacketStagingAnalyzer.hardware(branch).getRegister(0);
		if (through != null && through.getName().equals("B3") && Boolean.FALSE.equals(localTarget(partner))) return true;
		if (mine == null) return false;
		if (theirs == null) return true;
		if (java.util.Arrays.equals(branch.getFlows(), partner.getFlows())) return false;
		// Where the function bodies already say which target is the caller's own code, that decides.
		Boolean local = localTarget(branch), other = localTarget(partner);
		// Both targets in other functions: neither is the caller's else-block, and one link set in
		// the window serves both calls (SPRUFE8B 4.2.6).
		if (Boolean.FALSE.equals(local) && Boolean.FALSE.equals(other)) return false;
		if (local != null && other != null && !local.equals(other)) return local;
		// ponytail: distance only while bodies are incomplete; the nearer target is the local else-block.
		return mine < theirs;
	}

	/** True when an immediate branch targets its own function's code, false for another function's entry or body; null if unknown. */
	private static Boolean localTarget(Instruction insn) {
		Address[] flows = C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows();
		if (insn.getRegister(0) != null || flows.length != 1) return null;
		var functions = insn.getProgram().getFunctionManager();
		Function caller = functions.getFunctionContaining(insn.getMinAddress());
		Function entered = functions.getFunctionAt(flows[0]);
		if (entered != null) return caller == null ? null : entered.equals(caller);
		Function owner = functions.getFunctionContaining(flows[0]);
		if (caller == null || owner == null) return null;
		return owner.equals(caller);
	}

	/** Distance to an immediate branch target, or null for a register branch. */
	private static Long targetDistance(Instruction insn) {
		if (insn.getRegister(0) != null) return null;
		Address[] flows = insn.getFlows();
		if (flows.length != 1) return null;
		return Math.abs(flows[0].getOffset() - insn.getMinAddress().getOffset());
	}

	/** True when two predicated instructions test the same register with opposite senses. */
	static boolean complementary(Instruction a, Instruction b) {
		String p = predicate(a), q = predicate(b);
		if (p == null || q == null) return false;
		return p.replace("!", "").equals(q.replace("!", "")) &&
			p.startsWith("!") != q.startsWith("!");
	}

	static String predicate(Instruction insn) {
		return predicate(insn.getMnemonicString());
	}

	private static String predicate(String name) {
		// Native delay-slot followers carry "_" before their predicate. Every
		// path proof must read the E1 guard, including constant tracking, not
		// just stability checks (SPRUFE8B 3.5, 3.6 and 4.2.6).
		if (name.startsWith("_")) name = name.substring(1);
		int end = name.indexOf(']');
		return name.startsWith("[") && end > 0 ? name.substring(1, end) : null;
	}

	private static final Set<String> ONE_DELAY = Set.of("MPY", "MPYU", "MPYUS", "MPYSU", "MPYH", "MPYHU",
		"MPYHUS", "MPYHSU", "MPYHL", "MPYHLU", "MPYHULS", "MPYHSLU", "MPYLH", "MPYLHU", "MPYLUHS", "MPYLSHU",
		"SMPY", "SMPYH", "SMPYHL", "SMPYLH", "AVG2", "AVGU4", "BITC4", "BITR", "DEAL", "SHFL", "ROTL",
		"XPND2", "XPND4", "SSHVL", "SSHVR", "SPDP", "ABSDP", "RCPDP", "RSQRDP", "CMPEQDP", "CMPGTDP", "CMPLTDP");
	private static final Set<String> THREE_DELAY = Set.of("ADDSP", "SUBSP", "MPYSP", "INTSP", "INTSPU",
		"SPINT", "SPTRUNC", "DPSP", "DPINT", "DPTRUNC",
		// The extended four-cycle .M instructions (SPRUFE8B 4.2.4, Table 4-9): read in E1, written in E4.
		"MVD", "MPYHI", "MPYIH", "MPYIL", "MPYLI", "MPYHIR", "MPYIHR", "MPYILR", "MPYLIR", "MPY2", "MPY2IR", "MPY32", "MPY32SU", "MPY32U", "MPY32US",
		"MPYSU4", "MPYU4", "MPYUS4", "SMPY2", "SMPY32", "DOTP2", "DOTPN2", "DOTPNRSU2", "DOTPNRUS2", "DOTPRSU2", "DOTPRUS2", "DOTPSU4", "DOTPU4", "DOTPUS4",
		"DDOTP4", "DDOTPH2", "DDOTPH2R", "DDOTPL2", "DDOTPL2R", "CMPY", "CMPYR", "CMPYR1", "GMPY", "GMPY4", "XORMPY");
	private static final Map<String, Integer> LONG_DELAY = Map.of("INTDP", 4, "INTDPU", 4, "MPYSP2DP", 4,
		"ADDDP", 6, "SUBDP", 6, "MPYSPDP", 6, "MPYI", 8, "MPYID", 9, "MPYDP", 9);

	/**
	 * Delay slots before an instruction's last register result lands
	 * (SPRUFE8B 4.2 and each instruction's pipeline table; SPRU733A for
	 * C67x floating point). Loads, LL and CMTL write in E5.
	 * ponytail: any other .M instruction is taken as three delay slots, the
	 * C64x+ multiply latency; an overestimate only loses a call proof.
	 */
	static int resultDelay(Instruction insn) {
		return names(insn).resultDelay();
	}

	/** {@link #resultDelay} where the instruction's own table gives it; -1 where it is only the estimate for a multiplier unit. */
	static int exactResultDelay(Instruction insn) {
		return names(insn).exactResultDelay();
	}

	/** The delay of an instruction named {@code name} (its base name); {@code exact}: -1 for a multiplier unit's estimate. */
	private static int resultDelay(String name, boolean exact) {
		if (loadDestinationName(name)) return 4;
		int dot = name.indexOf('.');
		String op = dot < 0 ? name : name.substring(0, dot);
		if (LONG_DELAY.containsKey(op)) return LONG_DELAY.get(op);
		if (THREE_DELAY.contains(op)) return 3;
		if (ONE_DELAY.contains(op)) return 1;
		return dot >= 0 && name.startsWith("M", dot + 1) ? (exact ? -1 : 3) : 0;
	}

	private static boolean loadDestinationName(String name) {
		return name.startsWith("LD") || name.startsWith("LL.") || name.startsWith("CMTL.");
	}

	/** Cycles beyond the first that an instruction idles its execute packet. */
	/** Idle cycles beyond the issue cycle, from C6000ExecutionPackets.cycles; none where untimed. */
	private static int extraCycles(Program program, Instruction insn) {
		try {
			Integer cycles = C6000ExecutionPackets.cycles(program, insn);
			return cycles == null ? 0 : cycles - 1;
		}
		catch (MemoryAccessException unavailable) { return 0; }
	}

	/** Timing outside the cycle model (C6000ExecutionPackets.cycles). */
	private static boolean untimed(Program program, Instruction insn) {
		try { return C6000ExecutionPackets.cycles(program, insn) == null; }
		catch (MemoryAccessException unavailable) { return true; }
	}

	/** What the name of a prototype's instructions says: kept per prototype (see {@link #mnemonic}). */
	private record Names(String mnemonic, String base, int resultDelay, int exactResultDelay) {
		static Names of(String mnemonic) {
			String base = C6000CallAnalyzer.base(mnemonic);
			return new Names(mnemonic, base, C6000CallAnalyzer.resultDelay(base, false), C6000CallAnalyzer.resultDelay(base, true));
		}
	}

	/**
	 * Prototypes belong to the language and are few (one per constructor combination), so they are held
	 * strongly: a synchronized weak map hashed and compared them on every one of the many calls.
	 */
	private static final java.util.concurrent.ConcurrentHashMap<InstructionPrototype, Names> MNEMONICS =
		new java.util.concurrent.ConcurrentHashMap<>();

	/** The names of {@code insn}: kept for its prototype, or made afresh where its mnemonic holds operand text. */
	private static Names names(Instruction insn) {
		InstructionPrototype prototype = insn.getPrototype();
		Names known = MNEMONICS.get(prototype);
		if (known != null) return known;
		String text = insn.getMnemonicString();
		Names names = Names.of(text);
		if (text.indexOf(' ') < 0 && text.indexOf(',') < 0) MNEMONICS.put(prototype, names);
		return names;
	}

	/**
	 * {@code insn.getMnemonicString()}, which prints it from the parse tree on every call. A mnemonic
	 * made of literals and subtables with constant text (no field value) depends only on the
	 * constructors and the delay-slot flag: what a prototype is, so it is kept per prototype. One that
	 * holds operand text (a constructor whose display joins its operands to the mnemonic with no
	 * space before them) differs between instructions of one prototype, and is never kept: the first
	 * instruction asked would answer for all of them.
	 */
	static String mnemonic(Instruction insn) {
		return names(insn).mnemonic();
	}

	/** Mnemonic without a predicate prefix or the compact underscore marker. */
	static String baseName(Instruction insn) {
		return names(insn).base();
	}

	private static String base(String mnemonic) {
		String name = mnemonic;
		int predicate = name.indexOf(']');
		if (predicate >= 0) name = name.substring(predicate + 1);
		return name.startsWith("_") ? name.substring(1) : name;
	}

	private static boolean adjacent(Instruction a, Instruction b) {
		return b.getMinAddress().getOffset() == a.getMaxAddress().getOffset() + 1;
	}
}
