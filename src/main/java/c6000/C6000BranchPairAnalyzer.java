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

import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Branch pairs. Compiled code makes an if/else of two branches on one predicate register with opposite senses, a few
 * cycles apart, so that one lies in the other's delay slots and both are latched (C6000NestedLiftAnalyzer):
 * <pre>
 *   [!A1] B  l
 *   [ A1] B  f
 *   [!A1] B  g
 * </pre>
 * Each records its predicate in a latch where it issues, and its landing tests that latch. Each computed its own test, so
 * the decompiler cannot see that one landing's test is the other's negation: it keeps a path through f and then g, with
 * what f left in the argument registers as g's arguments. Here a later branch records the earlier one's latch, or its
 * negation, where that latch holds the register as the later branch reads it (context fields c_lcopy*; c6000.sinc,
 * LatchCopy). The value is the same; the decompiler then sees one test.
 */
public final class C6000BranchPairAnalyzer extends AbstractAnalyzer {
	private static final String[] FIELDS = { "c_lcopy", "c_lcopy_t", "c_lcopy_neg" };

	public C6000BranchPairAnalyzer() {
		super("C6000 Branch Pairs",
			"Has a latched branch record an earlier latch that holds its predicate, so the decompiler sees one test " +
				"where two branches make an if/else",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After the functions, windows, calls and latched branches are final.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_lcopy") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int pairs = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			try {
				pairs += pairs(program, function, monitor);
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (Exception e) {
				log.appendMsg(getName(), "left " + function.getName() + " as it was: " + e.getMessage());
			}
		}
		if (pairs > 0) Msg.info(this, getName() + "> " + pairs + " latched branch(es) record an earlier latch");
		return true;
	}

	static int pairs(Program program, Function function, TaskMonitor monitor) throws Exception {
		int copies = 0;
		Map<Register, Integer> slowest = new HashMap<>();
		Map<Address, Map<Address, Map<Register, BigInteger>>> units = new TreeMap<>();
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			monitor.checkCancelled();
			int[] want = latchCopy(program, function, ins, slowest);
			if (want == null) want = new int[FIELDS.length];
			else copies++;
			Map<Register, BigInteger> change = new HashMap<>();
			for (int i = 0; i < FIELDS.length; i++)
				if (C6000PacketStagingAnalyzer.field(ins, FIELDS[i]) != want[i]) change.put(program.getRegister(FIELDS[i]), BigInteger.valueOf(want[i]));
			if (change.isEmpty()) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			units.computeIfAbsent(owner.getAddress(), k -> new HashMap<>()).put(ins.getAddress(), change);
		}
		for (var unit : units.entrySet()) C6000DelaySlots.recontext(program, unit.getKey(), unit.getValue());
		return copies;
	}

	/** How far back a latch copy looks for the earlier latched branch. */
	private static final int COPY_SCAN = 32;

	/**
	 * For a latched branch on a predicate register R: {1, latch, negated} where an earlier latched
	 * branch on R holds R as this one reads it, else null. Between the two nothing flows in, no
	 * landing clears the earlier latch and no branch latches into it again; when they issue in
	 * different packets, nothing writes R from the earlier one's packet up to this one's, and no
	 * multi-cycle write of R is in flight at the earlier one ({@link #settled}).
	 */
	static int[] latchCopy(Program program, Function function, Instruction last, Map<Register, Integer> slowest) throws MemoryAccessException {
		if (!latchedOnPredicate(last)) return null;
		var p = C6000Guards.encoded(program, C6000PacketStagingAnalyzer.hardware(last));
		if (p == null || C6000Guards.hasFlowInto(program, last)) return null;
		Register r = p.register();
		var listing = program.getListing();
		java.util.Set<Integer> touched = new java.util.HashSet<>();
		boolean samePacket = true, written = false;
		Instruction cur = listing.getInstructionBefore(last.getAddress());
		for (int n = 0; cur != null && n < COPY_SCAN && function.getBody().contains(cur.getAddress()); n++) {
			if (!C6000ExecutionPackets.parallelWithNext(program, cur)) samePacket = false;
			Instruction hw = C6000PacketStagingAnalyzer.hardware(cur);
			var q = latchSource(program, cur, hw);
			if (q != null) {
				if (q.register().equals(r)) {
					int t = C6000PacketStagingAnalyzer.field(cur, "c_latch_t");
					if (touched.contains(t)) return null;
					if (samePacket) return new int[] { 1, t, q.whenNonzero() == p.whenNonzero() ? 0 : 1 };
					// The earlier branch's packet: a member before it writes R at the packet's end too.
					Instruction first = cur;
					for (Instruction b = listing.getInstructionBefore(first.getAddress());
						b != null && C6000ExecutionPackets.parallelWithNext(program, b); b = listing.getInstructionBefore(b.getAddress())) {
						if (writes(C6000PacketStagingAnalyzer.hardware(b), r)) return null;
						first = b;
					}
					if (written) return null;
					// Nothing is in flight at a function's entry; another way into the packet may bring
					// a write in flight, which the look-back below does not follow.
					if (program.getFunctionManager().getFunctionAt(first.getAddress()) == null) {
						if (C6000Guards.hasFlowInto(program, first)) return null;
						Instruction before = listing.getInstructionBefore(first.getAddress());
						if (before != null && !settled(program, before, r, slowest.computeIfAbsent(r, x -> slowestWrite(function, x)))) return null;
					}
					return new int[] { 1, t, q.whenNonzero() == p.whenNonzero() ? 0 : 1 };
				}
			}
			// cur lies between the two: no way in, and it neither clears nor refills a latch the
			// earlier branch may hold.
			if (C6000Guards.hasFlowInto(program, cur)) return null;
			if (writes(hw, r) && !samePacket) written = true;
			for (String land : new String[] { "c_land1", "c_land2" })
				if (C6000PacketStagingAnalyzer.field(cur, land) != 0) touched.add(C6000PacketStagingAnalyzer.field(cur, land + "_t"));
			if (C6000PacketStagingAnalyzer.field(cur, "c_inert_wrap") != 0) touched.add(C6000PacketStagingAnalyzer.field(cur, "c_latch_t"));
			cur = listing.getInstructionBefore(cur.getAddress());
		}
		return null;
	}

	/** A compact predicate in a 16-bit branch's mnemonic: [A0], [!A0], [B0] or [!B0]. */
	private static final java.util.regex.Pattern COMPACT_PREDICATE = java.util.regex.Pattern.compile("^_?\\[(!?)([AB]0)\\]");

	/**
	 * The predicate a latched branch records in its latch: a 32-bit one's encoded predicate (no
	 * guard), or a predicated compact one's, which its latched form records as it is (c6000_compact_latched.sinc).
	 * Null for anything else.
	 */
	private static C6000Guards.Predicate latchSource(Program program, Instruction ins, Instruction hw) throws MemoryAccessException {
		if (latchedOnPredicate(ins)) return C6000Guards.encoded(program, hw);
		if (ins.getLength() != 2 || C6000PacketStagingAnalyzer.field(ins, "c_inert_wrap") != 1) return null;
		var m = COMPACT_PREDICATE.matcher(ins.getMnemonicString());
		if (!m.find()) return null;
		Register reg = program.getRegister(m.group(2));
		return reg == null ? null : new C6000Guards.Predicate(reg, m.group(1).isEmpty());
	}

	/** A latched 32-bit branch whose latch records its own predicate (no guard, no drop). */
	private static boolean latchedOnPredicate(Instruction ins) {
		int wrap = C6000PacketStagingAnalyzer.field(ins, "c_inert_wrap");
		return (wrap == 1 || wrap == 2) && ins.getLength() == 4 && C6000PacketStagingAnalyzer.field(ins, "c_guard") == 0
			&& C6000PacketStagingAnalyzer.field(ins, "c_drop") == 0;
	}

	/** Cycles after it issues by which a load's result can be read (four delay slots, SPRUFE8B 3.4). */
	private static final int LOAD = 5;

	/** The same for the slowest write of {@code r} in {@code function}, at least {@link #LOAD}: MPYDP takes ten. */
	private static int slowestWrite(Function function, Register r) {
		int cycles = LOAD;
		for (Instruction ins : function.getProgram().getListing().getInstructions(function.getBody(), true)) {
			Instruction hw = C6000PacketStagingAnalyzer.hardware(ins);
			int delay = C6000CallAnalyzer.resultDelay(hw);
			if (delay >= cycles && writes(hw, r)) cycles = delay + 1;
		}
		return cycles;
	}

	/**
	 * Is no write of {@code r} in flight behind {@code last}'s packet, that is, where the next one issues? Every packet
	 * scanned back from there counts with its cycles, {@code last}'s own included: a load and a NOP 4 behind it are done.
	 * A branch may land in that run only from within it, and the scan goes back past it. The cycles of its way are not
	 * counted, so before such a landing no write that takes longer than a cycle is let pass (a function's entry is
	 * reached by a call, after which nothing is in flight). {@code slowest} is {@link #slowestWrite}: no older write
	 * can be in flight.
	 */
	private static boolean settled(Program program, Instruction last, Register r, int slowest) throws MemoryAccessException {
		var listing = program.getListing();
		Instruction cur = last;
		int behind = 0, packet = 1, needed = 0;
		java.util.List<Address> sources = new java.util.ArrayList<>();
		for (int scanned = 0; cur != null && scanned < MAX_SCAN; scanned++) {
			Instruction hw = C6000PacketStagingAnalyzer.hardware(cur);
			if (writes(hw, r) && !C6000PipelineCompiler.singleCycle(hw)) {
				int delay = C6000CallAnalyzer.resultDelay(hw);
				if (delay == 0 || !sources.isEmpty()) return false;
				needed = Math.max(needed, delay + 1);
			}
			Integer cycles = C6000ExecutionPackets.cycles(program, hw);
			if (cycles == null) return false;
			packet = Math.max(packet, cycles);
			Instruction prev = listing.getInstructionBefore(cur.getAddress());
			boolean starts = prev == null || !C6000ExecutionPackets.parallelWithNext(program, prev);
			if (starts && behind + packet < needed) return false;
			if (program.getFunctionManager().getFunctionAt(cur.getAddress()) != null) return starts && within(sources, cur);
			if (program.getSymbolTable().isExternalEntryPoint(cur.getAddress())) return false;
			for (var ref : program.getReferenceManager().getReferencesTo(cur.getAddress()))
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) sources.add(ref.getFromAddress());
			if (prev == null) return within(sources, cur);
			if (starts) {
				behind += packet;
				// Far enough back on the fall-through path; a branch that lands in the run must lie in
				// it, so go on until all of them do.
				if (behind >= slowest && within(sources, cur)) return true;
				packet = 1;
				needed = 0;
			}
			cur = prev;
		}
		return false;
	}

	/** How far back the scan goes for a branch that lands in the run. */
	private static final int MAX_SCAN = 64;

	/** Do all of {@code sources} lie in the run scanned back to {@code first}, before the pair? */
	private static boolean within(java.util.List<Address> sources, Instruction first) {
		for (Address from : sources) if (from.compareTo(first.getAddress()) < 0) return false;
		return true;
	}

	private static boolean writes(Instruction hw, Register r) {
		for (var op : hw.getPcode()) {
			var out = op.getOutput();
			if (out != null && out.isRegister() && out.getOffset() < r.getOffset() + r.getMinimumByteSize()
				&& r.getOffset() < out.getOffset() + out.getSize()) return true;
		}
		return false;
	}
}
