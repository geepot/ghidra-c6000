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
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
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
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Predicate drops. A predicated instruction leaves its register as it was where it does not run, so
 * the decompiler merges the new value with the old one:
 * <pre>
 *   [A0] B    f          ; a call where A0 is nonzero
 *   [A0] MVK  5,B4       ; its argument
 *        ...             ; where A0 is zero, B4 is written before anything reads it
 * </pre>
 * Where A0 is zero, the old B4 is never read, so the merge only carries a value nothing uses, often
 * one from before the function or left by an earlier call (in_, extraout_). Where no path on
 * which the instruction does not run reads the old value of what it writes, it may as well run: this
 * sets the context field c_drop there, and Cond leaves the test out (c6000.sinc).
 * <p>
 * The proof follows each path from the instruction where its predicate P fails (C6000PathWalk, which
 * also follows latched branches and their landings): P's register Q starts with the value that makes
 * P fail. A call reads its arguments (its committed parameters, or every argument register) and B3,
 * B14 and B15, and writes nothing that is known here; a return reads the callee-saved registers and the
 * function's return value; a jump out of the function both. A path the search cannot follow, or more
 * than {@link #BUDGET} states, leaves the predicate as it is.
 * <p>
 * The instruction may only write general registers, with no load, store, user operation or flow: run
 * where it did not, it changes only values nothing reads.
 */
public class C6000PredicateDropAnalyzer extends AbstractAnalyzer {
	/** Instructions one proof may visit. */
	static final int BUDGET = 400;

	/** Only adds drops: after predicate regions and implied guards, which took the earlier ones as given. */
	private final boolean addOnly;

	public C6000PredicateDropAnalyzer() {
		this("C6000 Predicate Drops",
			"Lets a predicated instruction run unconditionally where, when its predicate fails, nothing " +
				"reads the old value of what it writes, so the decompiler has no merge with that value",
			// After the functions, windows, staging and latched branches are final; before predicate
			// regions and implied guards, which see dropped instructions as unpredicated.
			AnalysisPriority.DATA_TYPE_PROPOGATION.after().after().after(), false);
	}

	protected C6000PredicateDropAnalyzer(String name, String description, AnalysisPriority priority, boolean addOnly) {
		super(name, description, AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		setPriority(priority);
		this.addOnly = addOnly;
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_drop") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int dropped = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			try {
				dropped += drops(program, function, monitor, addOnly);
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (Exception e) {
				log.appendMsg(getName(), "left " + function.getName() + " as it was: " + e.getMessage());
			}
		}
		if (dropped > 0) Msg.info(this, getName() + "> dropped " + dropped + " predicate(s)");
		return true;
	}

	static boolean isDropped(Instruction ins) {
		return C6000PacketStagingAnalyzer.field(ins, "c_drop") != 0;
	}

	static int drops(Program program, Function function, TaskMonitor monitor, boolean addOnly) throws Exception {
		Proof proof = new Proof(program, function);
		Set<Address> want = new HashSet<>();
		for (Instruction x : program.getListing().getInstructions(function.getBody(), true)) {
			monitor.checkCancelled();
			if (addOnly && isDropped(x)) continue;
			if (proof.droppable(x)) want.add(x.getAddress());
		}
		Register field = program.getRegister("c_drop");
		Map<Address, Map<Address, Map<Register, BigInteger>>> units = new TreeMap<>();
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			boolean now = isDropped(ins), w = want.contains(ins.getAddress());
			if (now == w || addOnly && now) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			units.computeIfAbsent(owner.getAddress(), k -> new HashMap<>())
				.put(ins.getAddress(), Map.of(field, w ? BigInteger.ONE : BigInteger.ZERO));
		}
		for (var unit : units.entrySet()) C6000DelaySlots.recontext(program, unit.getKey(), unit.getValue());
		return want.size();
	}

	static final class Proof {
		private final Program program;
		private final Function function;
		private final Set<Long> gpr = new HashSet<>();
		/** As masks of C6000PathWalk.gpr: what a call of unknown signature reads, what any call reads,
		 * what a return reads. */
		private final long callerArgs, always, returnLive;
		private final String[] lifted;
		/** Body instructions of SPLOOPW loops whose predicate always holds (C6000SoftwareLoops.alwaysTrueGuards). */
		private final Set<Address> loopTrue;

		Proof(Program program, Function function) {
			this.program = program;
			this.function = function;
			loopTrue = C6000SoftwareLoops.alwaysTrueGuards(program, function);
			for (String side : new String[] { "A", "B" })
				for (int n = 0; n < 32; n++) bytes(program.getRegister(side + n), gpr);
			long args = 0, saved = 0;
			for (int n = 3; n <= 13; n++) args |= C6000PathWalk.gpr("A" + n, "B" + n);
			always = C6000PathWalk.gpr("B3", "B14", "B15");
			callerArgs = args | always;
			for (int n = 10; n <= 15; n++) saved |= C6000PathWalk.gpr("A" + n, "B" + n);
			returnLive = saved | returned(function);
			lifted = java.util.Arrays.stream(C6000PacketStagingAnalyzer.LIFTING)
				.filter(n -> !n.startsWith("c_guard") && !n.startsWith("c_hoist") && !n.equals("c_drop"))
				.toArray(String[]::new);
		}

		private static void bytes(Register r, Set<Long> into) {
			if (r == null) return;
			for (int b = 0; b < r.getMinimumByteSize(); b++) into.add(r.getOffset() + (long) b);
		}

		private static void bytes(Varnode v, Set<Long> into) {
			if (v == null || !v.isRegister()) return;
			for (int b = 0; b < v.getSize(); b++) into.add(v.getOffset() + b);
		}

		/** The registers that hold the function's return value; A5:A4 where its signature is not known. */
		private static long returned(Function f) {
			long a5a4 = C6000PathWalk.gpr("A4", "A5");
			if (f.getSignatureSource() == SourceType.DEFAULT || f.getReturn() == null) return a5a4;
			if (f.getReturnType() instanceof ghidra.program.model.data.VoidDataType) return 0;
			var regs = f.getReturn().getVariableStorage().getRegisters();
			if (regs == null || regs.isEmpty()) return a5a4;
			long m = 0;
			for (Register r : regs) m |= C6000PathWalk.gpr(r);
			return m;
		}

		/** What a call to {@code target} reads: its committed parameters, or every argument register. */
		private long callReads(Address target) {
			Function callee = target == null ? null : program.getFunctionManager().getFunctionAt(target);
			if (callee == null || callee.getSignatureSource() == SourceType.DEFAULT || callee.hasVarArgs()) return callerArgs;
			long out = always;
			for (Parameter p : callee.getParameters()) {
				if (!p.getVariableStorage().isValid()) return callerArgs;
				var regs = p.getVariableStorage().getRegisters();
				if (regs != null) for (Register r : regs) out |= C6000PathWalk.gpr(r);
			}
			return out;
		}

		private boolean isLifted(Instruction ins) {
			for (String name : lifted) if (C6000PacketStagingAnalyzer.field(ins, name) != 0) return true;
			return false;
		}

		/** May {@code x} run where its predicate fails? */
		boolean droppable(Instruction x) throws MemoryAccessException {
			// A predicate that is true wherever the instruction runs (a SPLOOPW body's own condition).
			if (loopTrue.contains(x.getAddress()))
				return x.getLength() == 4 && x.getFlowType().equals(RefType.FALL_THROUGH) && x.getDelaySlotDepth() == 0;
			if (x.getLength() != 4 && x.getLength() != 2 || isLifted(x) || C6000PacketStagingAnalyzer.stagedOrLatched(x)
				|| !x.getFlowType().equals(RefType.FALL_THROUGH) || x.getDelaySlotDepth() > 0) return false;
			Instruction hw = C6000PacketStagingAnalyzer.hardware(x);
			// A 32-bit instruction's creg/z, or a predicated 16-bit MVK's prefix (c6000_compact.sinc: c_drop there too).
			C6000Guards.Predicate p = hw.getLength() == 2 ? C6000Guards.compactPredicate(program, hw) : C6000Guards.encoded(program, hw);
			if (p == null) return false;
			PcodeOp[] ops = hw.getPcode();
			Set<Long> w = new HashSet<>();
			long wm = 0;
			boolean test = false;
			for (int i = 0; i < ops.length; i++) {
				PcodeOp op = ops[i];
				switch (op.getOpcode()) {
					case PcodeOp.CBRANCH:
						if (!test && C6000Guards.skipsToEnd(ops, i)) {
							test = true;
							continue;
						}
						return false;
					case PcodeOp.BRANCH: case PcodeOp.BRANCHIND: case PcodeOp.CALL: case PcodeOp.CALLIND:
					case PcodeOp.RETURN: case PcodeOp.CALLOTHER: case PcodeOp.LOAD: case PcodeOp.STORE:
						return false;
					default: break;
				}
				Varnode out = op.getOutput();
				if (out == null || out.isUnique()) continue;
				if (!out.isRegister()) return false;
				for (int b = 0; b < out.getSize(); b++) {
					if (!gpr.contains(out.getOffset() + b)) return false;
					w.add(out.getOffset() + b);
				}
				wm |= C6000PathWalk.gpr(program.getRegister(out.getAddress(), out.getSize()));
			}
			if (!test || w.isEmpty()) return false;
			// It reads a register it writes before writing it (MVKH keeps the low half, SET/CLR the other
			// bits): run where its predicate fails, it would read the old value there.
			if (readsOwnOutput(ops, w)) return false;
			// Another member of its packet that writes the same register runs where x does not (two
			// writes of one register in a packet are on opposite predicates): run either way, one of
			// the two would overwrite the other.
			if (packetWrites(x, w)) return false;
			// A later member of its packet that reads that register reads its old value (SPRUFE8B 3.5), but
			// its p-code runs after x's. Staging leaves such a pair alone where opposite predicates keep them
			// apart, which they no longer do once x runs either way.
			if (packetReads(x, w)) return false;
			return wm != 0 && walk(x, p, wm);
		}

		/** Does an op read a byte of {@code w} before an op of the same instruction writes it? */
		private static boolean readsOwnOutput(PcodeOp[] ops, Set<Long> w) {
			Set<Long> written = new HashSet<>();
			for (PcodeOp op : ops) {
				for (Varnode in : op.getInputs())
					if (in.isRegister())
						for (int b = 0; b < in.getSize(); b++) {
							long at = in.getOffset() + b;
							if (w.contains(at) && !written.contains(at)) return true;
						}
				Varnode out = op.getOutput();
				if (out != null && out.isRegister()) for (int b = 0; b < out.getSize(); b++) written.add(out.getOffset() + b);
			}
			return false;
		}

		/** Does another member of x's execute packet write any of {@code w}? */
		private boolean packetWrites(Instruction x, Set<Long> w) throws MemoryAccessException {
			var listing = program.getListing();
			Instruction first = x;
			for (Instruction prev = listing.getInstructionBefore(first.getAddress()); prev != null
					&& C6000ExecutionPackets.parallelWithNext(program, prev); prev = listing.getInstructionBefore(prev.getAddress()))
				first = prev;
			for (Instruction cur = first; cur != null; cur = listing.getInstructionAfter(cur.getAddress())) {
				// A branch's p-code holds its delay slots' (delayslot), not writes of its own: they are members
				// of their own packets, checked as such.
				if (!cur.getAddress().equals(x.getAddress()) && cur.getDelaySlotDepth() == 0) {
					for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(cur).getPcode()) {
						Varnode out = op.getOutput();
						if (out != null && out.isRegister())
							for (int b = 0; b < out.getSize(); b++) if (w.contains(out.getOffset() + b)) return true;
					}
				}
				if (!C6000ExecutionPackets.parallelWithNext(program, cur)) break;
			}
			return false;
		}

		/** Does a member of x's execute packet behind it in address order read any of {@code w}, its predicate included? */
		private boolean packetReads(Instruction x, Set<Long> w) throws MemoryAccessException {
			for (Instruction cur = x; C6000ExecutionPackets.parallelWithNext(program, cur); ) {
				cur = program.getListing().getInstructionAfter(cur.getAddress());
				if (cur == null) break;
				Instruction hw = C6000PacketStagingAnalyzer.hardware(cur);
				Set<Long> in = new HashSet<>();
				C6000Guards.Predicate p = C6000Guards.predicate(program, hw);
				if (p != null) bytes(p.register(), in);
				// A branch's input objects hold its delay slots' too, which issue in later packets: its own
				// are its operand and predicate, and the counter of a BDEC or BPOS.
				if (hw.getPrototype().hasDelaySlots()) {
					bytes(hw.getRegister(0), in);
					bytes(C6000SamePacketHazardAnalyzer.counter(hw), in);
				}
				else for (Object o : hw.getInputObjects()) if (o instanceof Register r) bytes(r, in);
				if (overlaps(w, in)) return true;
			}
			return false;
		}

		/** Does every path from {@code x} where {@code p} fails write {@code w} before reading it? */
		private boolean walk(Instruction x, C6000Guards.Predicate p, long live) throws MemoryAccessException {
			var listing = program.getListing();
			int q = C6000PathWalk.PREDICATES.indexOf(p.register().getName());
			if (q < 0) return false;
			long qMask = C6000PathWalk.gpr(p.register());
			int facts = C6000PathWalk.withFact(0, q, p.whenNonzero() ? C6000PathWalk.ZERO : C6000PathWalk.NONZERO);
			C6000PathWalk.State start;
			// The rest of x's packet reads the old value either way.
			boolean mates = C6000ExecutionPackets.parallelWithNext(program, x);
			Instruction owner = C6000DelaySlots.unitOwner(program, x);
			if (owner != x) {
				// x is a delay slot: the rest of the window runs, then the owner transfers as it decided.
				int index = 0;
				for (Instruction cur = listing.getInstructionAfter(owner.getAddress()); cur != null
						&& !cur.getAddress().equals(x.getAddress()); cur = listing.getInstructionAfter(cur.getAddress())) {
					if (cur.getDelaySlotDepth() > 0 || !C6000PacketStagingAnalyzer.flow(cur).equals(RefType.FALL_THROUGH)) return false;
					for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(cur).getPcode()) {
						Varnode out = op.getOutput();
						if (out != null && out.isRegister() && (C6000PathWalk.gpr(program.getRegister(out.getAddress(), out.getSize())) & qMask) != 0)
							facts = 0;
					}
					index++;
				}
				int left = C6000DelaySlots.slots(program, owner) - index - 1;
				if (left < 0) return false;
				// A BDEC decided before it counted: what its counter holds now does not say how.
				Register counter = C6000SamePacketHazardAnalyzer.counted(owner);
				int decision = C6000PathWalk.decision(program, owner,
					counter != null && (C6000PathWalk.gpr(counter) & qMask) != 0 ? 0 : facts);
				Instruction next = listing.getInstructionAfter(x.getAddress());
				if (left > 0 && next == null) return false;
				start = new C6000PathWalk.State(left > 0 ? next.getAddress() : null, mates ? 0 : live, 0, facts, 0, 0, owner.getAddress(), left,
					decision, mates ? live : 0);
			}
			else {
				if (x.getFallThrough() == null) return false;
				start = new C6000PathWalk.State(x.getFallThrough(), mates ? 0 : live, 0, facts, 0, 0, null, 0, 0, mates ? live : 0);
			}
			C6000PathWalk.Rules rules = new C6000PathWalk.Rules() {
				@Override
				public long callReads(Instruction site, Address callee) {
					if (callee != null) return Proof.this.callReads(callee);
					Address[] flows = site.getFlows();
					return flows.length == 1 ? Proof.this.callReads(flows[0]) : callerArgs;
				}

				@Override
				public long callWrites(Instruction site, Address callee) {
					return 0;
				}

				@Override
				public long returnReads() {
					return returnLive;
				}

				@Override
				public long exitReads(Address target) {
					return Proof.this.callReads(target) | returnLive;
				}
			};
			Long read = C6000PathWalk.readsIfFollowed(program, function, rules, BUDGET, java.util.List.of(start));
			return read != null && read == 0;
		}

		private static boolean overlaps(Set<Long> a, Set<Long> b) {
			Set<Long> small = a.size() <= b.size() ? a : b, big = small == a ? b : a;
			for (Long x : small) if (big.contains(x)) return true;
			return false;
		}
	}
}
