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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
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
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Predicate regions. Compiled code interleaves instructions on one predicate with unpredicated ones,
 * most of all in a conditional call's delay slots:
 * <pre>
 *   [A0] B    f          ; a call where A0 is nonzero
 *   [A0] MVK  5,B4       ; its argument, set in a delay slot
 *        MVK  3,A5       ; unrelated work
 *   [A0] MVK  7,A4       ; another argument
 * </pre>
 * Ghidra's decompiler joins two tests of one predicate only where nothing runs between them, so here
 * it keeps three: B4 and A4 reach the call through merges with their values from where A0 is zero,
 * which show as inputs the function never has. This moves
 * each unpredicated instruction that lies between two members of a region, and that nothing in
 * between depends on, ahead of the region's first member: context fields c_hoist and c_hoist_n there,
 * c_hoisted on the moved one (c6000.sinc; C6000HoistPayload). The members' tests are then adjacent.
 * <p>
 * A region is a straight line in p-code order (nothing flows into it but at its start; a branch's
 * delay slots run before its transfer, which ends the region) whose members are 32-bit instructions
 * predicated on one register R, and the transfer of a branch on R; nothing in it writes R. An
 * instruction moves only if it has no flow and no user operation, is neither staged nor latched, and
 * nothing it passes writes what it reads or reads or writes what it writes (a load passes no store,
 * a store no load or store).
 */
public final class C6000RegionAnalyzer extends AbstractAnalyzer {
	private static final String[] FIELDS = { "c_hoist", "c_hoist_n", "c_hoisted" };
	private static final int MAX_MOVED = 15;

	public C6000RegionAnalyzer() {
		super("C6000 Predicate Regions",
			"Moves unpredicated instructions out from between instructions on one predicate, so the " +
				"decompiler tests the predicate once (a conditional call's arguments, for one)",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After predicate drops, whose instructions are unpredicated here; before implied guards.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after().after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_hoist") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int moved = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			try {
				moved += regions(program, function, monitor);
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (Exception e) {
				log.appendMsg(getName(), "left " + function.getName() + " as it was: " + e.getMessage());
			}
		}
		if (moved > 0) Msg.info(this, getName() + "> moved " + moved + " instruction(s)");
		return true;
	}

	/** One step of a straight line in p-code order: an instruction, or a branch's transfer after its slots. */
	private record Step(Instruction ins, boolean transfer) {}

	/** What an instruction's hardware p-code reads and writes. */
	private record Effects(Set<Long> reads, Set<Long> writes, boolean load, boolean store, boolean movable) {}

	static int regions(Program program, Function function, TaskMonitor monitor) throws Exception {
		Map<Address, int[]> want = new TreeMap<>();
		for (List<Step> line : lines(program, function)) {
			monitor.checkCancelled();
			for (String name : new String[] { "A0", "A1", "A2", "B0", "B1", "B2" })
				region(program, line, program.getRegister(name), want);
		}
		int moved = 0;
		Map<Address, Map<Address, Map<Register, BigInteger>>> units = new TreeMap<>();
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			int[] w = want.getOrDefault(ins.getAddress(), new int[3]);
			moved += w[2];
			Map<Register, BigInteger> change = new HashMap<>();
			for (int i = 0; i < FIELDS.length; i++) {
				Register field = program.getRegister(FIELDS[i]);
				BigInteger now = C6000PacketStagingAnalyzer.value(ins, field, false);
				if ((now == null ? 0 : now.intValue()) != w[i]) change.put(field, BigInteger.valueOf(w[i]));
			}
			if (change.isEmpty()) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			units.computeIfAbsent(owner.getAddress(), k -> new HashMap<>()).put(ins.getAddress(), change);
		}
		for (var unit : units.entrySet()) C6000DelaySlots.recontext(program, unit.getKey(), unit.getValue());
		return moved;
	}

	/** The function's straight lines: each a run of steps nothing flows into but at its start. */
	private static List<List<Step>> lines(Program program, Function function) {
		List<List<Step>> lines = new ArrayList<>();
		List<Step> line = new ArrayList<>();
		Instruction window = null;      // the branch whose slots these are
		int slotsLeft = 0;
		Instruction prev = null;
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			// A branch's fall-through is past its delay window; its first slot follows it all the same.
			boolean next = prev != null && (prev.getFallThrough() != null && prev.getFallThrough().equals(ins.getAddress())
				|| prev.getDelaySlotDepth() > 0 && ins.isInDelaySlot() && prev.getMaxAddress().next().equals(ins.getAddress()));
			boolean joined = next && !C6000Guards.hasFlowInto(program, ins);
			if (!joined) {
				if (!line.isEmpty()) lines.add(line);
				line = new ArrayList<>();
				window = null;
				slotsLeft = 0;
			}
			line.add(new Step(ins, false));
			if (slotsLeft > 0 && --slotsLeft == 0) line.add(new Step(window, true));
			if (ins.getDelaySlotDepth() > 0) {
				window = ins;
				slotsLeft = C6000DelaySlots.slots(program, ins);
			}
			else if (slotsLeft == 0 && !ins.getFlowType().equals(ghidra.program.model.symbol.RefType.FALL_THROUGH)) {
				line.add(new Step(ins, true));
			}
			prev = ins;
		}
		if (!line.isEmpty()) lines.add(line);
		return lines;
	}

	/** Find the regions on R in one line and record their heads and moved instructions. */
	private static void region(Program program, List<Step> line, Register r, Map<Address, int[]> want) throws MemoryAccessException {
		Map<Instruction, Effects> effects = new HashMap<>();
		int head = -1;
		List<Integer> pending = new ArrayList<>(), moved = new ArrayList<>();
		for (int i = 0; i <= line.size(); i++) {
			Step step = i < line.size() ? line.get(i) : null;
			int kind = step == null ? BARRIER : kind(program, step, r, effects);
			if (kind == MEMBER || kind == MEMBER_LAST) {
				if (head >= 0 && !pending.isEmpty()) {
					// The member is adjacent to the one before once everything pending moves ahead of the head.
					boolean all = moved.size() + pending.size() <= MAX_MOVED;
					for (int k = 0; all && k < pending.size(); k++)
						all = passes(line, head, pending.get(k), moved, pending, effects);
					if (all) moved.addAll(pending);
					else {
						commit(line, head, moved, want, effects);
						head = -1;
						moved = new ArrayList<>();
					}
				}
				pending = new ArrayList<>();
				if (kind == MEMBER_LAST || writes(effects, step, r)) {
					commit(line, head, moved, want, effects);
					head = -1;
					moved = new ArrayList<>();
				}
				else if (head < 0 && !step.transfer()) head = i;
				continue;
			}
			if (kind == OTHER && head >= 0 && !writes(effects, step, r)) {
				pending.add(i);
				continue;
			}
			if (kind == EMPTY) continue;
			commit(line, head, moved, want, effects);
			head = -1;
			moved = new ArrayList<>();
			pending = new ArrayList<>();
		}
	}

	private static final int MEMBER = 0, MEMBER_LAST = 1, OTHER = 2, EMPTY = 3, BARRIER = 4;

	private static int kind(Program program, Step step, Register r, Map<Instruction, Effects> effects) throws MemoryAccessException {
		Instruction ins = step.ins();
		if (step.transfer()) {
			var p = C6000Guards.encoded(program, C6000PacketStagingAnalyzer.hardware(ins));
			return p != null && p.register().equals(r) ? MEMBER_LAST : BARRIER;
		}
		// Staged and latched instructions stay where they are, and so do those with a part in a software loop.
		if (C6000PacketStagingAnalyzer.stagedOrLatched(ins) || C6000PacketStagingAnalyzer.field(ins, "c_spany") != 0) return BARRIER;
		Instruction hw = C6000PacketStagingAnalyzer.hardware(ins);
		if (ins.getDelaySlotDepth() > 0) return BARRIER;      // a branch: its own reads come first
		if (C6000PredicateDropAnalyzer.isDropped(ins)) {
			// Runs either way (C6000PredicateDropAnalyzer): unpredicated work like any other.
			Effects e = effects(program, hw, true);
			effects.put(ins, e);
			if (!e.movable()) return BARRIER;
			return e.reads().isEmpty() && e.writes().isEmpty() && !e.load() && !e.store() ? EMPTY : OTHER;
		}
		var p = C6000Guards.encoded(program, hw);
		if (p != null) return p.register().equals(r) ? MEMBER : BARRIER;
		if (hw.getLength() != 4 && isPredicatedCompact(hw)) return BARRIER;
		Effects e = effects(program, hw);
		effects.put(ins, e);
		if (!e.movable()) return BARRIER;
		return e.reads().isEmpty() && e.writes().isEmpty() && !e.load() && !e.store() ? EMPTY : OTHER;
	}

	/** A compact instruction whose p-code tests a register: its predicate is not in its encoding. */
	private static boolean isPredicatedCompact(Instruction hw) {
		for (PcodeOp op : hw.getPcode()) if (op.getOpcode() == PcodeOp.CBRANCH) return true;
		return false;
	}

	private static Effects effects(Program program, Instruction hw) {
		return effects(program, hw, false);
	}

	/** With {@code dropped}, the instruction's own test is passed over: it runs either way. */
	private static Effects effects(Program program, Instruction hw, boolean dropped) {
		Set<Long> reads = new HashSet<>(), writes = new HashSet<>();
		boolean load = false, store = false, movable = hw.getFlowType().equals(ghidra.program.model.symbol.RefType.FALL_THROUGH);
		PcodeOp[] ops = hw.getPcode();
		boolean test = false;
		for (int i = 0; i < ops.length; i++) {
			PcodeOp op = ops[i];
			if (dropped && !test && op.getOpcode() == PcodeOp.CBRANCH && C6000Guards.skipsToEnd(ops, i)) {
				test = true;
				for (Varnode in : op.getInputs()) bytes(in, reads);
				continue;
			}
			switch (op.getOpcode()) {
				case PcodeOp.BRANCH: case PcodeOp.CBRANCH: case PcodeOp.BRANCHIND: case PcodeOp.CALL:
				case PcodeOp.CALLIND: case PcodeOp.RETURN: case PcodeOp.CALLOTHER:
					movable = false;
					break;
				case PcodeOp.LOAD: load = true; break;
				case PcodeOp.STORE: store = true; break;
				default: break;
			}
			for (Varnode in : op.getInputs()) bytes(in, reads);
			bytes(op.getOutput(), writes);
		}
		return new Effects(reads, writes, load, store, movable);
	}

	/** The register bytes a varnode covers (one entry per byte, so overlaps meet). */
	private static void bytes(Varnode v, Set<Long> into) {
		if (v == null || !v.isRegister()) return;
		for (int b = 0; b < v.getSize(); b++) into.add(v.getOffset() + b);
	}

	private static boolean writes(Map<Instruction, Effects> effects, Step step, Register r) {
		if (step.transfer()) return false;
		Effects e = effects.get(step.ins());
		if (e == null) {
			for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(step.ins()).getPcode()) {
				Varnode out = op.getOutput();
				if (out != null && out.isRegister() && out.getOffset() < r.getOffset() + r.getMinimumByteSize()
					&& r.getOffset() < out.getOffset() + out.getSize()) return true;
			}
			return false;
		}
		for (int b = 0; b < r.getMinimumByteSize(); b++) if (e.writes().contains(r.getOffset() + b)) return true;
		return false;
	}

	/** May line[at] move up past every step from line[from] on that does not move itself? */
	private static boolean passes(List<Step> line, int from, int at, List<Integer> moved, List<Integer> pending,
			Map<Instruction, Effects> effects) {
		Effects u = effects.get(line.get(at).ins());
		if (u == null) return false;
		for (int j = from; j < at; j++) {
			if (moved.contains(j) || pending.contains(j)) continue;
			Step s = line.get(j);
			if (s.transfer()) return false;
			Effects e = s.ins().getDelaySlotDepth() > 0 ? branchEffects(s.ins()) : effects.get(s.ins());
			if (e == null) e = effects(s.ins().getProgram(), C6000PacketStagingAnalyzer.hardware(s.ins()));
			if (e == null) return false;
			for (Long b : u.reads()) if (e.writes().contains(b)) return false;
			for (Long b : u.writes()) if (e.writes().contains(b) || e.reads().contains(b)) return false;
			if (u.load() && e.store() || u.store() && (e.load() || e.store())) return false;
		}
		return true;
	}

	/**
	 * What a branch with a delay window reads where it issues, ahead of its slots: its predicate. Its
	 * transfer is a step of its own. A branch through a register is not passed.
	 */
	private static Effects branchEffects(Instruction branch) {
		if (branch.getFlowType().isComputed()) return null;
		Set<Long> reads = new HashSet<>();
		try {
			var p = C6000Guards.encoded(branch.getProgram(), C6000PacketStagingAnalyzer.hardware(branch));
			if (p != null) for (int b = 0; b < p.register().getMinimumByteSize(); b++) reads.add(p.register().getOffset() + (long) b);
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return new Effects(reads, Set.of(), false, false, false);
	}

	/**
	 * Can this instruction carry the moved p-code? The injection follows its own p-code, so it must
	 * have no branch (C6000HoistPayload): unpredicated, no flow, outside any delay window, as listed.
	 */
	private static boolean anchor(Instruction ins) {
		if (C6000PacketStagingAnalyzer.stagedOrLatched(ins) || C6000PacketStagingAnalyzer.field(ins, "c_spany") != 0 || ins.isInDelaySlot() || ins.getDelaySlotDepth() > 0
			|| !ins.getFlowType().equals(ghidra.program.model.symbol.RefType.FALL_THROUGH)) return false;
		for (PcodeOp op : ins.getPcode()) {
			switch (op.getOpcode()) {
				case PcodeOp.BRANCH: case PcodeOp.CBRANCH: case PcodeOp.BRANCHIND: case PcodeOp.CALL:
				case PcodeOp.CALLIND: case PcodeOp.RETURN: case PcodeOp.CALLOTHER:
					return false;
				default: break;
			}
		}
		return true;
	}

	private static void commit(List<Step> line, int head, List<Integer> moved, Map<Address, int[]> want,
			Map<Instruction, Effects> effects) {
		if (head < 0 || moved.isEmpty()) return;
		// The anchor: the nearest instruction before the head that can carry the moved p-code.
		int anchor = -1;
		for (int j = head - 1; j >= 0 && head - j <= C6000HoistPayload.REACH; j--) {
			Step s = line.get(j);
			if (s.transfer()) return;
			if (anchor(s.ins())) {
				anchor = j;
				break;
			}
		}
		if (anchor < 0) return;
		for (int k : moved) if (!passes(line, anchor + 1, k, moved, List.of(), effects)) return;
		// No other region's anchor or moved instruction between this anchor and its last moved one.
		int last = moved.get(moved.size() - 1);
		if (line.get(last).ins().getAddress().subtract(line.get(anchor).ins().getAddress()) >= 4L * C6000HoistPayload.REACH) return;
		for (int j = anchor; j <= last; j++) if (!line.get(j).transfer() && want.containsKey(line.get(j).ins().getAddress())) return;
		want.put(line.get(anchor).ins().getAddress(), new int[] { 1, moved.size(), 0 });
		for (int k : moved) want.put(line.get(k).ins().getAddress(), inPlace(line.get(k).ins()));
	}

	/** The fields of a moved instruction: how its own p-code is left out where it stands (c6000.sinc, c_hoist_n). */
	private static int[] inPlace(Instruction ins) {
		if (!ins.isInDelaySlot()) return new int[] { 0, 0, 1 };
		return new int[] { 0, C6000CallAnalyzer.baseName(ins).startsWith("ADDKPC") && linkOnly(ins) ? 2 : 1, 1 };
	}

	/** Does the instruction write B3 and nothing else? */
	private static boolean linkOnly(Instruction ins) {
		Varnode link = new Varnode(ins.getProgram().getRegister("B3").getAddress(), 4);
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(ins).getPcode())
			if (op.getOutput() == null || !op.getOutput().isUnique() && !op.getOutput().equals(link)) return false;
		return true;
	}
}
