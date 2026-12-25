// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/**
 * Implied guards (SPRUFE8B 3.6: an instruction runs only where its predicate register holds).
 * <p>
 * Compiled code sets a predicate register under another predicate and tests it later:
 * <pre>
 *   [A0]  MVK  0,A1          ; where A0 is nonzero, A1 = 0
 *   [!A0] CMPLT A3,0,A1      ; where A0 is zero, A1 = a compare
 *   [A1]  STW  A11,*A10[2]   ; runs only where A1 is nonzero, so only where A0 is zero
 * </pre>
 * Ghidra's decompiler merges the blocks under one predicate but does not see that the store's
 * predicate implies A0 == 0, so it joins the two paths before the store and shows the value on the
 * path that never stores (an unset A11). An implied guard is that second test: skip the store where
 * A0 is nonzero. {@link C6000ImpliedGuardAnalyzer} records it in the context fields {@code c_guard*},
 * and the SLEIGH table {@code Guard} puts it ahead of the instruction's own test, so the decompiler
 * sees the store in the block under !A0.
 * <p>
 * A guard is proved from the p-code the decompiler reads, on a straight line of instructions ending
 * at the instruction (each falls through to the next, and nothing else flows into any but the first):
 * for one value of a register Q, the last write of the instruction's predicate register R that runs
 * there is a constant under which the instruction does not run, every later write of R runs only for
 * the other value of Q, and nothing writes Q from that write to the instruction.
 */
public final class C6000Guards {
	/** The predicate registers by creg (SPRUFE8B Table 3-9); 0 and 7 are none. */
	private static final String[] CREG = { null, "B0", "B1", "B2", "A1", "A2", "A0", null };
	/** How far back a guard is looked for. */
	private static final int REACH = 24;

	/** A guard: skip the instruction where {@code register} is nonzero, or where it is zero. */
	record Guard(Register register, boolean skipIfNonzero) {}

	/** A predicate: the instruction runs where {@code register} is nonzero, or where it is zero. */
	record Predicate(Register register, boolean whenNonzero) {}

	/** One instruction's writes of R as the p-code makes them. */
	private record Write(Predicate predicate, Long value) {}

	private C6000Guards() {}

	/** The implied guard of the instruction at {@code at}, or null. */
	static Guard at(Program program, Address at) {
		Instruction x = program.getListing().getInstructionAt(at);
		if (x == null) return null;
		Predicate own;
		try {
			own = encoded(program, x);
		}
		catch (MemoryAccessException e) {
			return null;
		}
		// A dropped instruction runs either way (C6000PredicateDropAnalyzer): there is nothing to guard.
		if (own == null || hasFlowInto(program, x) || !plain(x) || C6000PredicateDropAnalyzer.isDropped(x)) return null;
		Register r = own.register();
		List<Instruction> line = new ArrayList<>();      // latest first
		Instruction cur = x;
		for (int i = 0; i < REACH; i++) {
			Instruction prev = program.getListing().getInstructionBefore(cur.getAddress());
			if (prev == null || prev.getFallThrough() == null || !prev.getFallThrough().equals(cur.getAddress())) break;
			// Staged writes and latched branches move writes and flow to other instructions.
			if (C6000PacketStagingAnalyzer.stagedOrLatched(prev)) return null;
			line.add(prev);
			if (hasFlowInto(program, prev)) break;
			cur = prev;
		}
		// The writes of R, latest first; the predicate register Q of the latest predicated one.
		Register q = null;
		List<Write> writes = new ArrayList<>();
		List<Integer> index = new ArrayList<>();
		for (int i = 0; i < line.size(); i++) {
			Write w = write(program, line.get(i), r);
			if (w == WRITES_NOTHING) continue;
			if (w == null) return null;                    // a write of R it cannot place
			if (w.predicate() != null) {
				if (q == null) q = w.predicate().register();
				else if (!q.equals(w.predicate().register())) return null;
			}
			writes.add(w);
			index.add(i);
			if (w.predicate() == null) break;              // unconditional: earlier writes are dead here
		}
		if (q == null || q.equals(r)) return null;
		for (boolean qNonzero : new boolean[] { true, false }) {
			// The last write of R that runs where Q is (non)zero.
			for (int k = 0; k < writes.size(); k++) {
				Write w = writes.get(k);
				boolean runs = w.predicate() == null || w.predicate().whenNonzero() == qNonzero;
				if (!runs) continue;
				if (w.value() == null) break;
				boolean xRuns = own.whenNonzero() ? w.value() != 0 : w.value() == 0;
				if (xRuns) break;
				// Q must hold from that write's test to the instruction.
				if (writesBetween(program, line, index.get(k), q)) break;
				return new Guard(q, qNonzero);
			}
		}
		return null;
	}

	private static final Write WRITES_NOTHING = new Write(null, null);

	/**
	 * Can this instruction carry a guard? Only one with no flow of its own, outside any delay window,
	 * neither staged nor latched nor marked for a software loop: a guard skips to the next instruction, past anything
	 * else its p-code holds.
	 */
	static boolean plain(Instruction x) {
		return x.getFlowType().equals(ghidra.program.model.symbol.RefType.FALL_THROUGH) && !x.isInDelaySlot()
			&& x.getDelaySlotDepth() == 0 && !C6000PacketStagingAnalyzer.stagedOrLatched(x) && C6000PacketStagingAnalyzer.field(x, "c_spany") == 0;
	}

	/** Does anything but the instruction before flow into this one? */
	static boolean hasFlowInto(Program program, Instruction insn) {
		for (var ref : program.getReferenceManager().getReferencesTo(insn.getAddress()))
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return true;
		return program.getSymbolTable().isExternalEntryPoint(insn.getAddress())
			|| program.getFunctionManager().getFunctionAt(insn.getAddress()) != null;
	}

	/** Is Q written by line[0..to] (to inclusive: the writer's own p-code after its test counts)? */
	private static boolean writesBetween(Program program, List<Instruction> line, int to, Register q) {
		for (int i = 0; i <= to; i++)
			for (PcodeOp op : line.get(i).getPcode())
				if (overlaps(op.getOutput(), q)) return true;
		return false;
	}

	/**
	 * The predicate of a predicated 16-bit MVK (SPRUFE8B G.3, Figure G-3: the only predicated compact form that
	 * is not a branch), from its [A0], [!A0], [B0] or [!B0] prefix; null for anything else.
	 */
	static Predicate compactPredicate(Program program, Instruction insn) {
		if (insn.getLength() != 2) return null;
		var m = java.util.regex.Pattern.compile("^_?\\[(!?)([AB]0)\\]MVK\\.").matcher(insn.toString());
		if (!m.find()) return null;
		Register reg = program.getRegister(m.group(2));
		return reg == null ? null : new Predicate(reg, m.group(1).isEmpty());
	}

	/**
	 * The predicate of an instruction of either width, or null: a 32-bit one's creg and z, a 16-bit one's [A0],
	 * [!A0], [B0] or [!B0] (SPRUFE8B appendix F.4: the predicated BNOP Sbs7c/Sbu8c, MVK and SPLOOP forms;
	 * c6000_compact.sinc CPred20, CPredCC).
	 */
	static Predicate predicate(Program program, Instruction insn) throws MemoryAccessException {
		if (insn.getLength() != 2) return encoded(program, insn);
		var m = COMPACT_PREDICATE.matcher(insn.toString());
		if (!m.find()) return null;
		Register reg = program.getRegister(m.group(2));
		return reg == null ? null : new Predicate(reg, m.group(1).isEmpty());
	}

	private static final java.util.regex.Pattern COMPACT_PREDICATE = java.util.regex.Pattern.compile("^_?\\[(!?)([AB]0)\\]");

	/** The predicate a 32-bit instruction is encoded with, or null. */
	static Predicate encoded(Program program, Instruction insn) throws MemoryAccessException {
		if (insn.getLength() != 4) return null;
		int word = program.getMemory().getInt(insn.getAddress());
		int creg = word >>> 29, z = (word >>> 28) & 1;
		if (CREG[creg] == null) return null;
		Register reg = program.getRegister(CREG[creg]);
		return reg == null ? null : new Predicate(reg, z == 0);
	}

	/**
	 * This instruction's write of R: nothing ({@link #WRITES_NOTHING}); a write under its own
	 * predicate, or unconditional, with its value where the p-code makes it a constant; or null where
	 * the p-code writes R in a way this cannot place (more than its own test, or partly).
	 */
	private static Write write(Program program, Instruction insn, Register r) {
		PcodeOp[] ops = insn.getPcode();
		int last = -1;
		for (int i = 0; i < ops.length; i++)
			if (overlaps(ops[i].getOutput(), r)) last = i;
		if (last < 0) return WRITES_NOTHING;
		Varnode out = ops[last].getOutput();
		if (!out.getAddress().equals(r.getAddress()) || out.getSize() != r.getMinimumByteSize()) return null;
		// The instruction's own test: one CBRANCH past the end of its p-code (Cond's <skip>), after at
		// most an implied guard of its own (to the next instruction; it never changes where the
		// instruction runs, so it is passed over). No other flow.
		int test = -1;
		Address next = insn.getFallThrough();
		for (int i = 0; i < ops.length; i++) {
			int code = ops[i].getOpcode();
			if (code == PcodeOp.CBRANCH && test < 0 && skipsToEnd(ops, i)) test = i;
			else if (code == PcodeOp.CBRANCH && test < 0 && next != null && ops[i].getInput(0).getAddress().equals(next)) continue;
			else if (code == PcodeOp.CBRANCH || code == PcodeOp.BRANCH || code == PcodeOp.BRANCHIND
				|| code == PcodeOp.CALL || code == PcodeOp.CALLIND || code == PcodeOp.RETURN) return null;
		}
		Predicate p;
		try {
			p = encoded(program, insn);
		}
		catch (MemoryAccessException e) {
			return null;
		}
		if ((p == null) != (test < 0)) return null;        // the test and the encoding must agree
		for (int i = 0; i < test; i++)
			if (overlaps(ops[i].getOutput(), r)) return null;  // R written before the test
		return new Write(p, constant(ops, last));
	}

	/** Does the CBRANCH at {@code i} jump, within the instruction, to the end of its p-code? */
	static boolean skipsToEnd(PcodeOp[] ops, int i) {
		Varnode target = ops[i].getInput(0);
		return target.isConstant() && i + target.getOffset() == ops.length;
	}

	/** The value op {@code at} writes, where only constants feed it through these ops; or null. */
	private static Long constant(PcodeOp[] ops, int at) {
		Map<Varnode, Long> known = new HashMap<>();
		for (int i = 0; i <= at; i++) {
			PcodeOp op = ops[i];
			Varnode out = op.getOutput();
			if (out == null) continue;
			Long v = fold(op, known);
			if (out.isUnique() && v != null) known.put(out, v);
			else if (out.isUnique()) known.remove(out);
			if (i == at) return v == null ? null : v & mask(out.getSize());
		}
		return null;
	}

	private static Long fold(PcodeOp op, Map<Varnode, Long> known) {
		Long a = op.getNumInputs() > 0 ? value(op.getInput(0), known) : null;
		Long b = op.getNumInputs() > 1 ? value(op.getInput(1), known) : null;
		int size = op.getOutput().getSize();
		switch (op.getOpcode()) {
			case PcodeOp.COPY: case PcodeOp.INT_ZEXT: return a;
			case PcodeOp.INT_SEXT: return a == null ? null : sext(a, op.getInput(0).getSize());
			case PcodeOp.INT_LEFT: return a == null || b == null ? null : (a << b) & mask(size);
			case PcodeOp.INT_RIGHT: return a == null || b == null ? null : (a >>> b) & mask(size);
			case PcodeOp.INT_SRIGHT: return a == null || b == null ? null : (sext(a, op.getInput(0).getSize()) >> b) & mask(size);
			case PcodeOp.INT_AND: return a == null || b == null ? null : a & b;
			case PcodeOp.INT_OR: return a == null || b == null ? null : a | b;
			case PcodeOp.INT_XOR: return a == null || b == null ? null : a ^ b;
			case PcodeOp.INT_ADD: return a == null || b == null ? null : (a + b) & mask(size);
			default: return null;
		}
	}

	private static Long value(Varnode v, Map<Varnode, Long> known) {
		if (v.isConstant()) return v.getOffset() & mask(v.getSize());
		return v.isUnique() ? known.get(v) : null;
	}

	private static long mask(int size) {
		return size >= 8 ? -1L : (1L << (8 * size)) - 1;
	}

	private static long sext(long v, int size) {
		int shift = 64 - 8 * size;
		return shift <= 0 ? v : (v << shift) >> shift;
	}

	private static boolean overlaps(Varnode out, Register reg) {
		if (out == null || !out.isRegister()) return false;
		long a = out.getOffset(), b = reg.getAddress().getOffset();
		return out.getAddress().getAddressSpace().equals(reg.getAddress().getAddressSpace())
			&& a < b + reg.getMinimumByteSize() && b < a + out.getSize();
	}
}
