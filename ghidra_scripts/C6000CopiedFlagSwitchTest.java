// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/copied-flag-switch.py image: f(a, b) switches over 0 to 3 through a table. Its index, a
// clobber of the index and a write that lowers its guard are predicated on copies of an exit branch's flag, made
// before that branch, which lands before the dispatch issues. f returns 10 + a for a in 0 to 3 and b != 0, 99 for
// a > 3 and b != 0, and 77 for b == 0. The dispatch must have the table's four cases, and f's high p-code, run for
// a = 0 to 5 and b = 0 and 1, must return exactly that, without reaching bad data. The controls g, h and i, whose
// dispatch no guard bounds, must have no cases. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

public class C6000CopiedFlagSwitchTest extends GhidraScript {
	private static final long F = 0x1000L;
	private static final long DISPATCH = 0x1040L;
	// Controls: no guard bounds their dispatch.
	private static final long G = 0x1074L, G_DISPATCH = 0x10bcL, H = 0x10c0L, H_DISPATCH = 0x1104L,
		I = 0x1108L, I_DISPATCH = 0x1150L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G, H, I }) disassemble(toAddr(at));
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			createFunction(toAddr(H), "h");
			createFunction(toAddr(I), "i");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("copied-flag-switch: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("copied-flag-switch: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		StringBuilder bad = new StringBuilder();
		if (c.contains("halt_baddata")) bad.append(" f's C reaches bad data;");
		if (!cases(DISPATCH).equals(java.util.Set.of(0x1044L, 0x104cL, 0x1054L, 0x105cL)))
			bad.append(" the dispatch's cases are " + cases(DISPATCH) + ", not k0 to k3;");
		if (!cases(G_DISPATCH).isEmpty()) bad.append(" g, B0 rewritten after its copies, has cases " + cases(G_DISPATCH) + ";");
		if (!cases(H_DISPATCH).isEmpty()) bad.append(" h, the copy B2 rewritten, has cases " + cases(H_DISPATCH) + ";");
		if (!cases(I_DISPATCH).isEmpty()) bad.append(" i, the copy B2 predicated, has cases " + cases(I_DISPATCH) + ";");
		for (long b = 0; b <= 1; b++) for (long i = 0; i <= 5; i++) {
			long want = b == 0 ? 77 : i <= 3 ? 10 + i : 99;
			String got;
			try {
				Long r = run(result.getHighFunction(), i, b, 0);
				got = String.valueOf(r);
				if (r != null && r == want) continue;
			}
			catch (IllegalStateException e) {
				got = e.getMessage();
			}
			bad.append(String.format(" f(%d, %d) = %s, not %d;", i, b, got, want));
		}
		if (bad.length() > 0) throw new AssertionError("copied-flag-switch:" + bad + "\n" + c);
		println("C6000_COPIED_FLAG_SWITCH_OK");
	}

	/** The computed-jump targets the branch at {@code at} has. */
	private java.util.Set<Long> cases(long at) {
		java.util.Set<Long> cases = new java.util.TreeSet<>();
		for (var ref : getReferencesFrom(toAddr(at)))
			if (ref.getReferenceType().isComputed() && ref.getReferenceType().isJump()) cases.add(ref.getToAddress().getOffset());
		return cases;
	}

	/** Runs f's high p-code with a in A4 and b in B4 (c unused, in A6): the value it returns, or null; IllegalStateException
	 * where it reads something other than its inputs. */
	private Long run(HighFunction high, long a, long b, long c) throws Exception {
		Map<Varnode, Long> value = new HashMap<>();
		PcodeBlockBasic block = (PcodeBlockBasic) high.getBasicBlocks().get(0);
		PcodeBlock from = null;
		for (int steps = 0; steps < 1000; steps++) {
			PcodeBlock next = null;
			// A block's MULTIEQUALs read together, by the edge it was entered on.
			Map<Varnode, Long> phi = new HashMap<>();
			for (Iterator<PcodeOp> ops = block.getIterator(); ops.hasNext();) {
				PcodeOp op = ops.next();
				if (op.getOpcode() == PcodeOp.MULTIEQUAL) {
					// An input no path here defines is an error only where it is used: the table base is
					// set only where the switch reads it.
					for (int k = 0; k < block.getInSize(); k++)
						if (block.getIn(k) == from) {
							try { phi.put(op.getOutput(), get(value, op.getInput(k), a, b, c)); }
							catch (IllegalStateException e) { phi.put(op.getOutput(), null); }
						}
					continue;
				}
				value.putAll(phi);
				phi.clear();
				Varnode out = op.getOutput();
				long x, y;
				try {
					// A branch's first input is its target, not a value; a LOAD's first is its space.
					boolean branch = op.getOpcode() == PcodeOp.BRANCH || op.getOpcode() == PcodeOp.CBRANCH || op.getOpcode() == PcodeOp.LOAD;
					x = op.getNumInputs() > 0 && !branch ? get(value, op.getInput(0), a, b, c) : 0;
					y = op.getNumInputs() > 1 ? get(value, op.getInput(1), a, b, c) : 0;
				}
				catch (IllegalStateException e) {
					// A value computed from one this path does not set is undefined too: an error only where a
					// branch, a load or the return uses it.
					int code = op.getOpcode();
					if (out != null && code != PcodeOp.CBRANCH && code != PcodeOp.BRANCHIND && code != PcodeOp.LOAD &&
						code != PcodeOp.RETURN && e.getMessage().contains("does not set")) {
						value.put(out, null);
						continue;
					}
					throw new IllegalStateException(e.getMessage() + " in " + op + " at " + op.getSeqnum().getTarget());
				}
				switch (op.getOpcode()) {
					case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> value.put(out, x);
					case PcodeOp.INT_SEXT -> value.put(out, sext(x, op.getInput(0).getSize()));
					case PcodeOp.INT_EQUAL -> value.put(out, x == y ? 1L : 0L);
					case PcodeOp.INT_NOTEQUAL -> value.put(out, x != y ? 1L : 0L);
					case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> value.put(out, x + y);
					case PcodeOp.INT_SUB -> value.put(out, x - y);
					case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> value.put(out, x & y);
					case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> value.put(out, x | y);
					case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> value.put(out, x ^ y);
					case PcodeOp.BOOL_NEGATE -> value.put(out, x == 0 ? 1L : 0L);
					case PcodeOp.CBRANCH -> next = y != 0 ? block.getTrueOut() : block.getFalseOut();
					case PcodeOp.BRANCH -> next = block.getOut(0);
					case PcodeOp.LOAD -> value.put(out, (long) getInt(toAddr(y)) & 0xffffffffL);
					case PcodeOp.INT_LESS -> value.put(out, Long.compareUnsigned(x, y) < 0 ? 1L : 0L);
					case PcodeOp.INT_LESSEQUAL -> value.put(out, Long.compareUnsigned(x, y) <= 0 ? 1L : 0L);
					case PcodeOp.INT_MULT -> value.put(out, x * y);
					case PcodeOp.INT_LEFT -> value.put(out, x << y);
					case PcodeOp.BRANCHIND -> {
						// The decompiler's jump table maps the switch value to its case; without one, the
						// value is the address.
						long to = x & 0xffffffffL;
						for (var table : high.getJumpTables())
							if (table.getSwitchAddress().equals(op.getSeqnum().getTarget())) {
								to = -1;
								Integer[] labels = table.getLabelValues();
								for (int k = 0; k < labels.length; k++)
									if (labels[k] == x) to = table.getCases()[k].getOffset();
							}
						for (int k = 0; k < block.getOutSize(); k++)
							if (block.getOut(k).getStart().getOffset() == to) next = block.getOut(k);
						if (next == null) throw new IllegalStateException("a dispatch on " + x + " that reaches no case");
					}
					case PcodeOp.RETURN -> {
						return op.getNumInputs() > 1 ? get(value, op.getInput(1), a, b, c) : null;
					}
					default -> throw new IllegalStateException("no model for " + op);
				}
				if (out != null && value.get(out) != null) value.put(out, mask(value.get(out), out.getSize()));
			}
			value.putAll(phi);
			if (next == null) {
				if (block.getOutSize() != 1) return null;
				next = block.getOut(0);
			}
			from = block;
			block = (PcodeBlockBasic) next;
		}
		return null;
	}

	private Long get(Map<Varnode, Long> value, Varnode v, long a, long b, long c) {
		if (v.isConstant()) return v.getOffset();
		if (value.containsKey(v)) {
			Long x = value.get(v);
			if (x == null) throw new IllegalStateException("a read of " + v + ", which this path does not set");
			return x;
		}
		if (v.isInput() && v.isRegister()) {
			String r = currentProgram.getRegister(v).getName();
			if (r.equals("A4")) return a;
			if (r.equals("B4")) return b;
			if (r.equals("A6")) return c;
		}
		throw new IllegalStateException("a read of " + v);
	}

	private static long mask(long x, int size) {
		return size >= 8 ? x : x & ((1L << (8 * size)) - 1);
	}

	private static long sext(long x, int size) {
		int bits = 8 * size;
		return bits >= 64 ? x : x << (64 - bits) >> (64 - bits);
	}
}
