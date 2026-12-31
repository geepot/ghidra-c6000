// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/signed-range-switch.py image: f(a) switches over 3 to 5 through a table bounded by two
// signed compares (an upper one whose flag branches away and raises the lower one's, and a lower one whose flag
// keeps the jump into the dispatch from going). f returns 77 for a > 9, 99 for 6 to 9, 55 for a < 3 and 10 + a for
// 3 to 5. The dispatch must have the table's three cases, and f's high p-code, run for a = -2 to 11, must return
// exactly that. The controls g and h, whose dispatch no guard bounds, must have no cases. In a
// signed-range-switch-protected.py image ("prepare protected", then "protected"): f's dispatch has its three cases, g's,
// where the index has not landed when it is compared, none. Run as preScript with "prepare", then as postScript.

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

public class C6000SignedRangeSwitchTest extends GhidraScript {
	private static final long F = 0x1000L;
	private static final long DISPATCH = 0x1058L;
	// Controls: no guard bounds their dispatch.
	private static final long G = 0x1084L, G_DISPATCH = 0x10dcL, H = 0x10e0L, H_DISPATCH = 0x1134L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("protected")) {
			protectedLoad(java.util.Arrays.asList(getScriptArgs()).contains("prepare"));
			return;
		}
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G, H }) disassemble(toAddr(at));
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			createFunction(toAddr(H), "h");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("signed-range-switch: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("signed-range-switch: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		StringBuilder bad = new StringBuilder();
		if (c.contains("halt_baddata")) bad.append(" f's C reaches bad data;");
		if (!cases(DISPATCH).equals(java.util.Set.of(0x105cL, 0x1064L, 0x106cL)))
			bad.append(" the dispatch's cases are " + cases(DISPATCH) + ", not k3 to k5;");
		if (!cases(G_DISPATCH).isEmpty()) bad.append(" g, the upper compare on another register, has cases " + cases(G_DISPATCH) + ";");
		if (!cases(H_DISPATCH).isEmpty()) bad.append(" h, the upper compare on an undecided flag, has cases " + cases(H_DISPATCH) + ";");
		for (long i = -2; i <= 11; i++) {
			long want = i > 9 ? 77 : i > 5 ? 99 : i < 3 ? 55 : 10 + i;
			String got;
			try {
				Long r = run(result.getHighFunction(), i & 0xffffffffL, 0, 0);
				got = String.valueOf(r);
				if (r != null && r == want) continue;
			}
			catch (IllegalStateException e) {
				got = e.getMessage();
			}
			bad.append(String.format(" f(%d) = %s, not %d;", i, got, want));
		}
		if (bad.length() > 0) throw new AssertionError("signed-range-switch:" + bad + "\n" + c);
		println("C6000_SIGNED_RANGE_SWITCH_OK");
	}

	/** signed-range-switch-protected.py: f at 1020 with its dispatch at 106c, g at 1080 with its at 10cc. */
	private void protectedLoad(boolean prepare) throws Exception {
		if (prepare) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1020L, 0x1080L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		if (!cases(0x106cL).equals(java.util.Set.of(0x10e0L, 0x10e8L, 0x10f0L)))
			bad.append(" f's cases are " + cases(0x106cL) + ", not k3 to k5;");
		if (!cases(0x10ccL).isEmpty()) bad.append(" g, whose compares read the index from before its load, has cases " + cases(0x10ccL) + ";");
		if (bad.length() > 0) throw new AssertionError("signed-range-switch-protected:" + bad);
		println("C6000_SIGNED_RANGE_SWITCH_OK");
	}

	/** The computed-jump targets the branch at {@code at} has. */
	private java.util.Set<Long> cases(long at) {
		java.util.Set<Long> cases = new java.util.TreeSet<>();
		for (var ref : getReferencesFrom(toAddr(at)))
			if (ref.getReferenceType().isComputed() && ref.getReferenceType().isJump()) cases.add(ref.getToAddress().getOffset());
		return cases;
	}

	/** Runs f's high p-code with a in A4 (b in B4 and c in A6 unused): the value it returns, or null; IllegalStateException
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
					case PcodeOp.INT_SLESS -> value.put(out, sext(x, op.getInput(0).getSize()) < sext(y, op.getInput(1).getSize()) ? 1L : 0L);
					case PcodeOp.INT_SLESSEQUAL -> value.put(out, sext(x, op.getInput(0).getSize()) <= sext(y, op.getInput(1).getSize()) ? 1L : 0L);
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
						return op.getNumInputs() > 1 ? sext(get(value, op.getInput(1), a, b, c), op.getInput(1).getSize()) : null;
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
