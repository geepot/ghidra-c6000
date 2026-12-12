// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/shared-landing-fallthrough.py image: f takes one of two paths, each a latched stretch
// that branches to land's NOP 3 and issues a second branch landing as that NOP 3 ends, a return on one
// path and a jump on the other. The second path falls through into land, so land is also its own
// stretch's landing. f(a, b, c) returns 1 when c and a are zero, 2 when c is zero and a is not, and 5
// when c is not zero (3 + 2 through j2, or 4 + 1 through land). f's high p-code, run on those four
// paths, must return exactly that. (An INVALID flow left at land is not checked: what counts is that
// the C means what the code does.) Run as preScript with "prepare", then as postScript.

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

public class C6000SharedLandingFallthroughTest extends GhidraScript {
	private static final long F = 0x1000L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(F));
			createFunction(toAddr(F), "f");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("shared-landing-fallthrough: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("shared-landing-fallthrough: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		long[][] paths = { { 0, 0, 0, 1 }, { 1, 0, 0, 2 }, { 0, 0, 1, 5 }, { 0, 1, 1, 5 }, { 1, 1, 0, 2 }, { 1, 1, 1, 5 } };
		StringBuilder bad = new StringBuilder();
		for (long[] p : paths) {
			String got;
			try {
				Long r = run(result.getHighFunction(), p[0], p[1], p[2]);
				got = String.valueOf(r);
				if (r != null && r == p[3]) continue;
			}
			catch (IllegalStateException e) {
				got = e.getMessage();
			}
			bad.append(String.format(" f(%d,%d,%d) = %s, not %d;", p[0], p[1], p[2], got, p[3]));
		}
		if (bad.length() > 0) throw new AssertionError("shared-landing-fallthrough:" + bad + "\n" + c);
		println("C6000_SHARED_LANDING_FALLTHROUGH_OK");
	}

	/** Runs f's high p-code with a, b, c in A4, B4, A6: the value it returns, or null; IllegalStateException
	 * where it reads something other than its inputs. */
	private Long run(HighFunction high, long a, long b, long c) {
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
					for (int k = 0; k < block.getInSize(); k++)
						if (block.getIn(k) == from) phi.put(op.getOutput(), get(value, op.getInput(k), a, b, c));
					continue;
				}
				value.putAll(phi);
				phi.clear();
				Varnode out = op.getOutput();
				long x, y;
				try {
					// A branch's first input is its target, not a value.
					boolean branch = op.getOpcode() == PcodeOp.BRANCH || op.getOpcode() == PcodeOp.CBRANCH;
					x = op.getNumInputs() > 0 && !branch ? get(value, op.getInput(0), a, b, c) : 0;
					y = op.getNumInputs() > 1 ? get(value, op.getInput(1), a, b, c) : 0;
				}
				catch (IllegalStateException e) {
					throw new IllegalStateException(e.getMessage() + " in " + op + " at " + op.getSeqnum().getTarget());
				}
				switch (op.getOpcode()) {
					case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> value.put(out, x);
					case PcodeOp.INT_SEXT -> value.put(out, sext(x, op.getInput(0).getSize()));
					case PcodeOp.INT_EQUAL -> value.put(out, x == y ? 1L : 0L);
					case PcodeOp.INT_NOTEQUAL -> value.put(out, x != y ? 1L : 0L);
					case PcodeOp.INT_ADD -> value.put(out, x + y);
					case PcodeOp.INT_SUB -> value.put(out, x - y);
					case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> value.put(out, x & y);
					case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> value.put(out, x | y);
					case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> value.put(out, x ^ y);
					case PcodeOp.BOOL_NEGATE -> value.put(out, x == 0 ? 1L : 0L);
					case PcodeOp.CBRANCH -> next = y != 0 ? block.getTrueOut() : block.getFalseOut();
					case PcodeOp.BRANCH -> next = block.getOut(0);
					case PcodeOp.RETURN -> {
						return op.getNumInputs() > 1 ? get(value, op.getInput(1), a, b, c) : null;
					}
					default -> throw new IllegalStateException("no model for " + op);
				}
				if (out != null && value.containsKey(out)) value.put(out, mask(value.get(out), out.getSize()));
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
		if (value.containsKey(v)) return value.get(v);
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
