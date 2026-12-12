// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/complementary-returns.py image: f ends with one latched stretch whose two returns,
// on complementary predicates, both land behind its last reachable instruction t; a pad NOP follows
// inside f, then the next function g. Every way into t has one of the returns in flight, so t should have no fall-through,
// and f's C should make only its own call (to h), none of g's (to w). Run as preScript with "prepare",
// then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;

public class C6000ComplementaryReturnsTest extends GhidraScript {
	private static final long F = 0x1000L, T = 0x1038L, G = 0x1040L, W = 0x1054L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("complementary-returns: f missing");
		StringBuilder bad = new StringBuilder();
		Instruction t = getInstructionAt(toAddr(T));
		if (t == null) bad.append(" no instruction at t;");
		else if (t.getFlowType().hasFallthrough()) bad.append(" t ").append(t).append(" keeps a fall-through (").append(t.getFlowType()).append(");");
		if (f.getBody().contains(toAddr(G))) bad.append(" f's body holds g;");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("complementary-returns: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		for (var ops = result.getHighFunction().getPcodeOps(); ops.hasNext();) {
			PcodeOp op = ops.next();
			if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).getAddress().equals(toAddr(W))) {
				bad.append(" f's C calls g's callee w;");
				break;
			}
		}
		if (bad.length() > 0) throw new AssertionError("complementary-returns:" + bad + "\n" + c);
		println("C6000_COMPLEMENTARY_RETURNS_OK");
	}
}
