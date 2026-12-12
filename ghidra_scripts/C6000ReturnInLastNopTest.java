// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/return-in-last-nop.py image: f's return lands inside its last instruction t, a NOP 2,
// and the next function g begins right behind t. The return lands in t on the only way in, so f's body
// should end with t, and f's C should make no call to g's callee w. (t's flow type is not checked: as a
// native delay slot it falls through.) Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;

public class C6000ReturnInLastNopTest extends GhidraScript {
	private static final long F = 0x1000L, T = 0x102cL, G = 0x1030L, W = 0x1050L;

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
		if (f == null) throw new AssertionError("return-in-last-nop: f missing");
		StringBuilder bad = new StringBuilder();
		if (!f.getBody().contains(toAddr(T))) bad.append(" f's body misses t;");
		if (f.getBody().contains(toAddr(G))) bad.append(" f's body holds g;");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("return-in-last-nop: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		for (var ops = result.getHighFunction().getPcodeOps(); ops.hasNext();) {
			PcodeOp op = ops.next();
			if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).getAddress().equals(toAddr(W))) {
				bad.append(" f's C calls g's callee w;");
				break;
			}
		}
		if (bad.length() > 0) throw new AssertionError("return-in-last-nop:" + bad + "\n" + c);
		println("C6000_RETURN_IN_LAST_NOP_OK");
	}
}
