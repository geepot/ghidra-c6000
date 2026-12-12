// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-call-loop.py image: f calls fns[0] with BNOP B5 and then, in a loop, issues
// [A0] B B5 in the loop branch's window, which the plugin latches; it lands inside loop's ADDKPC NOPs.
// f's C should hold both calls through the table, the first one and the loop's, as indirect calls, and
// no latched target as an input. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;

public class C6000LatchedCallLoopTest extends GhidraScript {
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
		if (f == null) throw new AssertionError("latched-call-loop: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("latched-call-loop: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		if (c.contains("LATCH_PC")) throw new AssertionError("latched-call-loop: f reads a latched target as an input:\n" + c);
		int calls = 0;
		for (var ops = result.getHighFunction().getPcodeOps(); ops.hasNext();)
			if (ops.next().getOpcode() == PcodeOp.CALLIND) calls++;
		if (calls < 2) throw new AssertionError("latched-call-loop: " + calls + " indirect call(s), not the first call and the loop's:\n" + c);
		println("C6000_LATCHED_CALL_LOOP_OK");
	}
}
