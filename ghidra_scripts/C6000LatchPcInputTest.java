// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-pc-input.py image: f calls fns[0] with BNOP B4 and then, in a loop, issues
// [A0] B B4 in the loop branch's last delay slot, which the plugin latches; both calls land as loop's
// ADDKPC NOPs end. The first one reaches that landing with no latched target written, and the landing
// reads the latched target only while a branch is in flight, so f's C should hold no latched target as
// an input. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000LatchPcInputTest extends GhidraScript {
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
		if (f == null) throw new AssertionError("latch-pc-input: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("latch-pc-input: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		if (c.contains("LATCH_PC")) throw new AssertionError("latch-pc-input: f reads a latched target as an input:\n" + c);
		println("C6000_LATCH_PC_INPUT_OK");
	}
}
