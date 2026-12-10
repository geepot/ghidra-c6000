// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/shared-landing-kinds.py image: f takes one of two paths, each a latched stretch that
// branches to land's NOP 3 and issues a second branch landing as that NOP 3 ends, a return on one path
// and a jump on the other; land lies outside both stretches. A return and a jump cannot be typed on one
// instruction, so no instruction's flow should be invalid, and f should decompile. Run as preScript with
// "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;

public class C6000SharedLandingKindsTest extends GhidraScript {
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
		if (f == null) throw new AssertionError("shared-landing-kinds: f missing");
		StringBuilder bad = new StringBuilder();
		for (Instruction ins : currentProgram.getListing().getInstructions(true))
			if (ins.getFlowType() == RefType.INVALID) bad.append(' ').append(ins.getMinAddress()).append(' ').append(ins).append(';');
		if (bad.length() > 0) throw new AssertionError("shared-landing-kinds: invalid flow at" + bad);
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("shared-landing-kinds: decompile failed: " + result.getErrorMessage());
		println("C6000_SHARED_LANDING_KINDS_OK");
	}
}
