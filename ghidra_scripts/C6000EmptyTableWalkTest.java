// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/empty-table-walk.py image: f walks a table of routines whose base is -1, compared
// with -1 first, so the load from the base never runs. f should still decompile, with no bad data. Run as
// preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000EmptyTableWalkTest extends GhidraScript {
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
		if (f == null) throw new AssertionError("empty-table-walk: f missing");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("empty-table-walk: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		if (c.contains("halt_baddata") || c.contains("Bad instruction")) throw new AssertionError("empty-table-walk: f's C reaches bad data:\n" + c);
		println("C6000_EMPTY_TABLE_WALK_OK");
	}
}
