// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Address tables in a table-fall.py image: preScript "prepare", then postScript with no arguments.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.BookmarkType;

public class C6000TableFallTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			C6000PacketContext.prime(currentProgram, monitor);
			// As Create Address Tables leaves them: pointers, and a bookmark at the first.
			for (long table : new long[] { 0x1008L, 0x1020L, 0x104cL }) {
				for (int i = 0; i < 2; i++) createData(toAddr(table + 4 * i), new PointerDataType());
				currentProgram.getBookmarkManager().setBookmark(toAddr(table), BookmarkType.ANALYSIS, "Address Table", "Address table[2] created");
			}
			disassemble(toAddr(0x1000L));
			createFunction(toAddr(0x1000L), "f");
			disassemble(toAddr(0x1040L));
			createFunction(toAddr(0x1040L), "g");
			return;
		}
		// Known-bad: the table that ADDK 2 falls into is code of f.
		for (long at = 0x1008L; at <= 0x1014L; at += 4)
			if (getInstructionAt(toAddr(at)) == null) throw new AssertionError("no instruction at " + toAddr(at) + ": " + getDataAt(toAddr(at)));
		var f = getFunctionAt(toAddr(0x1000L));
		if (f == null || !f.getBody().contains(toAddr(0x1014L))) throw new AssertionError("f's body: " + (f == null ? null : f.getBody()));
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		String c = decompiler.decompileFunction(f, 60, monitor).getDecompiledFunction().getC();
		decompiler.dispose();
		if (!c.contains("0x156")) throw new AssertionError("C lacks 0x156:\n" + c);
		// Known-bad: the table that g's execute packet at 1048 runs into is code of g.
		if (getInstructionAt(toAddr(0x104cL)) == null) throw new AssertionError("no instruction at 0000104c: " + getDataAt(toAddr(0x104cL)));
		var g = getFunctionAt(toAddr(0x1040L));
		var gd = new DecompInterface();
		gd.openProgram(currentProgram);
		String gc = gd.decompileFunction(g, 60, monitor).getDecompiledFunction().getC();
		gd.dispose();
		if (!gc.contains("0x136")) throw new AssertionError("g's C lacks 0x136:\n" + gc);
		// Known-good: the table behind the return stays.
		for (long at : new long[] { 0x1020L, 0x1024L })
			if (getDataAt(toAddr(at)) == null || !getDataAt(toAddr(at)).isPointer()) throw new AssertionError("table at " + toAddr(at) + " lost");
		println("C6000_TABLE_FALL_OK checks=5");
	}
}
