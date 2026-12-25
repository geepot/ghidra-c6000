// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/interrupt-table-word.py image: f writes ISTP from an initialized word, loaded on both of its
// paths into the MVC, so the sixteen fetch packets from 1400 are the interrupt service table: each an entry point,
// a function and vector_RESET .. vector_INT15, and h4, which vector 4 branches to, is code a function owns. The
// words behind the table are not decoded. The
// control g writes a constant into ISTP that names f's decoded code: no vector there. Run as preScript with
// "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000InterruptTableWordTest extends GhidraScript {
	private static final long F = 0x1000L, G = 0x1024L, H4 = 0x1040L, TABLE = 0x1400L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G }) disassemble(toAddr(at));
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			return;
		}
		StringBuilder bad = new StringBuilder();
		String[] names = { "RESET", "NMI", "RESERVED2", "RESERVED3", "INT4", "INT5", "INT6", "INT7", "INT8", "INT9", "INT10", "INT11",
			"INT12", "INT13", "INT14", "INT15" };
		for (int k = 0; k < 16; k++) {
			var vector = toAddr(TABLE + 0x20L * k);
			if (getFunctionAt(vector) == null) bad.append(" no function at vector " + k + " (" + vector + ");");
			if (!currentProgram.getSymbolTable().isExternalEntryPoint(vector)) bad.append(" vector " + k + " is no entry point;");
			var named = getSymbols("vector_" + names[k], null);
			if (named.size() != 1 || !named.get(0).getAddress().equals(vector)) bad.append(" vector_" + names[k] + " is not at " + vector + ";");
		}
		if (getInstructionAt(toAddr(H4)) == null || getFunctionContaining(toAddr(H4)) == null)
			bad.append(" h4, where vector 4 goes, is no function's code;");
		// The table ends where its last vector's branch goes: nothing behind it is decoded.
		if (getInstructionContaining(toAddr(TABLE + 0x200L)) != null) bad.append(" the words behind the table were decoded;");
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(TABLE + 0x200L)))
			if (mark.getTypeString().equals("Error")) bad.append(" an error behind the table: " + mark.getComment() + ";");
		// Known-bad: g's constant names decoded code (f), which a table copied there at run time would replace.
		for (long at = F; at < F + 0x200L; at += 0x20L)
			if (currentProgram.getSymbolTable().isExternalEntryPoint(toAddr(at)) && at != F ||
				getSymbolAt(toAddr(at)) != null && getSymbolAt(toAddr(at)).getName().startsWith("vector_"))
				bad.append(" a vector at " + Long.toHexString(at) + " from g's constant;");
		if (bad.length() > 0) throw new AssertionError("interrupt-table-word:" + bad);
		println("C6000_INTERRUPT_TABLE_WORD_OK");
	}
}
