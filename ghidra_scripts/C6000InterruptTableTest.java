// SPDX-License-Identifier: Apache-2.0
// @category C6000
// The interrupt service table of a tests/fixtures/interrupt-table.py image is found from the
// code that copies PCE1 into ISTP. Run as postScript after auto-analysis with 0x1000 as the entry.

import ghidra.app.script.GhidraScript;

public class C6000InterruptTableTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		StringBuilder bad = new StringBuilder();
		String[] names = { "RESET", "NMI", "RESERVED2", "RESERVED3", "INT4", "INT5", "INT6", "INT7", "INT8", "INT9", "INT10", "INT11",
			"INT12", "INT13", "INT14", "INT15" };
		for (int k = 0; k < 16; k++) {
			var vector = toAddr(0x1000L + 0x20L * k);
			if (getFunctionAt(vector) == null) bad.append(" no function at vector " + k + " (" + vector + ");");
			if (!currentProgram.getSymbolTable().isExternalEntryPoint(vector)) bad.append(" vector " + k + " is no entry point;");
			var named = getSymbols("vector_" + names[k], null);
			if (named.size() != 1 || !named.get(0).getAddress().equals(vector)) bad.append(" vector_" + names[k] + " is not at " + vector + ";");
		}
		// What two vectors go to through a register is code as well.
		for (long handler : new long[] { 0x1200L, 0x1300L })
			if (getFunctionAt(toAddr(handler)) == null) bad.append(" no function at the handler " + Long.toHexString(handler) + ";");
		// Known-bad: ISTP written from a constant whose table would lie over code and past the image.
		// (1400 itself may be a function: the constant names it, and C6000 Code Pointers follows a
		// constant to the start of a routine. It is no vector, and the slot after it is nothing.)
		for (long none : new long[] { 0x1400L, 0x1420L }) {
			var symbol = currentProgram.getSymbolTable().getPrimarySymbol(toAddr(none));
			if (currentProgram.getSymbolTable().isExternalEntryPoint(toAddr(none)) || symbol != null && symbol.getName().startsWith("vector_"))
				bad.append(" a vector made at " + Long.toHexString(none) + " from a constant in ISTP;");
		}
		if (getFunctionAt(toAddr(0x1420L)) != null) bad.append(" a function at 1420, which nothing names;");
		if (bad.length() > 0) throw new AssertionError("interrupt-table:" + bad);
		println("C6000_INTERRUPT_TABLE_OK");
	}
}
