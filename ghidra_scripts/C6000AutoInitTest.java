// SPDX-License-Identifier: Apache-2.0
// @category C6000
// The TI auto-initialisation tables of a tests/fixtures/auto-init.py image are found, checked
// and applied. Run as postScript after auto-analysis with 0x1000 as the entry.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Symbol;

public class C6000AutoInitTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		boolean big = currentProgram.getMemory().isBigEndian();
		// The tables are the real ones, not the decoy at 1120/1130 whose load image ends short.
		label("__TI_Handler_Table_Base", 0x11b4L);
		label("__TI_CINIT_Base", 0x11c4L);
		label("__TI_CINIT_Limit", 0x11e4L);
		if (!getSymbols("cinit_load_00003000", null).isEmpty() || currentProgram.getMemory().contains(toAddr(0x3000L)))
			bad.append(" the decoy record was applied;");
		if (!getSymbols("cinit_load_00003100", null).isEmpty() || currentProgram.getMemory().contains(toAddr(0x3100L)))
			bad.append(" the look-alike with data for handlers was applied;");
		// Each handler is named for the format its records decode under, and is a function.
		String[] names = { "__TI_decompress_rle24", "__TI_decompress_lzss", "__TI_decompress_none", "__TI_zero_init" };
		for (int k = 0; k < 4; k++) {
			Address handler = toAddr(0x1020L + 0x20L * k);
			Symbol symbol = getSymbolAt(handler);
			if (symbol == null || !symbol.getName().equals(names[k])) bad.append(" handler " + handler + " is " + symbol + ", want " + names[k] + ";");
			if (getFunctionAt(handler) == null) bad.append(" no function at handler " + handler + ";");
		}
		// The variables hold their initial values: over zeros in the image, and in new memory.
		byte[] a = new byte[27];
		a[big ? 2 : 1] = 0x10;
		a[big ? 3 : 0] = (byte) 0xa0;
		for (int k = 4; k < 24; k++) a[k] = 0x55;
		a[24] = 1;
		a[25] = 2;
		a[26] = 3;
		bytes(0x1300L, a, "run-length");
		bytes(0x2000L, "abcabcabcabcXYZ".getBytes("US-ASCII"), "LZSS");
		byte[] c = { 0, 0, 0, 0, 0x10, 0x11, 0x12, 0x13 };
		c[big ? 2 : 1] = 0x10;
		c[big ? 3 : 0] = (byte) 0xc0;
		bytes(0x2040L, c, "copy");
		bytes(0x2080L, new byte[16], "zero fill");
		// The addresses among them are read: cb and cb2 are named nowhere else.
		for (long callback : new long[] { 0x10a0L, 0x10c0L })
			if (getFunctionAt(toAddr(callback)) == null) bad.append(" no function at " + toAddr(callback) + ", which only an initial value names;");
		if (bad.length() > 0) throw new AssertionError("auto-init:" + bad);
		println("C6000_AUTO_INIT_OK");
	}

	private void label(String name, long at) {
		var found = getSymbols(name, null);
		if (found.size() != 1 || found.get(0).getAddress().getOffset() != at)
			bad.append(" " + name + " at " + (found.isEmpty() ? "nowhere" : found.get(0).getAddress()) + ", want " + Long.toHexString(at) + ";");
	}

	private void bytes(long at, byte[] want, String what) {
		try {
			byte[] now = getBytes(toAddr(at), want.length);
			if (!java.util.Arrays.equals(now, want)) bad.append(" " + what + " at " + Long.toHexString(at) + " holds " + java.util.HexFormat.of().formatHex(now) + ";");
		}
		catch (Exception e) {
			bad.append(" " + what + " at " + Long.toHexString(at) + " is not readable (" + e.getMessage() + ");");
		}
	}
}
