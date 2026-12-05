// SPDX-License-Identifier: Apache-2.0
// @category C6000
// The COFF initialisation records of a tests/fixtures/auto-init-coff.py image are found, checked
// and applied. Run as postScript after auto-analysis with 0x1000 as the entry. For
// auto-init-coff-decoded, run it as preScript with "prepare" first, which marks the entry and
// decodes the list at 1200 as code, and as postScript with "decoded".

import ghidra.app.script.GhidraScript;

public class C6000AutoInitCoffTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length == 1 && args[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			disassemble(toAddr(0x1200L));
			if (getInstructionAt(toAddr(0x1200L)) == null) throw new AssertionError("auto-init-coff-decoded: the list at 1200 did not decode");
			return;
		}
		if (args.length == 1 && args[0].equals("decoded") && getInstructionContaining(toAddr(0x1200L)) != null)
			bad.append(" code is left in the list at 1200;");
		boolean big = currentProgram.getMemory().isBigEndian();
		var found = getSymbols("cinit", null);
		// The list at 1200, not the decoys at 1100 (two records for one address) and 1180
		// (padding that is not zero).
		if (found.size() != 1 || found.get(0).getAddress().getOffset() != 0x1200L)
			bad.append(" cinit at " + (found.isEmpty() ? "nowhere" : found.get(0).getAddress()) + ", want 1200;");
		for (long decoy : new long[] { 0x3000L, 0x3010L, 0x3100L, 0x3120L })
			if (currentProgram.getMemory().contains(toAddr(decoy))) bad.append(" a decoy record was applied at " + Long.toHexString(decoy) + ";");
		byte[] a = { 0, 0, 0, 0, 0x10, 0x11, 0x12, 0x13 };
		a[big ? 2 : 1] = 0x10;
		a[big ? 3 : 0] = 0x20;
		bytes(0x2000L, a);
		bytes(0x2010L, new byte[] { 1, 2, 3 });
		byte[] c = { 0, 0, 0, 0 };
		c[big ? 2 : 1] = 0x10;
		c[big ? 3 : 0] = 0x40;
		bytes(0x1300L, c);
		byte[] d = new byte[16];
		for (int k = 0; k < 16; k++) d[k] = (byte) (0x20 + k);
		bytes(0x2020L, d);
		// A variable's memory ends with it: the padding of its record is no part of it.
		if (currentProgram.getMemory().contains(toAddr(0x2013L))) bad.append(" memory past the three-byte variable at 2013;");
		for (long callback : new long[] { 0x1020L, 0x1040L })
			if (getFunctionAt(toAddr(callback)) == null) bad.append(" no function at " + toAddr(callback) + ", which only an initial value names;");
		if (bad.length() > 0) throw new AssertionError((args.length == 1 ? "auto-init-coff-decoded:" : "auto-init-coff:") + bad);
		println("C6000_AUTO_INIT_COFF_OK");
	}

	private void bytes(long at, byte[] want) {
		try {
			byte[] now = getBytes(toAddr(at), want.length);
			if (!java.util.Arrays.equals(now, want)) bad.append(" " + Long.toHexString(at) + " holds " + java.util.HexFormat.of().formatHex(now) + ";");
		}
		catch (Exception e) {
			bad.append(" " + Long.toHexString(at) + " is not readable (" + e.getMessage() + ");");
		}
	}
}
