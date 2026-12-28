// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-after-nest.py image: once w's wait nest (1034, 1040) is latched, the branch at 1018 before it is
// latched too, its window's call of h at 101c with it, and w has no C6000 Nested Delay Window warning.
// Run as preScript with "prepare", then as postScript.

import java.math.BigInteger;

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchAfterNestTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x105fL }, { 0x1060L, 0x1067L }, { 0x1080L, 0x1087L } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		for (long at : new long[] { 0x1018L, 0x101cL, 0x1034L, 0x1040L })
			if (field(at, "c_inert") == 0) bad.append(" " + Long.toHexString(at) + " is not latched;");
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Nested Delay Window")) bad.append(" a nested delay window warning at " + mark.getAddress() + ";");
		}
		if (bad.length() > 0) throw new AssertionError("latch-after-nest:" + bad);
		println("C6000_LATCH_AFTER_NEST_OK");
	}

	private int field(long at, String name) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("latch-after-nest: no instruction at " + toAddr(at));
		var reg = currentProgram.getRegister(name);
		if (reg == null) throw new AssertionError("latch-after-nest: no context field " + name);
		BigInteger v = ins.getValue(reg, false);
		return v == null ? 0 : v.intValue();
	}
}
