// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/late-carried.py image: the two loads of loop into A3 (1010, 1038) are held for one commit at 1020,
// and burst's restore of A10 (1278) for the one at 1284; loop's C reads the list's first element and burst's not the
// caller's A10. The warning goes for these two and stays for every control. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.BookmarkType;

public class C6000LateCarriedTest extends GhidraScript {
	private static final String[] NAMES = { "loop", "none", "soon", "alone", "flag", "two", "burst", "gap" };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < NAMES.length; i++) {
				var at = toAddr(0x1000L + 0x60 * i);
				currentProgram.getSymbolTable().addExternalEntryPoint(at);
				disassemble(at);
				createFunction(at, NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		var warned = new java.util.TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Same-Packet Hazard")) warned.add(getFunctionContaining(mark.getAddress()).getName());
		}
		var want = new java.util.TreeSet<>(java.util.List.of("none", "soon", "alone", "flag", "two", "gap"));
		if (!warned.equals(want)) bad.append(" late result warnings in " + warned + ", want " + want + ";");
		for (long at : new long[] { 0x1010L, 0x1038L, 0x1278L })
			if (field("c_defer", at) != 1) bad.append(" the load at " + Long.toHexString(at) + " is not held;");
		// The controls' loads in a branch's delay slots write at once: nothing commits them.
		for (long at : new long[] { 0x10a0L, 0x10f8L, 0x1158L, 0x11bcL, 0x121cL })
			if (field("c_defer", at) != 0) bad.append(" the load at " + Long.toHexString(at) + " is held;");
		for (long at : new long[] { 0x1020L, 0x1284L })
			if (field("c_cm1", at) != 1) bad.append(" nothing is committed at " + Long.toHexString(at) + ";");
		if (!c(0x1000L).contains("*param_1;")) bad.append(" loop's C does not read the first element;");
		if (c(0x1240L).contains("unaff_A10")) bad.append(" burst's C reads the caller's A10;");
		if (bad.length() > 0) throw new AssertionError("late-carried:" + bad);
		println("C6000_LATE_CARRIED_OK");
	}

	private String c(long at) {
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(getFunctionAt(toAddr(at)), 60, monitor).getDecompiledFunction();
			return result == null ? "" : result.getC();
		}
		finally {
			decompiler.dispose();
		}
	}

	private int field(String name, long at) {
		var value = currentProgram.getProgramContext().getValue(currentProgram.getRegister(name), toAddr(at), false);
		return value == null ? 0 : value.intValue();
	}
}
