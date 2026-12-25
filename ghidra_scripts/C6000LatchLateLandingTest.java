// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-late-landing.py image: late's branches are latched, with the jump to 1040 behind 1038 and not behind
// 102c, and it has no C6000 Nested Delay Window warning; fall has. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;

public class C6000LatchLateLandingTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x1060L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		boolean late = false, fall = false;
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (!mark.getCategory().equals("C6000 Nested Delay Window")) continue;
			if (mark.getAddress().getOffset() < 0x1060L) late = true; else fall = true;
		}
		if (late) bad.append(" late has a nested delay window warning;");
		if (!fall) bad.append(" fall has no nested delay window warning;");
		if (!lands(0x1038L)) bad.append(" no jump to 1040 behind 1038;");
		if (lands(0x102cL)) bad.append(" a jump to 1040 behind 102c, where none lands;");
		if (bad.length() > 0) throw new AssertionError("latch-late-landing:" + bad);
		println("C6000_LATCH_LATE_LANDING_OK");
	}

	/** The instruction at {@code at} carries the landing of the jump to 1040. */
	private boolean lands(long at) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if (ref.getReferenceType().isJump() && ref.getToAddress().equals(toAddr(0x1040L))) return true;
		return false;
	}
}
