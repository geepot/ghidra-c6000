// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/jumped-over-write.py image: the branches of over and arms are latched, with their calls of h (1120)
// behind 1038 and 10f8 and no C6000 Nested Delay Window warning; both's are not, and it has the warning. The stores of mate and prev
// (1160, 11a0), behind a branch on a word loaded in flight, stay in their functions. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;

public class C6000JumpedOverWriteTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x1060L, 0x10c0L, 0x1120L, 0x1140L, 0x1180L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		var warned = new java.util.TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (!mark.getCategory().equals("C6000 Nested Delay Window")) continue;
			warned.add(getFunctionContaining(mark.getAddress()).getName());
		}
		if (!warned.equals(java.util.Set.of("f_1060"))) bad.append(" nested delay window warnings in " + warned + ", want f_1060;");
		for (long at : new long[] { 0x1038L, 0x10f8L }) {
			boolean called = false;
			for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
				called |= ref.getReferenceType().isCall() && ref.getToAddress().equals(toAddr(0x1120L));
			if (!called) bad.append(" no call of h behind " + Long.toHexString(at) + ";");
		}
		for (long at : new long[] { 0x1160L, 0x11a0L }) {
			var function = getFunctionContaining(toAddr(at));
			if (function == null) bad.append(" the store at " + Long.toHexString(at) + " is in no function;");
		}
		if (bad.length() > 0) throw new AssertionError("jumped-over-write:" + bad);
		println("C6000_JUMPED_OVER_WRITE_OK");
	}
}
