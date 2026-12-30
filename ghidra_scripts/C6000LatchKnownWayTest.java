// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-known-way.py image: f's and g's nests are lifted, and only their controls fk and gk have the
// C6000 Nested Delay Window warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchKnownWayTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		var args = java.util.Arrays.asList(getScriptArgs());
		if (args.contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x107fL }, { 0x1080L, 0x1103L }, { 0x1120L, 0x1183L }, { 0x11a0L, 0x1203L }, { 0x1220L, 0x122fL } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		warned("f_1080", "f_11a0");
		// f: 1034's branches land behind the NOP 5 at 1048, the one at 1058 behind the NOP 4 at 1064.
		flows(0x1020L, 0x1034L);
		flows(0x1048L, 0x1058L);
		flows(0x1048L, 0x1068L);
		flows(0x1064L, 0x1074L);
		// g: the same behind the jump at 1138.
		flows(0x113cL, 0x1148L);
		flows(0x1158L, 0x1164L);
		flows(0x1158L, 0x1174L);
		flows(0x1170L, 0x117cL);
		if (bad.length() > 0) throw new AssertionError("latch-known-way:" + bad);
		println("C6000_LATCH_KNOWN_WAY_OK");
	}

	/** The functions with a nested delay window warning are {@code want}. */
	private void warned(String... want) {
		var warned = new java.util.TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Nested Delay Window")) warned.add(getFunctionContaining(mark.getAddress()).getName());
		}
		if (!warned.equals(new java.util.TreeSet<>(java.util.List.of(want)))) bad.append(" nested delay window warnings in " + warned + ", want " + java.util.List.of(want) + ";");
	}

	/** The instruction at {@code at} has a jump to {@code to}. */
	private void flows(long at, long to) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if (ref.getReferenceType().isJump() && ref.getToAddress().equals(toAddr(to))) return;
		bad.append(" no jump to " + Long.toHexString(to) + " behind " + Long.toHexString(at) + ";");
	}
}
