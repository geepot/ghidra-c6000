// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-before-entry.py image: the jumps behind 1038, 1094 and 1108 always go, the ones behind 113c,
// 11b4 and 1234 may not, and the code behind the last two stays in its function.
// Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchBeforeEntryTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x103bL }, { 0x103cL, 0x104fL }, { 0x1060L, 0x1097L }, { 0x1098L, 0x10abL }, { 0x10c0L, 0x110bL }, { 0x110cL, 0x111fL }, { 0x1120L, 0x113fL }, { 0x1140L, 0x1153L }, { 0x1160L, 0x1167L }, { 0x1180L, 0x11e7L }, { 0x1200L, 0x1253L } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			for (long[] c : new long[][] { { 0x11b8L, 0x11d3L }, { 0x1238L, 0x123fL } }) {
				var set = new AddressSet(toAddr(c[0]), toAddr(c[1]));
				var f = getFunctionContaining(toAddr(c[0]));
				f.setBody(f.getBody().subtract(set));
				clearListing(set);
			}
			return;
		}
		warned();
		flows(0x1038L, 0x100cL, false);
		flows(0x1094L, 0x1078L, false);
		flows(0x1108L, 0x10c8L, false);
		flows(0x113cL, 0x1128L, false);
		for (long at : new long[] { 0x1038L, 0x1094L, 0x1108L })
			if (getInstructionAt(toAddr(at)).getFallThrough() != null) bad.append(" " + Long.toHexString(at) + " runs on into another function;");
		if (getInstructionAt(toAddr(0x113cL)).getFallThrough() == null) bad.append(" the jump behind 113c always goes;");
		for (long[] c : new long[][] { { 0x11b4L, 0x11b8L, 0x1180L }, { 0x11b4L, 0x11d0L, 0x1180L }, { 0x1234L, 0x1238L, 0x1200L } }) {
			if (getInstructionAt(toAddr(c[0])).getFallThrough() == null) bad.append(" the jump behind " + Long.toHexString(c[0]) + " always goes;");
			var in = getFunctionContaining(toAddr(c[1]));
			if (getInstructionAt(toAddr(c[1])) == null || in == null || in.getEntryPoint().getOffset() != c[2]) bad.append(" " + Long.toHexString(c[1]) + " is lost;");
		}
		if (bad.length() > 0) throw new AssertionError("latch-before-entry:" + bad);
		println("C6000_LATCH_BEFORE_ENTRY_OK");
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

	/** The instruction at {@code at} has a flow to {@code to}, a call or a jump. */
	private void flows(long at, long to, boolean call) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if ((call ? ref.getReferenceType().isCall() : ref.getReferenceType().isJump()) && ref.getToAddress().equals(toAddr(to))) return;
		bad.append(" no " + (call ? "call of " : "jump to ") + Long.toHexString(to) + " behind " + Long.toHexString(at) + ";");
	}
}
