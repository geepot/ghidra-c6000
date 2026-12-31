// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-next-nest.py image: g's wait goes round again, by a jump to 1074 behind 1058 and to 1050 behind
// 1088; h1 and h2 are called there; w, whose wait ends where s begins,
// does the same and lands nothing in s; only k has the C6000 Nested Delay Window warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchNextNestTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		var args = java.util.Arrays.asList(getScriptArgs());
		if (args.contains("prepare") || args.contains("prepare-late")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			// With "prepare-late" the last one, s, is left for the analysis to find.
			for (long[] f : new long[][] { { 0x1000L, 0x103fL }, { 0x1040L, 0x108fL }, { 0x10a0L, 0x10d3L }, { 0x10e0L, 0x10e7L }, { 0x10e8L, 0x10efL }, { 0x1100L, 0x114bL }, { 0x114cL, 0x115bL } }) {
				if (f[0] == 0x114cL && args.contains("prepare-late")) continue;
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		warned("f_10a0");
		flows(0x1058L, 0x1074L, false);
		flows(0x1088L, 0x1050L, false);
		flows(0x105cL, 0x10e0L, true);
		flows(0x107cL, 0x10e8L, true);
		flows(0x1014L, 0x1028L, false);
		flows(0x1018L, 0x1028L, false);
		// w's wait goes round again too, and leaves nothing in s behind it.
		flows(0x1118L, 0x1134L, false);
		flows(0x1148L, 0x1110L, false);
		if (getInstructionAt(toAddr(0x1148L)).getFallThrough() != null) bad.append(" w falls into s behind 1148;");
		for (long at = 0x114cL; at < 0x115cL; at += 4)
			for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) bad.append(" a flow from " + Long.toHexString(at) + " in s to " + ref.getToAddress() + ";");
		if (bad.length() > 0) throw new AssertionError("latch-next-nest:" + bad);
		println("C6000_LATCH_NEXT_NEST_OK");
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
