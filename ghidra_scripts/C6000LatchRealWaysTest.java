// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-real-ways.py image: r's and q's branches are latched; only k has the C6000 Nested Delay Window
// warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchRealWaysTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x1043L }, { 0x1060L, 0x10a3L }, { 0x10c0L, 0x110fL }, { 0x1120L, 0x1127L }, { 0x1128L, 0x112fL } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			getInstructionAt(toAddr(0x10d0L)).setFlowOverride(ghidra.program.model.listing.FlowOverride.CALL);
			getInstructionAt(toAddr(0x10d0L)).setFallThrough(toAddr(0x10dcL));
			return;
		}
		warned("f_1060");
		flows(0x1024L, 0x1120L, true);
		flows(0x1034L, 0x1020L, false);
		flows(0x10e0L, 0x1120L, true);
		if (bad.length() > 0) throw new AssertionError("latch-real-ways:" + bad);
		println("C6000_LATCH_REAL_WAYS_OK");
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
