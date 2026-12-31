// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-overtaken-jump.py image: the calls of h in over land behind 103c and 104c, those in two behind 112c and
// 113c; those in alone and after stay as they were, at 10b4 and 119c; only the first branches of over and after have a C6000 Nested
// Delay Window warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchOvertakenJumpTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x1077L }, { 0x1080L, 0x10f7L }, { 0x1100L, 0x1157L }, { 0x1160L, 0x11dfL }, { 0x11e0L, 0x11e7L }, { 0x11e8L, 0x11efL } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		warned("f_1000", "f_1160");
		flows(0x1038L, 0x104cL, false);
		flows(0x103cL, 0x11e0L, true);
		flows(0x104cL, 0x11e0L, true);
		flows(0x10b0L, 0x10ccL, false);
		flows(0x10b4L, 0x11e0L, true);
		flows(0x1128L, 0x113cL, false);
		flows(0x112cL, 0x11e0L, true);
		flows(0x113cL, 0x11e0L, true);
		flows(0x1198L, 0x11b4L, false);
		flows(0x119cL, 0x11e0L, true);
		if (bad.length() > 0) throw new AssertionError("latch-overtaken-jump:" + bad);
		println("C6000_LATCH_OVERTAKEN_JUMP_OK");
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
