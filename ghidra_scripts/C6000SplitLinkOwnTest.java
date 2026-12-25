// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/split-link-own.py image: the call at 1080, native, returns to 108c and has no C6000 Split Link warning; the
// jumps at 1100 and 1180 have one. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;

public class C6000SplitLinkOwnTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x10a0L, 0x1120L, 0x11a0L, 0x11c0L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			var call = getInstructionAt(toAddr(0x1080L));
			call.setFlowOverride(FlowOverride.CALL);
			call.setFallThrough(toAddr(0x108cL));
			disassemble(toAddr(0x108cL));
			return;
		}
		StringBuilder bad = new StringBuilder();
		var call = getInstructionAt(toAddr(0x1080L));
		if (!call.getFlowType().isCall() || !toAddr(0x108cL).equals(call.getFallThrough()))
			bad.append(" 1080 is " + call.getFlowType() + " returning to " + call.getFallThrough() + ";");
		var warned = new java.util.TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.WARNING); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Split Link")) warned.add(Long.toHexString(mark.getAddress().getOffset()));
		}
		if (!warned.equals(java.util.Set.of("1100", "1180"))) bad.append(" split link warnings at " + warned + ", want [1100, 1180];");
		if (bad.length() > 0) throw new AssertionError("split-link-own:" + bad);
		println("C6000_SPLIT_LINK_OWN_OK");
	}
}
