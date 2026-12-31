// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-way-in.py image: f's packet at 106c, k's at 11c0 and m's at 12b0 have no call of e2 (1180),
// which goes only where an earlier jump on the same register went too and lands there (1084, 125c, 12b8); g's at 110c
// keeps it. f, g and m get no nested-window warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000LatchWayInTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x10a0L, 0x1140L, 0x1160L, 0x1180L, 0x11a0L, 0x1280L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			// m's code behind the calls, as an earlier pass over a whole program leaves it.
			for (long at : new long[] { 0x12a0L, 0x12a4L, 0x12b0L, 0x12b4L }) disassemble(toAddr(at));
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (long at : new long[] { 0x106cL, 0x110cL, 0x11c0L, 0x12b0L, 0x1084L, 0x125cL, 0x12b8L }) {
			var insn = getInstructionAt(toAddr(at));
			boolean want = at != 0x106cL && at != 0x11c0L && at != 0x12b0L;
			boolean is = insn != null && java.util.Arrays.asList(insn.getFlows()).contains(toAddr(0x1180L));
			if (is != want) bad.append(" " + insn + " at " + Long.toHexString(at) + (want ? " has lost its call;" : " has a call that lands there on no way in;"));
		}
		var marks = currentProgram.getBookmarkManager().getBookmarksIterator(toAddr(0x1000L), true);
		while (marks.hasNext()) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Nested Delay Window") && (mark.getAddress().getOffset() < 0x11a0L || mark.getAddress().getOffset() >= 0x1280L))
				bad.append(" warned at " + mark.getAddress() + ": " + mark.getComment() + ";");
		}
		if (bad.length() > 0) throw new AssertionError("latch-way-in:" + bad);
		println("C6000_LATCH_WAY_IN_OK");
	}
}
