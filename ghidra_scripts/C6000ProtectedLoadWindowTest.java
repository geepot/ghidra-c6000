// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/protected-load-window.py image: k (1020), with a predicated protected load in a branch's delay
// slots, and its control j (10e0), with the NOP 4 written out, both decompile to the switch on the table's word, and
// their nested branches are lifted. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Function;

public class C6000ProtectedLoadWindowTest extends GhidraScript {
	private static final long[] ENTRIES = { 0x1020L, 0x10e0L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : ENTRIES) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			return;
		}
		StringBuilder bad = new StringBuilder();
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		for (long at : ENTRIES) {
			String name = at == ENTRIES[0] ? "k" : "j";
			Function f = getFunctionAt(toAddr(at));
			if (f == null) throw new AssertionError("protected-load-window: no function at " + name);
			for (Bookmark mark : (Iterable<Bookmark>) () -> currentProgram.getBookmarkManager().getBookmarksIterator())
				if (f.getBody().contains(mark.getAddress()) && mark.getCategory().equals("C6000 Nested Delay Window")) bad.append(" " + name + ": " + mark.getComment() + ";");
			var result = decompiler.decompileFunction(f, 60, monitor);
			String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
			if (!c.contains("switch(")) bad.append(" " + name + "'s C has no switch;");
			if (java.util.regex.Pattern.compile("switch\\((0x|[0-9])").matcher(c).find()) bad.append(" " + name + "'s C switches on a constant;");
			for (String value : new String[] { "10;", "0xb;", "0xc;", "0xd;", "0xe;" })
				if (!c.contains(value)) bad.append(" " + name + "'s C lacks '" + value + "';");
		}
		decompiler.dispose();
		if (bad.length() > 0) throw new AssertionError("protected-load-window:" + bad);
		println("C6000_PROTECTED_LOAD_WINDOW_OK");
	}
}
