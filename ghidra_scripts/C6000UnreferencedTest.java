// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Code nothing names, in a tests/fixtures/unreferenced.py image: noted by default, a tagged
// function with C6000 Unreferenced Functions enabled. Run as preScript with "prepare off" or
// "prepare on", then as postScript with "off" or "on".

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000UnreferencedTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		boolean on = args[args.length - 1].equals("on");
		if (args[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			// Known-bad shape: off unless asked for.
			if (on) setAnalysisOption(currentProgram, "C6000 Unreferenced Functions", "true");
			return;
		}
		StringBuilder bad = new StringBuilder();
		if (getFunctionAt(toAddr(0x1000L)) == null) bad.append(" no function at the entry;");
		Function other = getFunctionAt(toAddr(0x100cL));
		boolean noted = false, guessed = false;
		for (var bookmark : currentProgram.getBookmarkManager().getBookmarks(toAddr(0x100cL))) {
			noted |= bookmark.getCategory().equals("C6000 Unowned Code");
			guessed |= bookmark.getCategory().equals("C6000 Unreferenced Function");
		}
		// Named by a word of data, so a function whether the guesser is on or not.
		if (getFunctionAt(toAddr(0x1030L)) == null) bad.append(" no function at 1030, which the word at 1058 names;");
		if (on) {
			if (other == null) bad.append(" no function guessed at 100c;");
			else {
				boolean tagged = false;
				for (var tag : other.getTags()) tagged |= tag.getName().equals("C6000_UNREFERENCED");
				if (!tagged) bad.append(" the guessed function has no C6000_UNREFERENCED tag;");
				if (!other.getBody().contains(toAddr(0x1014L))) bad.append(" the guessed function's body " + other.getBody() + " lacks its delay slots;");
			}
			if (!guessed) bad.append(" no bookmark says it is a guess;");
			if (noted) bad.append(" still noted as unowned code;");
		}
		else {
			if (other != null) bad.append(" a function at 100c though the analyzer is off;");
			if (!noted) bad.append(" no Unowned Code note at 100c;");
			if (guessed) bad.append(" a guess bookmark though the analyzer is off;");
		}
		if (bad.length() > 0) throw new AssertionError("unreferenced (" + (on ? "on" : "off") + "):" + bad);
		println(on ? "C6000_UNREFERENCED_ON_OK" : "C6000_UNREFERENCED_OFF_OK");
	}
}
