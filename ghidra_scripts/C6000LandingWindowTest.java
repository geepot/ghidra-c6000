// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/landing-window.py image: f's return, latched behind its jump to x, lands at
// f's NOP 4 and ends the flow there. dead, behind it, is reached by no flow: it stays in no function,
// noted by C6000 Unowned Code. f has no name (DEFAULT), so its body is what it runs from its entry
// (C6000NestedLiftAnalyzer.fromEntry); the landing issues no branch, so no delay window follows it.
// Run as preScript with "prepare", then as postScript.
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;

public class C6000LandingWindowTest extends GhidraScript {
	private static final long F = 0x1000L, LANDING = 0x1014L, DEAD = 0x1018L, X = 0x101cL, OTHER = 0x1034L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			for (long at : new long[] { F, OTHER }) {
				disassemble(toAddr(at));
				if (!new CreateFunctionCmd(toAddr(at)).applyTo(currentProgram, monitor))
					throw new AssertionError("landing-window: no function made at " + toAddr(at));
			}
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null || f.getSymbol().getSource() != SourceType.DEFAULT)
			throw new AssertionError("landing-window: no function without a name at " + toAddr(F));
		println("C6000_LANDING_WINDOW_BODY " + f.getBody());
		// The shape: the return is latched, and its landing ends the flow.
		var landing = getInstructionAt(toAddr(LANDING));
		if (landing == null || landing.getFallThrough() != null)
			throw new AssertionError("landing-window: " + toAddr(LANDING) + " runs on (" + landing +
				"), so the fixture no longer tests a landing that ends the flow");
		if (!f.getBody().contains(toAddr(X)))
			throw new AssertionError("landing-window: f's body " + f.getBody() + " leaves out x at " + toAddr(X));
		if (getFunctionContaining(toAddr(DEAD)) != null)
			throw new AssertionError("landing-window: dead at " + toAddr(DEAD) + " is in " + getFunctionContaining(toAddr(DEAD)) +
				", whose body is " + getFunctionContaining(toAddr(DEAD)).getBody());
		boolean noted = false;
		for (var bookmark : currentProgram.getBookmarkManager().getBookmarks(toAddr(DEAD)))
			noted |= bookmark.getCategory().equals("C6000 Unowned Code");
		if (!noted) throw new AssertionError("landing-window: dead at " + toAddr(DEAD) + " is not noted as code in no function");
		println("C6000_LANDING_WINDOW_OK");
	}
}
