// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/named-case-fold.py image: the function at case c1, named case_1 as Ghidra's
// switch label names it (USER_DEFINED), goes back to f; the function at c2, named by the binary's
// symbol table (IMPORTED), stays. Run as preScript with "prepare", then as postScript.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;

public class C6000NamedCaseFoldTest extends GhidraScript {
	private static final long F = 0x1000L, C0 = 0x1020L, C1 = 0x102cL, C2 = 0x1038L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			// A name a person gave: a reviewed program holds functions that only a branch through a
			// register goes to, and re-analysis must not take them away.
			made(C0, "handler", SourceType.USER_DEFINED);
			made(C1, "case_1", SourceType.USER_DEFINED);
			made(C2, "c2", SourceType.IMPORTED);
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("named-case-fold: no function f at " + toAddr(F));
		println("C6000_NAMED_CASE_FOLD f=" + f.getBody() + " c1=" + getFunctionAt(toAddr(C1)) + " c2=" + getFunctionAt(toAddr(C2)));
		var c2 = getFunctionAt(toAddr(C2));
		if (c2 == null || c2.getSymbol().getSource() != SourceType.IMPORTED)
			throw new AssertionError("named-case-fold: the function the symbol table made at " + toAddr(C2) + " is gone");
		if (getFunctionAt(toAddr(C0)) == null)
			throw new AssertionError("named-case-fold: the function a person named at " + toAddr(C0) + " is gone");
		if (getFunctionAt(toAddr(C1)) != null)
			throw new AssertionError("named-case-fold: case c1 at " + toAddr(C1) + " is still a function: " + getFunctionAt(toAddr(C1)).getName() +
				" (" + getFunctionAt(toAddr(C1)).getSymbol().getSource() + ")");
		if (!f.getBody().contains(toAddr(C1)))
			throw new AssertionError("named-case-fold: f's body " + f.getBody() + " leaves out case c1 at " + toAddr(C1));
		println("C6000_NAMED_CASE_FOLD_OK");
	}

	private void made(long at, String name, SourceType source) throws Exception {
		disassemble(toAddr(at));
		var function = createFunction(toAddr(at), null);
		if (function == null) throw new AssertionError("named-case-fold: no function made at " + toAddr(at));
		function.setName(name, source);
	}
}
