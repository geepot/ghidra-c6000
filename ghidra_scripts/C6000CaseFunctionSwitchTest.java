// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/case-function-switch.py image: k1, the middle case of g's switch, starts as a
// function of its own and holds a stored jump table for a second switch, one whose index nothing bounds.
// Analysis gives k1 back to g once g's switch is recovered; the stored table must go along: g's C has
// both switches, returns 10, 20, 21 and 12, and no unrecovered jump table.
// Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.JumpTable;

public class C6000CaseFunctionSwitchTest extends GhidraScript {
	private static final long G = 0x1000L, K1 = 0x1038L, INNER = 0x1048L, J0 = 0x1050L, J1 = 0x105cL;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// The fetch packets' context first, as an import of a real image has it.
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(G));
			for (long at : new long[] { G, K1, J0, J1 }) disassemble(toAddr(at));
			createFunction(toAddr(G), "g");
			// A function analysis made, as at a word of a table read before its switch is recovered.
			if (!new CreateFunctionCmd(toAddr(K1)).applyTo(currentProgram, monitor))
				throw new AssertionError("case-function-switch: no function at k1");
			java.util.ArrayList<Address> cases = new java.util.ArrayList<>(java.util.List.of(toAddr(J0), toAddr(J1)));
			new JumpTable(toAddr(INNER), cases, true, 0).writeOverride(getFunctionAt(toAddr(K1)));
			return;
		}
		Function g = getFunctionAt(toAddr(G));
		if (g == null) throw new AssertionError("case-function-switch: g missing");
		StringBuilder bad = new StringBuilder();
		// The fixture holds only where analysis gave k1 back to g.
		if (getFunctionAt(toAddr(K1)) != null) bad.append(" k1 is still a function;");
		if (!g.getBody().contains(toAddr(INNER))) bad.append(" g does not hold the inner switch;");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(g, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("case-function-switch: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		if (c.split("switch\\(", -1).length - 1 < 2) bad.append(" fewer than two switches;");
		if (c.contains("Could not recover jumptable")) bad.append(" a jump table is not recovered;");
		for (String value : new String[] { "10", "0x14", "0x15", "0xc" })
			if (!c.contains("return " + value + ";") && !c.contains(" = " + value + ";")) bad.append(" no ").append(value).append(";");
		if (bad.length() > 0) throw new AssertionError("case-function-switch:" + bad + "\n" + c);
		println("C6000_CASE_FUNCTION_SWITCH_OK");
	}
}
