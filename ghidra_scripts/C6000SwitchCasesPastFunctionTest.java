// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/switch-cases-past-function.py image: h's switch has its cases behind m, another
// function. The cases are h's code: no function may start at one, and h's body holds each. Run as
// preScript with "prepare", then as postScript.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SwitchCasesPastFunctionTest extends GhidraScript {
	private static final long H = 0x1000L, SWITCH = 0x1018L, M = 0x1020L;
	private static final long[] CASES = { 0x1028L, 0x1030L, 0x1038L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (long at : new long[] { H, M }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			createFunction(toAddr(H), "h");
			createFunction(toAddr(M), "m");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function h = getFunctionAt(toAddr(H));
		if (h == null) throw new AssertionError("switch-cases-past-function: h missing");
		if (getFunctionAt(toAddr(M)) == null) throw new AssertionError("switch-cases-past-function: m missing");
		// The fixture holds only where the switch was recovered: its branch names the three cases.
		Instruction branch = getInstructionAt(toAddr(SWITCH));
		if (branch == null || branch.getFlows().length != CASES.length)
			throw new AssertionError("switch-cases-past-function: the switch at " + toAddr(SWITCH) + " has " +
				(branch == null ? "no instruction" : branch.getFlows().length + " flow(s)") + ", not " + CASES.length);
		for (long at : CASES) {
			Function made = getFunctionAt(toAddr(at));
			if (made != null) bad.append(" a function ").append(made.getName()).append(" at case ").append(toAddr(at)).append(";");
			if (!h.getBody().contains(toAddr(at))) bad.append(" case ").append(toAddr(at)).append(" not in h's body;");
		}
		if (bad.length() > 0) throw new AssertionError("switch-cases-past-function:" + bad);
		println("C6000_SWITCH_CASES_PAST_FUNCTION_OK");
	}
}
