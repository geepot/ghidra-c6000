// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/switch-far-limit.py image: far's dispatch has a switch of C6000 Jump Tables over the table's four cases
// (1248 to 1254), and its C returns 10 to 13, 77 and 99; the control other's has none. Run as preScript with "prepare",
// then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;

public class C6000SwitchFarLimitTest extends GhidraScript {
	private static final String[] NAMES = { "far", "other" };
	private static final long[] ENTRIES = { 0x1000L, 0x1124L };
	private static final long[] DISPATCHES = { 0x1120L, 0x1244L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < NAMES.length; i++) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(ENTRIES[i]));
				disassemble(toAddr(ENTRIES[i]));
				createFunction(toAddr(ENTRIES[i]), NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		for (int i = 0; i < NAMES.length; i++) {
			var cases = cases(DISPATCHES[i]);
			if (i >= 1) {
				if (!cases.isEmpty()) bad.append(" " + NAMES[i] + ", which has no one limit, has cases " + cases + ";");
				continue;
			}
			if (!cases.equals(java.util.List.of(0x1248L, 0x124cL, 0x1250L, 0x1254L))) bad.append(" " + NAMES[i] + " has cases " + cases + ";");
			var result = decompiler.decompileFunction(getFunctionAt(toAddr(ENTRIES[i])), 60, monitor);
			String c = result.decompileCompleted() ? result.getDecompiledFunction().getC() : result.getErrorMessage();
			for (String want : new String[] { "switch", "return 10;", "return 0xb;", "return 0xc;", "return 0xd;", "return 0x4d;", "return 99;" })
				if (!c.contains(want)) bad.append(" " + NAMES[i] + "'s C has no \"" + want + "\";");
		}
		decompiler.dispose();
		if (bad.length() > 0) throw new AssertionError("switch-far-limit:" + bad);
		println("C6000_SWITCH_FAR_LIMIT_OK");
	}

	/** The cases, in order, of the switch override at {@code at}, which C6000 Jump Tables writes; empty without one. */
	private java.util.List<Long> cases(long at) {
		var cases = new java.util.TreeMap<Integer, Long>();
		for (Symbol symbol : currentProgram.getSymbolTable().getSymbols(toAddr(at)))
			if (symbol.getName().equals("switch"))
				for (Symbol label : currentProgram.getSymbolTable().getSymbols(symbol.getParentNamespace()))
					if (label.getName().startsWith("case_")) cases.put(Integer.parseInt(label.getName().substring(5)), label.getAddress().getOffset());
		return new java.util.ArrayList<>(cases.values());
	}
}
