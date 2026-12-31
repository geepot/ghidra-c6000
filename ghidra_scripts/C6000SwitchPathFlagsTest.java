// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/switch-path-flags.py image: the dispatches of beside, behind and either have a switch over the table's
// four cases (11c8 to 11e0), and their C returns 10 to 13 and 99; those of the controls rewritten, samepkt, apart and maybe
// have no switch of C6000 Jump Tables. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;

public class C6000SwitchPathFlagsTest extends GhidraScript {
	private static final String[] NAMES = { "beside", "behind", "either", "rewritten", "samepkt", "apart", "maybe" };
	private static final long[] ENTRIES = { 0x1000L, 0x1040L, 0x1078L, 0x10c0L, 0x1100L, 0x1140L, 0x1194L };
	private static final long[] DISPATCHES = { 0x103cL, 0x1074L, 0x10bcL, 0x10fcL, 0x113cL, 0x1190L, 0x11c4L };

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
			if (i >= 3) {
				if (!cases.isEmpty()) bad.append(" " + NAMES[i] + ", which nothing bounds, has cases " + cases + ";");
				continue;
			}
			if (!cases.equals(java.util.List.of(0x11c8L, 0x11d0L, 0x11d8L, 0x11e0L))) bad.append(" " + NAMES[i] + " has cases " + cases + ";");
			var result = decompiler.decompileFunction(getFunctionAt(toAddr(ENTRIES[i])), 60, monitor);
			String c = result.decompileCompleted() ? result.getDecompiledFunction().getC() : result.getErrorMessage();
			for (String want : new String[] { "switch", "return 10;", "return 0xb;", "return 0xc;", "return 0xd;", "return 99;" })
				if (!c.contains(want)) bad.append(" " + NAMES[i] + "'s C has no \"" + want + "\";");
		}
		decompiler.dispose();
		if (bad.length() > 0) throw new AssertionError("switch-path-flags:" + bad);
		println("C6000_SWITCH_PATH_FLAGS_OK");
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
