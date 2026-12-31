// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/switch-head.py image: h, which nothing names, holds a switch whose table names its
// cases. h must be a function that holds the dispatch and all three cases, no case a function of its own,
// and h's C a switch returning 10, 11, 12 and 0. Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000SwitchHeadTest extends GhidraScript {
	private static final long F = 0x1000L, H = 0x102cL, JOIN = 0x1068L, G = 0x106cL;
	private static final long[] CASES = { 0x104cL, 0x1054L, 0x105cL };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(G));
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function h = getFunctionAt(toAddr(H));
		if (h == null) bad.append(" no function at h (102c);");
		for (long at : CASES) {
			if (getFunctionAt(toAddr(at)) != null) bad.append(" a function at the case " + Long.toHexString(at) + ";");
			if (h != null && !h.getBody().contains(toAddr(at))) bad.append(" h lacks the case " + Long.toHexString(at) + ";");
		}
		if (h != null && !h.getBody().contains(toAddr(JOIN))) bad.append(" h lacks its return at 1068;");
		if (getFunctionAt(toAddr(F)) == null || getFunctionAt(toAddr(G)) == null) bad.append(" f or g missing;");
		if (h != null) {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(h, 60, monitor);
			String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
			decompiler.dispose();
			if (!c.contains("switch")) bad.append(" h's C has no switch;");
			for (String value : new String[] { "= 10;", "= 0xb;", "= 0xc;", "= 0;" })
				if (!c.contains(value)) bad.append(" h's C lacks '" + value + "';");
			if (bad.length() > 0) bad.append("\n").append(c);
		}
		if (bad.length() > 0) throw new AssertionError("switch-head:" + bad);
		println("C6000_SWITCH_HEAD_OK");
	}
}
