// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/protected-load-branch.py image: the predicated LDW at 1030, in a protected-load fetch
// packet, is not held back (no c_defer), and k's C is the switch that returns 10, 11, 12, not a branch to
// the table. Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000ProtectedLoadBranchTest extends GhidraScript {
	private static final long K = 0x1020L, LOAD = 0x1030L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(K));
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function k = getFunctionAt(toAddr(K));
		if (k == null) throw new AssertionError("protected-load-branch: no function at k");
		var defer = currentProgram.getRegister("c_defer");
		var value = currentProgram.getProgramContext().getValue(defer, toAddr(LOAD), false);
		if (value != null && value.signum() != 0) bad.append(" the protected LDW at 1030 is held back (c_defer);");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(k, 60, monitor);
		String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
		decompiler.dispose();
		if (!c.contains("switch")) bad.append(" k's C has no switch;");
		for (String v : new String[] { "10;", "0xb;", "0xc;" })
			if (!c.contains(v)) bad.append(" k's C lacks '" + v + "';");
		if (bad.length() > 0) throw new AssertionError("protected-load-branch:" + bad + "\n" + c);
		println("C6000_PROTECTED_LOAD_BRANCH_OK");
	}
}
