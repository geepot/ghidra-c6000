// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/staged-pair-commit.py image: the CMPGT at 1008 is held for the [!A0] MVK at 100c, which
// writes A0 too, so the commit there runs only where the CMPGT ran (c_defer_ran, c_cm1_ran), and p's C is
// a == 0 || b < 0. Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000StagedPairCommitTest extends GhidraScript {
	private static final long P = 0x1000L, HOLDER = 0x1008L, COMMIT = 0x100cL;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(P));
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function p = getFunctionAt(toAddr(P));
		if (p == null) throw new AssertionError("staged-pair-commit: no function at p");
		if (field("c_defer", HOLDER) != 1) bad.append(" the CMPGT at 1008 is not held;");
		if (field("c_defer_ran", HOLDER) != 1) bad.append(" the CMPGT at 1008 does not record that it ran;");
		if (field("c_cm1_ran", COMMIT) != 1) bad.append(" the commit at 100c is unconditional;");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(p, 60, monitor);
		String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
		decompiler.dispose();
		if (!c.contains("== 0 ||")) bad.append(" p's C lacks the a == 0 path ('== 0 ||');");
		if (c.contains("in_")) bad.append(" p's C reads an in_ register;");
		if (bad.length() > 0) throw new AssertionError("staged-pair-commit:" + bad + "\n" + c);
		println("C6000_STAGED_PAIR_COMMIT_OK");
	}

	private int field(String name, long at) {
		var value = currentProgram.getProgramContext().getValue(currentProgram.getRegister(name), toAddr(at), false);
		return value == null ? 0 : value.intValue();
	}
}
