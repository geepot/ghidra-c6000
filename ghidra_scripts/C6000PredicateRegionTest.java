// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/predicate-region.py image: "prepare" (before analysis) declares f1, f3 and f5; after
// analysis without predicate drops, MVK 3,A5 at 0x1014 and ADDKPC at 0x101c move up behind NOP 4 at 0x1008,
// ahead of the [A0] MVK at 0x1010, and f1's C calls h(7,5); in f3, MV B4,A5 at 0x1048 reads the B4 before it and stays; in
// f5, outside delay slots, ADD A8,3,A5 at 0x1084 moves up and f5's C has one test.

import java.math.BigInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000PredicateRegionTest extends GhidraScript {
	private static final long F1 = 0x1000L, F3 = 0x1034L, F5 = 0x1074L, ANCHOR = 0x1008L, HEAD = 0x1010L, MOVED = 0x1014L, F3_HEAD = 0x1044L, F3_KEPT = 0x1048L, LINK = 0x101cL;

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare")) {
			for (long at : new long[] { F1, F3, F5 }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			// Regions on their own: with predicate drops, [A0] MVK 5,B4 runs either way (predicate-drop.py).
			setAnalysisOption(currentProgram, "C6000 Predicate Drops", "false");
			setAnalysisOption(currentProgram, "C6000 Predicate Drops After Prototypes", "false");
			println("C6000_PREDICATE_REGION_PREPARED");
			return;
		}
		// MVK 3,A5 and ADDKPC (also between two tests of A0: the call's comes last) move up behind NOP 4.
		expect(ANCHOR, 1, 2, 0);
		expect(HEAD, 0, 0, 0);
		expect(MOVED, 0, 1, 1);
		expect(LINK, 0, 2, 1);
		expect(F3_HEAD, 0, 0, 0);
		expect(F3_KEPT, 0, 0, 0);
		expect(0x107cL, 1, 1, 0);
		expect(0x1084L, 0, 0, 1);
		var f1 = getFunctionAt(toAddr(F1));
		if (f1 == null) throw new AssertionError("predicate-region: no function at " + toAddr(F1));
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f1, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("predicate-region: f1 does not decompile: " + (result == null ? "no result" : result.getErrorMessage()));
		String c = result.getDecompiledFunction().getC();
		println("C6000_PREDICATE_REGION_C\n" + c);
		if (!c.contains("(7,5)")) throw new AssertionError("predicate-region: f1's C does not call h(7,5):\n" + c);
		if (f1.getParameterCount() > 1)
			throw new AssertionError("predicate-region: f1 has " + f1.getParameterCount() + " parameters, B4 merged with its input:\n" + c);
		var f5 = decompiler.decompileFunction(getFunctionAt(toAddr(F5)), 60, monitor);
		if (f5 == null || !f5.decompileCompleted()) throw new AssertionError("predicate-region: f5 does not decompile: " + (f5 == null ? "no result" : f5.getErrorMessage()));
		String c5 = f5.getDecompiledFunction().getC();
		if (c5.split("if \\(", -1).length != 2 || c5.contains("WARNING")) throw new AssertionError("predicate-region: f5 tests A0 more than once:\n" + c5);
		println("C6000_PREDICATE_REGION_OK");
	}

	private void expect(long at, int hoist, int count, int hoisted) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("predicate-region: no instruction at " + toAddr(at));
		String[] names = { "c_hoist", "c_hoist_n", "c_hoisted" };
		int[] want = { hoist, count, hoisted }, got = new int[3];
		for (int i = 0; i < 3; i++) {
			BigInteger v = ins.getValue(currentProgram.getRegister(names[i]), false);
			got[i] = v == null ? 0 : v.intValue();
		}
		println("C6000_PREDICATE_REGION " + ins.getAddress() + " " + ins + " " + got[0] + " " + got[1] + " " + got[2]);
		if (got[0] != want[0] || got[1] != want[1] || got[2] != want[2])
			throw new AssertionError("predicate-region: " + ins + " at " + ins.getAddress() + " has " + got[0] + "/" + got[1] + "/" + got[2] +
				", expected " + want[0] + "/" + want[1] + "/" + want[2]);
	}
}
