// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/implied-guard.py image: the [A1] STW at 0x1018 gets the implied guard "skip where
// A0 is nonzero", and f's C stores only the loaded A11; the [A2] STW at 0x1038, behind a rewrite of B0,
// gets none. With "loop", in a tests/fixtures/implied-guard-loop.py image: the [A1] STW in the SPLOOPD's
// packet, behind which the loop's masked MVK 7 runs, gets none either, and the C uses the 7 on every path.
import java.math.BigInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000ImpliedGuardTest extends GhidraScript {
	private static final long F = 0x1000L, GUARDED = 0x1018L, REWRITTEN = 0x1038L;
	private static final long LOOP_START = 0x101cL;

	@Override
	protected void run() throws Exception {
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("implied-guard: no function at " + toAddr(F));
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("loop")) {
			expect(LOOP_START, 0, 0, 0);
			var moved = getInstructionAt(toAddr(LOOP_START)).getValue(currentProgram.getRegister("c_sphoist"), false);
			if (moved == null || moved.signum() == 0) throw new AssertionError("implied-guard: no masked instruction moved behind " + toAddr(LOOP_START));
			var loop = new DecompInterface();
			loop.openProgram(currentProgram);
			String text = loop.decompileFunction(f, 60, monitor).getDecompiledFunction().getC();
			loop.dispose();
			if (!text.contains("+ 7")) throw new AssertionError("implied-guard: gl's C does not add 7 on every path:\n" + text);
			println("C6000_IMPLIED_GUARD_OK");
			return;
		}
		expect(GUARDED, 1, 6, 1);
		expect(REWRITTEN, 0, 0, 0);
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("implied-guard: f does not decompile");
		String c = result.getDecompiledFunction().getC();
		println("C6000_IMPLIED_GUARD_C\n" + c);
		for (String unset : new String[] { "unaff_A11", "in_A11" })
			if (c.contains(unset)) throw new AssertionError("implied-guard: f's C stores an A11 it did not load (" + unset + "):\n" + c);
		println("C6000_IMPLIED_GUARD_OK");
	}

	private void expect(long at, int guard, int register, int nonzero) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("implied-guard: no instruction at " + toAddr(at));
		int[] got = new int[3];
		String[] names = { "c_guard", "c_guard_reg", "c_guard_nz" };
		for (int i = 0; i < 3; i++) {
			BigInteger v = ins.getValue(currentProgram.getRegister(names[i]), false);
			got[i] = v == null ? 0 : v.intValue();
		}
		println("C6000_IMPLIED_GUARD " + ins.getAddress() + " " + ins + " " + got[0] + " " + got[1] + " " + got[2]);
		if (got[0] != guard || got[1] != register || got[2] != nonzero)
			throw new AssertionError("implied-guard: " + ins + " at " + ins.getAddress() + " has guard " + got[0] + "/" + got[1] + "/" +
				got[2] + ", expected " + guard + "/" + register + "/" + nonzero);
	}
}
