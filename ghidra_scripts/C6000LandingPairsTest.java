// SPDX-License-Identifier: Apache-2.0
// @category C6000
//
// Every pair of landings behind one instruction decompiles (tests/fixtures/landing-pairs.py).
// The decompiler rejects some shapes of relative branch inside one instruction's p-code
// ("Bad relative branch"): over an indirect jump to the instruction's end, and over a call
// where an indirect jump comes earlier in the instruction.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;

public class C6000LandingPairsTest extends GhidraScript {
	// kind, through a register, sure
	private static final int[][] FORMS = {
		{ 0, 0, 0 }, { 1, 0, 0 }, { 1, 1, 0 }, { 2, 0, 0 }, { 2, 1, 0 }, { 3, 1, 0 },
		{ 1, 0, 1 }, { 1, 1, 1 }, { 2, 0, 1 }, { 2, 1, 1 }, { 3, 1, 1 } };

	private void set(Address at, String field, long value) throws Exception {
		currentProgram.getProgramContext().setRegisterValue(at, at.add(3),
			new RegisterValue(currentProgram.getRegister(field), java.math.BigInteger.valueOf(value)));
	}

	@Override
	protected void run() throws Exception {
		Address at = toAddr(0x1000L);
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		StringBuilder bad = new StringBuilder();
		int tried = 0;
		for (int[] first : FORMS) for (int[] second : FORMS) {
			if (first[0] == 0 && second[0] == 0) continue;
			Function old = getFunctionAt(at);
			if (old != null) removeFunction(old);
			clearListing(at, at.add(0x1f));
			set(at, "c_staged", 1);
			int n = 1;
			for (int[] form : new int[][] { first, second }) {
				set(at, "c_land" + n, form[0]);
				set(at, "c_land" + n + "_ind", form[1]);
				set(at, "c_land" + n + "_sure", form[2]);
				set(at, "c_land" + n + "_t", n);
				set(at, "c_land" + n + "_disp", 8);
				n++;
			}
			disassemble(at);
			Function function = createFunction(at, null);
			var result = function == null ? null : decompiler.decompileFunction(function, 30, monitor);
			tried++;
			if (result == null || !result.decompileCompleted())
				bad.append("\n  landings " + java.util.Arrays.toString(first) + " then " + java.util.Arrays.toString(second) + ": " +
					(result == null ? "no function" : result.getErrorMessage().trim()));
		}
		if (bad.length() > 0) throw new AssertionError("landing-pairs: [kind, through a register, sure]" + bad);
		println("C6000_LANDING_PAIRS_OK pairs=" + tried);
	}
}
