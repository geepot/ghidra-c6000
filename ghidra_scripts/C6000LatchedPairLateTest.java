// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-pair-late.py image: all six branches are latched, and only f's second one copies the latch
// of the one before it. Run as preScript with "prepare", then as postScript.

import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchedPairLateTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare")) {
			for (long f : new long[] { 0x1000L, 0x1040L, 0x1080L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f));
				disassemble(toAddr(f));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f), toAddr(f),
					new AddressSet(toAddr(f), toAddr(f + 0x3fL)), SourceType.USER_DEFINED);
			}
			return;
		}
		pair(0x1008L, 0x100cL, 1);
		pair(0x1048L, 0x104cL, 0);
		pair(0x108cL, 0x1090L, 0);
		if (bad.length() > 0) throw new AssertionError("latched-pair-late:" + bad);
		println("C6000_LATCHED_PAIR_LATE_OK");
	}

	private void pair(long first, long second, int copies) {
		for (long at : new long[] { first, second })
			if (field(at, "c_inert_wrap") == 0) bad.append(" " + Long.toHexString(at) + " is not latched;");
		if (field(second, "c_lcopy") != copies) bad.append(" " + Long.toHexString(second) + " has c_lcopy " + field(second, "c_lcopy") + ", want " + copies + ";");
		if (copies == 1 && (field(second, "c_lcopy_neg") != 1 || field(second, "c_lcopy_t") != field(first, "c_latch_t")))
			bad.append(" " + Long.toHexString(second) + " does not copy the negation of " + Long.toHexString(first) + "'s latch;");
	}

	private int field(long at, String name) {
		BigInteger v = getInstructionAt(toAddr(at)).getValue(currentProgram.getRegister(name), false);
		return v == null ? 0 : v.intValue();
	}
}
