// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/result-use-may.py image, after analysis (C6000 Prototypes): k1..k4 return no 8-byte result
// (their callers' apparent reads of A5 are on no path the hardware runs: a SPLOOP's packet-mates and SPMASKed
// writes run once, a call taken together with an earlier jump returns into the jump's target, a predicate loaded
// in a branch's delay slots has landed at its target); k5 returns A5:A4 (its caller's loop body stores it); k6
// returns A4 (a conditional call by branch returns where an earlier CALLP set B3, to a read of A4); k7 returns no
// 8-byte result (a predicate read in a load's delay slots has its old value, so [!A0] MVK ..,A5 surely runs);
// k10 returns A5:A4 (a BNOP with fewer than five NOPs runs the rows after it, there u10's [!A0] STW A5).
// In result-use-compact.py ("prepare-compact", then "compact"): k8 returns no 8-byte result (the 16-bit
// [A0] BNOP before its caller's [!A0] STW A5 is split on A0 like a 32-bit branch); k9 returns A5:A4 (a BNOP
// with no NOPs of its own runs the rows after it, there u9's [!A0] STW A5).
// Run as preScript with "prepare", then as postScript.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000ResultUseTest extends GhidraScript {
	private static final String[] NAMES = { "k1", "k2", "k3", "k4", "k5", "u1", "u2", "u3", "u4", "u5", "h6", "k6", "u6", "k7", "u7", "k10", "u10" };
	private static final long[] AT = { 0x1000, 0x1040, 0x1080, 0x10c0, 0x1100, 0x1140, 0x1180, 0x11c0, 0x1240, 0x1280, 0x12c0, 0x1300, 0x1340, 0x1380, 0x13c0, 0x1400, 0x1440 };

	@Override
	protected void run() throws Exception {
		// result-use-compact.py: k8 at 0x1000, u8 at 0x1040, in fetch packets with headers. Only entry points
		// here: auto-analysis reads the headers before it disassembles (a disassembly now would decode the
		// 16-bit slots as 32-bit words).
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare-compact")) {
			for (long at : new long[] { 0x1000L, 0x1040L, 0x1080L, 0x10c0L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			return;
		}
		if (java.util.Arrays.asList(getScriptArgs()).contains("compact")) {
			Function k8 = getFunctionAt(toAddr(0x1000L));
			if (k8 == null || getFunctionAt(toAddr(0x1040L)) == null) throw new AssertionError("result-use-compact: k8 or u8 missing");
			if (k8.getReturn().getLength() == 8)
				throw new AssertionError("result-use-compact: k8 returns 8 bytes (u8's 16-bit [A0] BNOP is taken only where A0 "
					+ "is nonzero, so [!A0] STW A5 at its target does not run there): " + k8.getSignature().getPrototypeString());
			Function k9 = getFunctionAt(toAddr(0x1080L));
			if (k9 == null || getFunctionAt(toAddr(0x10c0L)) == null) throw new AssertionError("result-use-compact: k9 or u9 missing");
			if (k9.getReturn().getLength() != 8)
				throw new AssertionError("result-use-compact: k9 does not return 8 bytes (u9's [!A0] BNOP ..,0 has its delay slots in "
					+ "the rows after it, where [!A0] STW A5 stores k9's A5): " + k9.getSignature().getPrototypeString());
			println("C6000_RESULT_USE_OK");
			return;
		}
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (int i = 0; i < NAMES.length; i++) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(AT[i]));
				disassemble(toAddr(AT[i]));
				createFunction(toAddr(AT[i]), NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		String[] why = { "SPLOOP packet-mates write A5 first", "a SPMASKed MV writes A5 first",
			"the call returns into the earlier jump's target", "B0 has landed: A5 is loaded where the branch is not taken" };
		for (int i = 0; i < 4; i++)
			if (fn(i).getReturn().getLength() == 8)
				bad.append(' ').append(NAMES[i]).append(" returns 8 bytes (").append(why[i]).append("): ").append(fn(i).getSignature().getPrototypeString()).append(';');
		Function k5 = fn(4);
		var s = k5.getReturn().getVariableStorage();
		if (k5.getReturn().getLength() != 8 || s == null || !s.toString().contains("A5") || !s.toString().contains("A4"))
			bad.append(" k5 does not return A5:A4 (u5's loop body stores it): ").append(k5.getSignature().getPrototypeString()).append(" [").append(s).append("];");
		Function k6 = fn(11);
		var s6 = k6.getReturn().getVariableStorage();
		if (k6.getReturn().getLength() != 4 || s6 == null || s6.getRegister() == null || !s6.getRegister().getName().equals("A4"))
			bad.append(" k6 does not return A4 (u6's [A0] B k6 returns past the CALLP's B3 to MV A4,A0): ").append(k6.getSignature().getPrototypeString()).append(';');
		Function k7 = fn(13);
		if (k7.getReturn().getLength() == 8)
			bad.append(" k7 returns 8 bytes (A0 is still 0 in the load's delay slots: [!A0] MVK writes A5 first): ")
				.append(k7.getSignature().getPrototypeString()).append(';');
		Function k10 = fn(15);
		if (k10.getReturn().getLength() != 8)
			bad.append(" k10 does not return A5:A4 (u10's [!A0] BNOP ..,1 runs the rows after it, there [!A0] STW A5): ")
				.append(k10.getSignature().getPrototypeString()).append(';');
		if (bad.length() > 0) throw new AssertionError("result-use-may:" + bad);
		println("C6000_RESULT_USE_OK");
	}

	private Function fn(int i) {
		Function f = getFunctionAt(toAddr(AT[i]));
		if (f == null) throw new AssertionError("result-use-may: " + NAMES[i] + " missing");
		return f;
	}
}
