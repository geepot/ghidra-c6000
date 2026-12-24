// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/wrapper-return.py image, after analysis (C6000 Prototypes): wrap returns its callee's
// A4, which every caller hands on to leave; leave reads its argument A4 in the execute packet that loads
// A4 anew (so the read sees the caller's value); hi stores A5:A4 whole at entry and takes one 64-bit
// argument; f returns A4 only, as chk writes A5 without reading it; g2 returns A4, read in a jump's delay slot;
// hn takes A5:A4, read in its return's delay slots; g3 returns A4, read in its caller's return's delay
// slots; g4 gets no return from a caller that overwrites A4 in a call's delay slot. Run as preScript with "prepare", then as postScript.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;

public class C6000WrapperReturnTest extends GhidraScript {
	private static final String[] NAMES = { "get", "put", "wrap", "leave", "user1", "user2", "user3", "hi", "hiuser", "f", "chk", "fuser1", "fuser2", "fuser3", "g2", "ruser", "hn", "hnuser", "g3", "rret", "g4", "sarg" };
	// One fetch packet (0x20) each from 0x1000; ruser and hnuser take two, so the functions after each start one packet later.
	private static long at(int i) { return 0x1000L + 0x20L * (i + (i >= 16 ? 1 : 0) + (i >= 18 ? 1 : 0)); }

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (int i = 0; i < NAMES.length; i++) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at(i)));
				disassemble(toAddr(at(i)));
				createFunction(toAddr(at(i)), NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function wrap = fn(2), leave = fn(3), hi = fn(7);
		var rs = wrap.getReturn().getVariableStorage();
		if (wrap.getReturn().getLength() <= 0 || rs == null || rs.getRegister() == null || !rs.getRegister().getName().equals("A4"))
			bad.append(" wrap does not return A4: ").append(wrap.getSignature().getPrototypeString()).append(" [").append(rs).append("];");
		if (!takes(leave, "A4")) bad.append(" leave does not take A4: ").append(leave.getSignature().getPrototypeString()).append(storage(leave)).append(';');
		boolean pair = false;
		for (Parameter p : hi.getParameters())
			if (p.getLength() == 8 && p.getVariableStorage().toString().contains("A5") && p.getVariableStorage().toString().contains("A4")) pair = true;
		if (!pair) bad.append(" hi does not take A5:A4: ").append(hi.getSignature().getPrototypeString()).append(storage(hi)).append(';');
		Function f = fn(9);
		if (f.getReturn().getLength() != 4) bad.append(" f does not return 4 bytes: ").append(f.getSignature().getPrototypeString()).append(" [").append(f.getReturn().getVariableStorage()).append("];");
		Function g2 = fn(14);
		var gs = g2.getReturn().getVariableStorage();
		if (g2.getReturn().getLength() != 4 || gs == null || gs.getRegister() == null || !gs.getRegister().getName().equals("A4"))
			bad.append(" g2 does not return A4: ").append(g2.getSignature().getPrototypeString()).append(" [").append(gs).append("];");
		boolean hnPair = false;
		for (Parameter p : fn(16).getParameters())
			if (p.getLength() == 8 && p.getVariableStorage().toString().contains("A5") && p.getVariableStorage().toString().contains("A4")) hnPair = true;
		if (!hnPair) bad.append(" hn does not take A5:A4: ").append(fn(16).getSignature().getPrototypeString()).append(storage(fn(16))).append(';');
		if (!returnsA4(fn(18))) bad.append(" g3 does not return A4: ").append(fn(18).getSignature().getPrototypeString()).append(';');
		if (returnsA4(fn(20))) bad.append(" g4 returns A4 (sarg overwrites it in a call's delay slot): ").append(fn(20).getSignature().getPrototypeString()).append(';');
		if (bad.length() > 0) throw new AssertionError("wrapper-return:" + bad);
		println("C6000_WRAPPER_RETURN_OK");
	}

	private Function fn(int i) {
		Function f = getFunctionAt(toAddr(at(i)));
		if (f == null) throw new AssertionError("wrapper-return: " + NAMES[i] + " missing");
		return f;
	}

	private static boolean returnsA4(Function f) {
		var s = f.getReturn().getVariableStorage();
		return f.getReturn().getLength() == 4 && s != null && s.getRegister() != null && s.getRegister().getName().equals("A4");
	}

	private static boolean takes(Function f, String reg) {
		for (Parameter p : f.getParameters()) if (p.getRegister() != null && p.getRegister().getName().equals(reg)) return true;
		return false;
	}

	private static String storage(Function f) {
		StringBuilder s = new StringBuilder(" [");
		for (Parameter p : f.getParameters()) s.append(p.getVariableStorage()).append(' ');
		return s.append(']').toString();
	}
}
