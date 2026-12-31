// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-call.py image: a predicated call whose delay slots run into a software loop, and that
// returns behind it, gets no delay window, so the path that does not call still runs the loop and sc's C counts its
// passes. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class C6000SploopCallTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x1054L, CALL = 0x101cL, LOOP = 0x1024L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "sc" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		boolean loop = false;
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(LOOP)))
			loop |= mark.getComment().contains("lifted as a loop");
		if (!loop) bad.append(" the loop is not lifted as a loop;");
		if (getInstructionAt(toAddr(CALL)).getDelaySlotDepth() != 0) bad.append(" the call has a delay window;");
		Function sc = getFunctionAt(toAddr(SC));
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			var result = decompiler.decompileFunction(sc, 60, monitor);
			String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
			if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
				bad.append(" sc does not count across passes;");
		}
		finally {
			decompiler.dispose();
		}
		if (bad.length() > 0) throw new AssertionError("sploop-call:" + bad);
		println("C6000_SPLOOP_CALL_OK");
	}
}
