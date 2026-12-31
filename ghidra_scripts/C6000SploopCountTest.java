// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-count.py image: a SPLOOPW loop's iteration count guards a call. The loop
// is lifted as a loop in both languages (SPKERNEL's packet flows back to the body while A0 != 0), so the
// count is no constant and the call stays. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopCountTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x1064L, BODY = 0x101cL, KERNEL_END = 0x1034L;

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
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		Function sc = getFunctionAt(toAddr(SC));
		if (sc == null) bad.append(" sc missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(sc, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" sc does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" sc removes a block;");
				// The back edge tests A0 (SPLOOPW's condition), so B10 counts across passes and no register comes from before the loop.
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" sc does not count across passes;");
				if (c.contains("in_")) bad.append(" sc reads a register from before the function;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-count:" + bad);
		println("C6000_SPLOOP_COUNT_OK");
	}
}
