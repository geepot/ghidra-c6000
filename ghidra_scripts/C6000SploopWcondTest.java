// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-wcond.py image: a SPLOOPW loop whose condition B2 also guards its load. The
// loop goes back while B2 != 0, so the count is no constant and the call stays; the [B2] guards always hold
// and are dropped, so the loaded byte has no value from before the function (no in_). Run as preScript with
// "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopWcondTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x1068L, BODY = 0x1018L, KERNEL_END = 0x1038L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "sw" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		Function sw = getFunctionAt(toAddr(SC));
		if (sw == null) bad.append(" sw missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(sw, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" sw does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" sw removes a block;");
				// The back edge tests B2: B10 counts across passes.
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" sw does not count across passes;");
				if (c.contains("in_")) bad.append(" sw reads a register from before the function;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-wcond:" + bad);
		println("C6000_SPLOOP_WCOND_OK");
	}
}
