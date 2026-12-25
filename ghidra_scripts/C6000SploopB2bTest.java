// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-b2b.py image: a SPLOOPD issued one cycle after an earlier loop's SPKERNEL
// packet is lifted as a loop (the delay-window check counts the earlier loop's packets one cycle each), so
// its count reaches the call. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopB2bTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x1084L, BODY = 0x1040L, KERNEL_END = 0x1054L, LOOP = 0x1038L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "sb" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		boolean loop = false;
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(LOOP)))
			loop |= mark.getComment().contains("lifted as a loop");
		if (!loop) bad.append(" the second loop is not lifted as a loop;");
		Function si = getFunctionAt(toAddr(SC));
		if (si == null) bad.append(" sb missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(si, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" sb does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" sb removes a block;");
				// B10 counts across passes: the masked MVK 0 runs once, not on every pass (then B10 is 1).
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" sb does not count across passes;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-b2b:" + bad);
		println("C6000_SPLOOP_B2B_OK");
	}
}
