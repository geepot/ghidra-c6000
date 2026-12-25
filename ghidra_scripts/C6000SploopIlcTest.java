// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-ilc.py image: an ILC-counted SPLOOP's iteration count guards a call. The
// loop is lifted as a loop in both languages (SPKERNEL's packet flows back to the body), so the count is
// no constant and the call stays; the masked MVK moves to the SPLOOP packet. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopIlcTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x106cL, BODY = 0x1020L, KERNEL_END = 0x103cL, LOOP = 0x101cL;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "si" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		// The masked MVK commutes with the LDW before it: moved to the SPLOOP packet, so B10 has no loop-carried choice.
		boolean moved = false;
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(LOOP)))
			moved |= mark.getComment().contains("lifted as a loop (1 masked moved up, 0 kept)");
		if (!moved) bad.append(" the masked MVK is not moved up;");
		Function si = getFunctionAt(toAddr(SC));
		if (si == null) bad.append(" si missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(si, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" si does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" si removes a block;");
				// B10 counts across passes: the masked MVK 0 runs once, not on every pass (then B10 is 1).
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" si does not count across passes;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-ilc:" + bad);
		println("C6000_SPLOOP_ILC_OK");
	}
}
