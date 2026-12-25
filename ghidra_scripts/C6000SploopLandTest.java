// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-land.py image: [A0] B issued 3 cycles before a SPLOOP lands in the loop's
// first pass. The window runs through that pass as listed (MVK 7 in it stays on the taken path), the loop
// is lifted as a loop, and its masked MVK stays in place (the taken path skips it). Run as preScript with
// "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopLandTest extends GhidraScript {
	private static final long SC = 0x1000L, CB = 0x107cL, BODY = 0x102cL, KERNEL_END = 0x104cL, LOOP = 0x1028L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "sl" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		boolean kept = false;
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(LOOP)))
			kept |= mark.getComment().contains("lifted as a loop (0 masked moved up, 1 kept)");
		if (!kept) bad.append(" the loop is not lifted with its masked MVK kept;");
		Function si = getFunctionAt(toAddr(SC));
		if (si == null) bad.append(" sl missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(si, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" sl does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" sl removes a block;");
				// B10 counts across passes: the masked MVK 0 runs once, not on every pass (then B10 is 1).
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" sl does not count across passes;");
				// The n == 0 path returns the 7 written in the branch's delay slots.
				if (!java.util.regex.Pattern.compile("= 7;").matcher(c).find()) bad.append(" sl loses the delay-slot MVK 7;");
				if (c.contains("in_") || c.contains("unaff_")) bad.append(" sl reads a value from before the function;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-land:" + bad);
		println("C6000_SPLOOP_LAND_OK");
	}
}
