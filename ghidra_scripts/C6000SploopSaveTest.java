// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-save.py image: a masked MVK 0,B4 whose only hardware reader is a masked STW
// is merged into it (c_spsave, c6000_sprename, c6000_sprestore), so pass 1 reads the B4 of pass 0's ADD and
// the STW stores 0. Run as preScript with "prepare", then as postScript. With "mate" (sploop-save-mate.py): the
// MVK's packet mate MV B4,B6 reads the old B4 and the reader is STB; no same-packet hazard, no in_.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SploopSaveTest extends GhidraScript {
	private static final long SC = 0x1000L, BODY = 0x1018L, LOOP = 0x1014L;

	@Override
	protected void run() throws Exception {
		boolean mate = java.util.Arrays.asList(getScriptArgs()).contains("mate");
		long CB = mate ? 0x1068L : 0x1064L, KERNEL_END = mate ? 0x1040L : 0x103cL;
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { SC, CB }) {
				Address a = toAddr(at);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, at == SC ? "ss" : "cb");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Instruction end = getInstructionAt(toAddr(KERNEL_END));
		boolean back = false;
		if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(BODY));
		if (!back) bad.append(" ").append(toAddr(KERNEL_END)).append(" does not flow back to ").append(toAddr(BODY)).append(';');
		boolean saved = false;
		for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(LOOP)))
			saved |= mark.getComment().contains("1 merged into their masked reader");
		if (!saved) bad.append(" the masked MVK is not merged into its reader;");
		Function si = getFunctionAt(toAddr(SC));
		if (si == null) bad.append(" ss missing;");
		else {
			DecompInterface decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			try {
				var result = decompiler.decompileFunction(si, 60, monitor);
				String c = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				if (!c.contains("cb(")) bad.append(" ss does not call cb;");
				if (c.contains("Removing unreachable")) bad.append(" ss removes a block;");
				// B10 counts across passes: the masked MVK 0 runs once, not on every pass (then B10 is 1).
				if (!java.util.regex.Pattern.compile("(\\w+) = \\1 \\+ 1;").matcher(c).find())
					bad.append(" ss does not count across passes;");
				// The masked STW stores the masked MVK's zero; pass 1 then reads pass 0's count, not the zero.
				if (!c.contains("*param_1 = 0;")) bad.append(" ss does not store the constant 0;");
				if (c.contains("same-packet hazard")) bad.append(" ss warns of a same-packet hazard;");
				if (c.contains("in_")) bad.append(" ss reads an unset register;");
			}
			finally {
				decompiler.dispose();
			}
		}
		if (bad.length() > 0) throw new AssertionError("sploop-save:" + bad);
		println("C6000_SPLOOP_SAVE_OK");
	}
}
