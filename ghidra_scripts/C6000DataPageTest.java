// SPDX-License-Identifier: Apache-2.0
// @category C6000
// data-page.py (args: one), data-page-two.py or data-page-other.py (args: none), after
// auto-analysis with 0x1000 as the entry. one: B14 = 0x1180 at f (0x1020) and h (0x1040) and not
// at boot (0x1000), and f's C reads the global at 0x118c with no unaff_B14. none: B14 has no
// value at f, and its C keeps unaff_B14. data-page-late.py (prepare-late, then late): with only f as the
// entry, B14 is unknown at f until the start-up code at 0x1000 is disassembled and analysis goes on;
// then as one.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000DataPageTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (getScriptArgs()[0].equals("prepare-late")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1020L));
			return;
		}
		if (getScriptArgs()[0].equals("late")) {
			var before = currentProgram.getProgramContext().getValue(currentProgram.getRegister("B14"), toAddr(0x1020L), false);
			if (before != null) throw new AssertionError("B14 at f before the start-up code is code: " + before);
			disassemble(toAddr(0x1000L));
			createFunction(toAddr(0x1000L), "boot");
			analyzeChanges(currentProgram);
		}
		if (getScriptArgs()[0].equals("prepare")) {
			// data-page-blocks.py: two images, each in a block of its own
			currentProgram.getMemory().split(currentProgram.getMemory().getBlock(toAddr(0x1000L)), toAddr(0x1100L));
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			return;
		}
		boolean blocks = getScriptArgs()[0].equals("blocks");
		boolean one = getScriptArgs()[0].equals("one") || getScriptArgs()[0].equals("late") || blocks;
		var b14 = currentProgram.getRegister("B14");
		var context = currentProgram.getProgramContext();
		var atF = context.getValue(b14, toAddr(0x1020L), false);
		var atBoot = context.getValue(b14, toAddr(0x1000L), false);
		var f = getFunctionAt(toAddr(0x1020L));
		if (f == null) throw new AssertionError("no function at 1020");
		DecompInterface decompiler = new DecompInterface();
		String c;
		try {
			decompiler.openProgram(currentProgram);
			c = decompiler.decompileFunction(f, 60, monitor).getDecompiledFunction().getC();
		}
		finally {
			decompiler.dispose();
		}
		if (blocks) {
			var atG = context.getValue(b14, toAddr(0x1120L), false);
			if (atF == null || atF.longValue() != 0x1180L) throw new AssertionError("B14 at f: " + atF);
			if (atG == null || atG.longValue() != 0x11c0L) throw new AssertionError("B14 at g, in the second block: " + atG);
			if (context.getValue(b14, toAddr(0x1100L), false) != null) throw new AssertionError("B14 at boot2, which loads it");
			var g = getFunctionAt(toAddr(0x1120L));
			DecompInterface second = new DecompInterface();
			second.openProgram(currentProgram);
			String cg = second.decompileFunction(g, 60, monitor).getDecompiledFunction().getC();
			second.dispose();
			if (cg.contains("unaff_B14") || !cg.contains("11cc")) throw new AssertionError("g:\n" + cg);
			if (c.contains("unaff_B14") || !c.contains("118c")) throw new AssertionError("f:\n" + c);
		}
		else if (one) {
			var atH = context.getValue(b14, toAddr(0x1040L), false);
			if (atH == null || atH.longValue() != 0x1180L) throw new AssertionError("B14 at h: " + atH);
			if (atF == null || atF.longValue() != 0x1180L) throw new AssertionError("B14 at f: " + atF);
			if (atBoot != null) throw new AssertionError("B14 at boot: " + atBoot);
			if (c.contains("unaff_B14") || !c.contains("118c")) throw new AssertionError("f:\n" + c);
		}
		else {
			if (atF != null) throw new AssertionError("B14 at f with another data page: " + atF);
			if (!c.contains("unaff_B14")) throw new AssertionError("f:\n" + c);
		}
		println("C6000_DATA_PAGE_OK " + getScriptArgs()[0]);
	}
}
