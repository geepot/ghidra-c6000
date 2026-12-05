// SPDX-License-Identifier: Apache-2.0
// @category C6000
// data-page.py (args: one), data-page-two.py or data-page-other.py (args: none), after
// auto-analysis with 0x1000 as the entry. one: B14 = 0x1180 at f (0x1020) and h (0x1040) and not
// at boot (0x1000), and f's C reads the global at 0x118c with no unaff_B14. none: B14 has no
// value at f, and its C keeps unaff_B14.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000DataPageTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		boolean one = getScriptArgs()[0].equals("one");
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
		if (one) {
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
