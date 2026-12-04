// SPDX-License-Identifier: Apache-2.0
// @category C6000
// A tests/fixtures/switch-case-past-end.py image: analysis ends (tools/verify.py fails the case when
// Ghidra reports that analysis timed out), f and g stay functions, and the case at 1030 is f's
// code or in no function: never g's, never its own. Run as postScript after auto-analysis with
// 0x1040 as the entry.

import ghidra.app.script.GhidraScript;

public class C6000SwitchCasePastEndTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		StringBuilder bad = new StringBuilder();
		var f = getFunctionAt(toAddr(0x1000L));
		var g = getFunctionAt(toAddr(0x1028L));
		if (f == null) bad.append(" no function at 1000;");
		if (g == null) bad.append(" no function at 1028;");
		else if (g.getBody().contains(toAddr(0x1030L))) bad.append(" g holds the case;");
		if (getFunctionAt(toAddr(0x1030L)) != null) bad.append(" the case is a function of its own;");
		var owner = getFunctionContaining(toAddr(0x1030L));
		if (owner != null && f != null && !owner.equals(f)) bad.append(" the case is in " + owner + ";");
		if (bad.length() > 0) throw new AssertionError("switch-case-past-end:" + bad);
		println("C6000_SWITCH_CASE_PAST_END_OK");
	}
}
