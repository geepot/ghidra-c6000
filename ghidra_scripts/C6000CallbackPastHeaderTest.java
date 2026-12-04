// SPDX-License-Identifier: Apache-2.0
// @category C6000
// A tests/fixtures/callback-past-header.py image: the callback that starts where a return lands,
// with a fetch packet header in the return's delay slots, is a function of its own, and the code
// before it is not. Run as postScript after auto-analysis with 0x1080 as the entry.

import ghidra.app.script.GhidraScript;

public class C6000CallbackPastHeaderTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		StringBuilder bad = new StringBuilder();
		var cb = getFunctionAt(toAddr(0x10a8L));
		if (cb == null) bad.append(" no function at 10a8, " + (getFunctionContaining(toAddr(0x10a8L)) == null ? "in none" : "inside " + getFunctionContaining(toAddr(0x10a8L))) + ";");
		var stub = getFunctionContaining(toAddr(0x10a4L));
		if (stub != null && stub.getBody().contains(toAddr(0x10a8L))) bad.append(" " + stub + " runs on into the callback;");
		if (bad.length() > 0) throw new AssertionError("callback-past-header:" + bad);
		println("C6000_CALLBACK_PAST_HEADER_OK");
	}
}
