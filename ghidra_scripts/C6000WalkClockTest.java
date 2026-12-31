// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/walk-clock.py image, after analysis (C6000 Prototypes): ka, kb, kc and kd return A5:A4, because their
// callers may store A5 on a predicate a load has rewritten by then (behind ADDKPC ..,4, behind BNOP ..,5, in a protected
// fetch packet, behind a software loop). ke and kf return no 8-byte result: there the load has not landed and the
// predicate still has the value that rules the store out (kf: a branch lands inside the NOP 5 behind the load).
// Run as preScript with "prepare", then as postScript.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000WalkClockTest extends GhidraScript {
	private static final String[] NAMES = { "ka", "kb", "kc", "kd", "ke", "kf" };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Only entry points: auto-analysis reads the fetch packet headers before it disassembles.
			for (int i = 0; i < 2 * NAMES.length; i++) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L + 0x40 * i));
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (int i = 0; i < NAMES.length; i++) {
			Function f = getFunctionAt(toAddr(0x1000L + 0x80 * i));
			if (f == null || getFunctionAt(toAddr(0x1040L + 0x80 * i)) == null) {
				bad.append(' ').append(NAMES[i]).append(" or its caller is missing;");
				continue;
			}
			boolean pair = f.getReturn().getLength() == 8;
			if (pair != i < 4) bad.append(' ').append(NAMES[i]).append(pair ? " returns" : " does not return").append(" 8 bytes: ").append(f.getSignature().getPrototypeString()).append(';');
		}
		if (bad.length() > 0) throw new AssertionError("walk-clock:" + bad);
		println("C6000_WALK_CLOCK_OK");
	}
}
