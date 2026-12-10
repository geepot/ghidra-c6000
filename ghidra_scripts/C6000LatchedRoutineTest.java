// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-routine.py image: H keeps its link in B11 and, on one path, issues
// [A0] B S and one cycle later [A2] B R, with A2 a copy of A0. S's one packet sets R's argument and
// links B3 to S2 with ADDKPC, and R lands right after it (SPRUFE8B 3.4): a call through a latched
// branch. R pushes its own frame, keeps its link in B13, restores and returns, and nothing else refers
// to it. Only H is declared. R should be a function of its own, and H's body should hold T's branches
// and S but none of R. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000LatchedRoutineTest extends GhidraScript {
	private static final long H = 0x1000L, R = 0x1088L, R_END = 0x10b0L;
	/** T's two latched branches and S's packet: H's own code. */
	private static final long[] OWN = { 0x1048L, 0x104cL, 0x1068L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(H));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(H));
			createFunction(toAddr(H), "H");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function host = getFunctionAt(toAddr(H)), routine = getFunctionAt(toAddr(R));
		if (host == null) throw new AssertionError("latched-routine: H missing");
		for (long at : OWN)
			if (!host.getBody().contains(toAddr(at))) bad.append(" H's body lacks ").append(toAddr(at)).append(';');
		for (long at = R; at < R_END; at += 2)
			if (host.getBody().contains(toAddr(at))) {
				bad.append(" H's body holds R at ").append(toAddr(at)).append(';');
				break;
			}
		if (routine == null) bad.append(" no function at R ").append(toAddr(R)).append(" (in ")
			.append(getFunctionContaining(toAddr(R)) == null ? "no function" : getFunctionContaining(toAddr(R)).getName()).append(");");
		if (bad.length() > 0) throw new AssertionError("latched-routine:" + bad + " H's body " + host.getBody());
		println("C6000_LATCHED_ROUTINE_OK");
	}
}
