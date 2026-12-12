// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/register-call-flow.py image: f calls through a register, [B0] B B0, with its link set
// by an ADDKPC in the window, and the code behind the branch's packet is f's own. prepare gives the branch
// one listed flow, to the instruction behind its packet. A register branch names no callee whatever its
// flows (SPRUFE8B B, register form: src2 goes to the PFC), so no function may start inside f, and f's
// body keeps everything up to its return. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class C6000RegisterCallFlowTest extends GhidraScript {
	private static final long F = 0x1000L, B = 0x100cL, BEHIND = 0x1010L, END = 0x102cL, R = 0x102cL;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, R }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			// The branch carries one listed flow, to the instruction behind its packet, as a register
			// branch's flow can before a lift latches it; it names no callee all the same.
			currentProgram.getReferenceManager().addMemoryReference(toAddr(B), toAddr(BEHIND),
				RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
			createFunction(toAddr(F), "f");
			createFunction(toAddr(R), "r");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("register-call-flow: f missing");
		StringBuilder bad = new StringBuilder();
		for (Function g : currentProgram.getFunctionManager().getFunctions(toAddr(F + 1), true)) {
			if (g.getEntryPoint().getOffset() >= END) break;
			bad.append(" a function at ").append(g.getEntryPoint()).append(';');
		}
		for (long at = F; at < END; at += 4)
			if (!f.getBody().contains(toAddr(at))) bad.append(" f's body misses ").append(toAddr(at)).append(';');
		if (bad.length() > 0) throw new AssertionError("register-call-flow:" + bad + " f = " + f.getBody());
		println("C6000_REGISTER_CALL_FLOW_OK");
	}
}
