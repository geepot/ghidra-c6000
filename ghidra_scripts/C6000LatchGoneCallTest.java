// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-gone-call.py image: t (1120) is called without a condition at 1058, and the instruction behind it,
// 105c, has no call; the same at 10d8 and 10dc in the control. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

public class C6000LatchGoneCallTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x1080L, 0x1100L, 0x1120L, 0x1140L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (long at : new long[] { 0x1058L, 0x10d8L }) {
			boolean sure = false;
			for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
				sure |= ref.getReferenceType() == RefType.UNCONDITIONAL_CALL && ref.getToAddress().equals(toAddr(0x1120L));
			if (!sure) bad.append(" no unconditional call of t at " + Long.toHexString(at) + ";");
			for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at + 4)))
				if (ref.getReferenceType().isCall()) bad.append(" a call of " + ref.getToAddress() + " at " + Long.toHexString(at + 4) + ", where none lands;");
		}
		if (bad.length() > 0) throw new AssertionError("latch-gone-call:" + bad);
		println("C6000_LATCH_GONE_CALL_OK");
	}
}
