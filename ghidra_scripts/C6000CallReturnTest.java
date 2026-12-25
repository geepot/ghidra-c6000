// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/call-return-push.py, call-return-relift.py or call-return-relift-shared.py image: f's predicated B, nested with two jumps, lands at 1020
// (ADDKPC) as a call that comes back at 1024, whose STW is f's code; in the push image the same holds for g, 1060 and
// 1064. Run as preScript with "prepare", "prepare-relift" or "prepare-shared", then as postScript with no argument,
// "relift" or "shared".

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000CallReturnTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var args = java.util.Arrays.asList(getScriptArgs());
		boolean shared = args.contains("shared") || args.contains("prepare-shared");
		boolean relift = shared || args.contains("relift") || args.contains("prepare-relift");
		if (args.stream().anyMatch(a -> a.startsWith("prepare"))) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : shared ? new long[] { 0x1000L, 0x1060L } : relift ? new long[] { 0x1000L, 0x1040L } : new long[] { 0x1000L, 0x1040L, 0x10a0L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		check(bad, 0x1000L, 0x1020L, shared ? 0x1080L : relift ? 0x1060L : 0x10c0L);
		if (!relift) check(bad, 0x1040L, 0x1060L, 0x1080L);
		if (bad.length() > 0) throw new AssertionError("call-return" + (shared ? "-relift-shared:" : relift ? "-relift:" : "-push:") + bad);
		println("C6000_CALL_RETURN_OK");
	}

	/** The row at {@code land} calls {@code callee} and falls through, and what follows is the code of the function at {@code entry}. */
	private void check(StringBuilder bad, long entry, long land, long callee) {
		var row = getInstructionAt(toAddr(land));
		if (row == null) { bad.append(" nothing decoded at " + Long.toHexString(land) + ";"); return; }
		boolean calls = false;
		for (var ref : row.getReferencesFrom()) calls |= ref.getReferenceType().isCall() && ref.getToAddress().equals(toAddr(callee));
		if (!calls) bad.append(" " + row.getMinAddress() + " (" + row.getFlowType() + ") does not call " + Long.toHexString(callee) + ";");
		if (!row.getFlowType().hasFallthrough()) bad.append(" " + row.getMinAddress() + " (" + row.getFlowType() + ") does not come back;");
		var back = getFunctionContaining(toAddr(land + 4));
		if (back == null || !back.getEntryPoint().equals(toAddr(entry)))
			bad.append(" the return point " + Long.toHexString(land + 4) + " is code of " + (back == null ? "no function" : back.getName()) + ";");
		if (getFunctionAt(toAddr(callee)) == null) bad.append(" no function at " + Long.toHexString(callee) + ";");
	}
}
