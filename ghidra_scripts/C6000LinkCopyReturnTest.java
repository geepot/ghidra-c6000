// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/link-copy-return.py image: f's B A2 (100c) and g's BNOP B9 (1038) go through a copy of B3 that none
// of their callees' code writes, so they are returns; h's (104c) and k's (106c) are not shown to be. Run as preScript
// with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000LinkCopyReturnTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { 0x1000L, 0x1020L, 0x1040L, 0x1060L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (long at : new long[] { 0x100cL, 0x1038L, 0x104cL, 0x106cL }) {
			var branch = getInstructionAt(toAddr(at));
			boolean want = at < 0x1040L, is = branch != null && branch.getFlowType().isTerminal() && !branch.getFlowType().isCall();
			if (is != want) bad.append(" " + branch + " at " + Long.toHexString(at) + (want ? " is no return;" : " is taken for a return, though its register may have changed;"));
		}
		if (bad.length() > 0) throw new AssertionError("link-copy-return:" + bad);
		println("C6000_LINK_COPY_RETURN_OK");
	}
}
