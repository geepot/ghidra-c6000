// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-switch-flows.py image: the latched dispatch at 1028 has the table's flows (1040, 1060, 1080) and
// none of the addresses outside the program that the test gives it once it is latched, as Ghidra's switch analysis may, after
// C6000 Jump Tables has seen s again; and s's body holds the cases. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchedSwitchFlowsTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var at = toAddr(0x1028L);
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			disassemble(toAddr(0x1000L));
			disassemble(at);
			createFunction(toAddr(0x1000L), "s");
			return;
		}
		currentProgram.getReferenceManager().removeAllReferencesFrom(at);
		for (long to : new long[] { 0xfffffff7L, 0xfffffff8L, 0xfffffff9L })
			currentProgram.getReferenceManager().addMemoryReference(at, toAddr(to), RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
		ghidra.app.cmd.function.CreateFunctionCmd.fixupFunctionBody(currentProgram, getFunctionAt(toAddr(0x1000L)), monitor);
		new c6000.C6000JumpTableAnalyzer().added(currentProgram, getFunctionAt(toAddr(0x1000L)).getBody(), monitor, new ghidra.app.util.importer.MessageLog());
		StringBuilder bad = new StringBuilder();
		var dispatch = getInstructionAt(at);
		var flows = dispatch == null ? java.util.List.of() : java.util.Arrays.asList(dispatch.getFlows());
		var body = getFunctionAt(toAddr(0x1000L)).getBody();
		for (long to : new long[] { 0x1040L, 0x1060L, 0x1080L }) {
			if (!flows.contains(toAddr(to))) bad.append(" no flow to " + Long.toHexString(to) + ";");
			if (!body.contains(toAddr(to))) bad.append(" " + Long.toHexString(to) + " is not in s;");
		}
		for (Object flow : flows)
			if (!currentProgram.getMemory().contains((ghidra.program.model.address.Address) flow)) bad.append(" a flow to " + flow + ", outside the program;");
		if (bad.length() > 0) throw new AssertionError("latched-switch-flows:" + bad);
		println("C6000_LATCHED_SWITCH_FLOWS_OK");
	}
}
