// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/tail-jump-stub.py image: s, decoded late from a constant in g after g is
// a function, ends in a tail call: Shared Return Calls makes its branch a call that returns. Run as
// preScript with "prepare", then as postScript.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;

public class C6000TailJumpStubTest extends GhidraScript {
	private static final long MAIN = 0x1000L, G = 0x1020L, S = 0x1040L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(MAIN));
			disassemble(toAddr(MAIN));
			createFunction(toAddr(MAIN), "main");
			return;
		}
		if (getFunctionAt(toAddr(G)) == null) throw new AssertionError("tail-jump-stub: g is no function");
		Instruction branch = getInstructionAt(toAddr(S));
		if (branch == null) throw new AssertionError("tail-jump-stub: s not decoded");
		if (branch.getFlowOverride() != FlowOverride.CALL_RETURN)
			throw new AssertionError("tail-jump-stub: s's branch is " + branch.getFlowType() + " with override " +
				branch.getFlowOverride() + ", not a call that returns");
		println("C6000_TAIL_JUMP_STUB_OK");
	}
}
