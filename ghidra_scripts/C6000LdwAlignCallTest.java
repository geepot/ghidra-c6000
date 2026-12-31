// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/ldw-align-call.py image: the LDW through a call's result is an ordinary load,
// and the LDWs whose base may still be -1, one of them through a register copy, are masked to a word address (the c_branch_terminal field,
// LDW_ALIGN in C6000PacketStagingAnalyzer). Run as postScript after auto-analysis.
import ghidra.app.script.GhidraScript;

public class C6000LdwAlignCallTest extends GhidraScript {
	private static final long AFTER_CALL = 0x100cL, ARGS_MAIN = 0x1020L, COPIED = 0x1058L;

	@Override
	protected void run() throws Exception {
		if (getFunctionAt(toAddr(0x1000)) == null) throw new AssertionError("ldw-align-call: no function f at 0x1000");
		long after = masked(AFTER_CALL), top = masked(ARGS_MAIN);
		println("C6000_LDW_ALIGN_CALL after-call=" + after + " args-main=" + top);
		if (top != 1) throw new AssertionError("ldw-align-call: the LDW at " + toAddr(ARGS_MAIN) + ", whose base may be -1, is not masked");
		if (after != 0) throw new AssertionError("ldw-align-call: the LDW at " + toAddr(AFTER_CALL) + " reads through g's result but is masked");
		if (masked(COPIED) != 1) throw new AssertionError("ldw-align-call: the LDW at " + toAddr(COPIED) + ", whose base is a copy of -1, is not masked");
		var decompiler = new ghidra.app.decompiler.DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (var function : currentProgram.getFunctionManager().getFunctions(true)) {
				var result = decompiler.decompileFunction(function, 30, monitor);
				if (!result.decompileCompleted()) throw new AssertionError("ldw-align-call: " + function + ": " + result.getErrorMessage());
			}
		}
		finally {
			decompiler.dispose();
		}
		println("C6000_LDW_ALIGN_CALL_OK");
	}

	private long masked(long at) {
		var insn = getInstructionAt(toAddr(at));
		if (insn == null || !insn.getMnemonicString().contains("LDW."))
			throw new AssertionError("ldw-align-call: no LDW at " + toAddr(at) + ": " + insn);
		var value = currentProgram.getProgramContext().getValue(currentProgram.getRegister("c_branch_terminal"), insn.getMinAddress(), false);
		return value == null ? 0 : value.longValue();
	}
}
