// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check that a callback whose address halves are joined around a write of the pair's other register is
// a function, in an auto-analysed tests/fixtures/elf-code-pointer.py ELF; with an address (hex), the callback
// there, as in tests/fixtures/elf-code-pointer-callp.py.

import ghidra.app.script.GhidraScript;

public class C6000ElfCodePointerTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		// Before analysis: Ghidra's constant propagation off, as it is where it stops short in a large function,
		// so that only the join can name the callback.
		if (args.length > 0 && args[0].equals("prepare")) {
			setAnalysisOption(currentProgram, "C6000 Constant Reference Analyzer", "false");
			return;
		}
		var cb = toAddr(args.length > 0 ? Long.parseLong(args[0], 16) : 0x80001040L);
		if (getFunctionAt(cb) == null)
			throw new AssertionError("no function at " + cb + ": " + getFunctionContaining(cb) + ", code " + getInstructionAt(cb));
		println("C6000_ELF_CODE_POINTER_OK");
	}
}
