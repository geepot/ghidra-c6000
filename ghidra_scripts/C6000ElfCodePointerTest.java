// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check that a callback whose address halves are joined around a write of the pair's other register is
// a function, in an auto-analysed tests/fixtures/elf-code-pointer.py ELF.

import ghidra.app.script.GhidraScript;

public class C6000ElfCodePointerTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var cb = toAddr(0x80001040L);
		if (getFunctionAt(cb) == null)
			throw new AssertionError("no function at " + cb + ": " + getFunctionContaining(cb) + ", code " + getInstructionAt(cb));
		println("C6000_ELF_CODE_POINTER_OK");
	}
}
