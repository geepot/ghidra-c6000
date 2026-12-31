// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check an auto-analysed tests/fixtures/coff-exec.py TI COFF imported without a language.

import java.util.ArrayList;
import java.util.List;

import c6000.C6000CallAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

public class C6000CoffExecTest extends GhidraScript {
	private final List<String> failures = new ArrayList<>();

	@Override
	protected void run() throws Exception {
		// The file's own byte-order flag, at offset 18, is the expected answer.
		byte[] flags = new byte[2];
		MemoryBlock header = null;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (block.isOverlay()) header = block;
		}
		if (header == null) throw new AssertionError("no file header overlay block");
		header.getBytes(header.getStart().add(18), flags);
		String expected = "C6000:" + (flags[0] == 0x02 ? "BE" : "LE") + ":32:default";
		check("language", expected, currentProgram.getLanguageID().getIdAsString());

		// Any other id lets Ghidra's GCC exception analyzer run on TI .debug_frame sections.
		check("compiler", "ticoff", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());

		check("text block", ".text", String.valueOf(blockName(0x80000000L)));
		function(0x80000000L, "_c_int00");
		function(0x80000020L, "_add");
		check("function at etext", "null", String.valueOf(getFunctionAt(toAddr(0x8000002cL))));
		Instruction call = getInstructionAt(toAddr(0x80000000L));
		check("call flow", "true", String.valueOf(call != null && call.getFlowType().isCall()));

		// Throws if the header's 64-bit space overflows the look-back range.
		new C6000CallAnalyzer().added(currentProgram, currentProgram.getMemory(), monitor, new MessageLog());

		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_COFF_EXEC_OK");
	}

	private String blockName(long at) {
		MemoryBlock block = getMemoryBlock(toAddr(at));
		return block == null ? null : block.getName();
	}

	private void function(long at, String name) {
		Function f = getFunctionAt(toAddr(at));
		check("function at " + toAddr(at), name, f == null ? "none" : f.getName());
	}

	private void check(String what, String expected, String actual) {
		if (!expected.equals(actual)) failures.add(what + ": expected " + expected + ", got " + actual);
	}
}
