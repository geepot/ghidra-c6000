// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/native-nested-window.py image: f issues a lone B x whose five delay slots cross its
// fetch packet's header into the next packet, with a nested branch in the third slot. A user's flow
// override on B x stands, so C6000 Nested Branch Lifting drops its plan for the nest and the branches stay
// native. The window's code is reached only as those delay slots, so each slot should still be decoded
// and in f's body. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000NativeNestedWindowTest extends GhidraScript {
	private static final long F = 0x1000L;
	/** The window's five slots: two before the header, three after it. */
	private static final long[] SLOTS = { 0x1014L, 0x1018L, 0x1020L, 0x1024L, 0x1028L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(F));
			createFunction(toAddr(F), "f");
			// SCRATCH: a user's override on the outer branch, so the nest's plan is dropped.
			currentProgram.getReferenceManager().addMemoryReference(toAddr(0x1012L), toAddr(0x1030L),
				ghidra.program.model.symbol.RefType.JUMP_OVERRIDE_UNCONDITIONAL, ghidra.program.model.symbol.SourceType.USER_DEFINED, ghidra.program.model.symbol.Reference.MNEMONIC);
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("native-nested-window: f missing");
		StringBuilder bad = new StringBuilder();
		for (long at : SLOTS) {
			Instruction slot = getInstructionAt(toAddr(at));
			if (slot == null) bad.append(" no instruction at ").append(toAddr(at)).append(';');
			else if (!f.getBody().contains(toAddr(at))) bad.append(' ').append(toAddr(at)).append(" not in f;");
		}
		if (bad.length() > 0) throw new AssertionError("native-nested-window: window slots lost:" + bad + " f's body " + f.getBody());
		println("C6000_NATIVE_NESTED_WINDOW_OK");
	}
}
