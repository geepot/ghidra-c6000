// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/return-window-entry.py image: reg's return (BNOP B3,0 || LDDW, then LDW, NOP 1
// and NOP 3) has its five delay slots end exactly where cb begins (SPRUFE8B 3.4). cb is an external
// entry point that reg only passes on as a pointer. reg's body should hold the whole return window and
// none of cb, and cb should be a function of its own. Run as preScript with "prepare", then as
// postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000ReturnWindowEntryTest extends GhidraScript {
	private static final long REG = 0x1000L, CB = 0x1030L;
	/** The return's window: the LDDW in the BNOP's packet, LDW, NOP 1, NOP 3. */
	private static final long[] WINDOW = { 0x1026L, 0x1028L, 0x102aL, 0x102cL };
	/** cb's first packet: its pushes. */
	private static final long[] PROLOGUE = { 0x1030L, 0x1032L };

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(REG));
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(CB));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(REG));
			createFunction(toAddr(REG), "reg");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function reg = getFunctionAt(toAddr(REG)), cb = getFunctionAt(toAddr(CB));
		if (reg == null) throw new AssertionError("return-window-entry: reg missing");
		for (long at : WINDOW)
			if (!reg.getBody().contains(toAddr(at))) bad.append(" reg's body lacks its return's window at ").append(toAddr(at)).append(';');
		for (long at : PROLOGUE)
			if (reg.getBody().contains(toAddr(at))) bad.append(" reg's body holds cb's prologue at ").append(toAddr(at)).append(';');
		if (cb == null) bad.append(" no function at cb ").append(toAddr(CB)).append(" (in ")
			.append(getFunctionContaining(toAddr(CB)) == null ? "no function" : getFunctionContaining(toAddr(CB)).getName()).append(");");
		if (bad.length() > 0) throw new AssertionError("return-window-entry:" + bad + " reg's body " + reg.getBody());
		println("C6000_RETURN_WINDOW_ENTRY_OK");
	}
}
