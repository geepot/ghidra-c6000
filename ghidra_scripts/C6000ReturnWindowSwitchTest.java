// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/return-window-switch.py image: reg's case 0, reached only through its register
// dispatch, returns with BNOP B3,0 || LDDW, then LDW, NOP 1 and NOP 3 (land), whose five delay slots
// end exactly where cb begins (SPRUFE8B 3.4). Case 1 branches to land and issues its own return so
// that it lands as land's NOP 3 ends: a jump that only idles until a return in its window lands. cb
// is an external entry point whose address is only a word of data, and no function is made there
// before analysis. The dispatch should reach both cases, reg's body should hold case 0's whole return
// window, land included, and none of cb, and cb should be a function of its own. Run as preScript
// with "prepare", then as postScript. With "hole" (tests/fixtures/return-window-hole.py), the same
// shape behind a predicated BNOP with a load in parallel and a call on its not-taken path, in compact
// fetch packets; everything from the dispatch on is 0x20 later.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.util.Set;
import java.util.TreeSet;

public class C6000ReturnWindowSwitchTest extends GhidraScript {
	private static final long REG = 0x1000L;
	private long dispatch = 0x102cL, land = 0x108cL, cb = 0x1090L;
	private long[] cases = { 0x1044L, 0x1080L };
	/** Case 0's return window: the LDDW in the BNOP's packet, LDW, NOP 1, NOP 3. */
	private long[] window = { 0x1086L, 0x1088L, 0x108aL, 0x108cL };
	/** cb's first packet: its pushes. */
	private long[] prologue = { 0x1090L, 0x1092L };

	@Override
	protected void run() throws Exception {
		var args = java.util.Arrays.asList(getScriptArgs());
		if (args.contains("hole")) {
			dispatch = 0x1060L; land = 0x10acL; cb = 0x10b0L;
			cases = new long[] { 0x1078L, 0x10a0L };
			window = new long[] { 0x10a6L, 0x10a8L, 0x10aaL, 0x10acL };
			prologue = new long[] { 0x10b0L, 0x10b2L };
		}
		if (args.contains("prepare")) {
			// Only the plugin's tables.
			setAnalysisOption(currentProgram, "Decompiler Switch Analysis", "false");
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(REG));
			if (System.getenv("RWS_NOENTRY") == null) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(cb));
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(REG));
			createFunction(toAddr(REG), "reg");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function reg = getFunctionAt(toAddr(REG)), callback = getFunctionAt(toAddr(cb));
		if (reg == null) throw new AssertionError("return-window-switch: reg missing");
		Set<Address> table = new TreeSet<>(), reached = new TreeSet<>();
		for (long at : cases) table.add(toAddr(at));
		for (Reference r : getReferencesFrom(toAddr(dispatch))) if (r.getReferenceType().isComputed()) reached.add(r.getToAddress());
		if (!reached.containsAll(table)) bad.append(" dispatch reaches ").append(reached).append(", table holds ").append(table).append(';');
		for (long at : window)
			if (!reg.getBody().contains(toAddr(at))) bad.append(" reg's body lacks case 0's return window at ").append(toAddr(at)).append(';');
		for (long at : prologue)
			if (reg.getBody().contains(toAddr(at))) bad.append(" reg's body holds cb's prologue at ").append(toAddr(at)).append(';');
		if (callback == null) bad.append(" no function at cb ").append(toAddr(cb)).append(" (in ")
			.append(getFunctionContaining(toAddr(cb)) == null ? "no function" : getFunctionContaining(toAddr(cb)).getName()).append(");");
		if (bad.length() > 0) throw new AssertionError("return-window-switch:" + bad + " reg's body " + reg.getBody());
		println("C6000_RETURN_WINDOW_SWITCH_OK");
	}
}
