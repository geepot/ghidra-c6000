// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-look-back.py image, once its branches are latched, C6000 Jump Tables finds the four cases (1400 to
// 140c) of data, base and header again, and none for the control held, whose label the test names in a data reference: as
// where a dispatch is reached only after the branches before it were lifted. Run as preScript with "prepare", then as postScript.

import c6000.C6000JumpTableAnalyzer;
import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchLookBackTest extends GhidraScript {
	private static final String[] NAMES = { "data", "base", "header", "held" };
	private static final long[] ENTRIES = { 0x1000L, 0x1240L, 0x1440L, 0x1140L };
	private static final long[] DISPATCHES = { 0x1138L, 0x1354L, 0x1534L, 0x1238L };
	/** Each routine's latched branch and the label it goes to. */
	private static final long[][] LATCHED = { { 0x1020L, 0x1100L }, { 0x1254L, 0x1334L }, { 0x1450L, 0x1500L }, { 0x1160L, 0x1200L } };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < NAMES.length; i++) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(ENTRIES[i]));
				disassemble(toAddr(ENTRIES[i]));
				createFunction(toAddr(ENTRIES[i]), NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		var references = currentProgram.getReferenceManager();
		var entries = new AddressSet();
		for (int i = 0; i < NAMES.length; i++) {
			var branch = getInstructionAt(toAddr(LATCHED[i][0]));
			if (branch == null || branch.getFlowType().isJump()) bad.append(" " + NAMES[i] + "'s branch is not latched;");
			// What a latched branch has once it is decoded again: its operand, as data.
			references.addMemoryReference(toAddr(LATCHED[i][0]), toAddr(LATCHED[i][1]), RefType.DATA, SourceType.DEFAULT, 0);
			if (cases(DISPATCHES[i]).size() != 4) bad.append(" " + NAMES[i] + " has cases " + cases(DISPATCHES[i]) + " before;");
			for (Reference ref : references.getReferencesFrom(toAddr(DISPATCHES[i]))) references.delete(ref);
			entries.add(toAddr(ENTRIES[i]));
		}
		references.addMemoryReference(toAddr(0x1c1cL), toAddr(0x1200L), RefType.DATA, SourceType.USER_DEFINED, 0);
		new C6000JumpTableAnalyzer().added(currentProgram, entries, monitor, new ghidra.app.util.importer.MessageLog());
		for (int i = 0; i < NAMES.length; i++) {
			var want = NAMES[i].equals("held") ? java.util.List.of() : java.util.List.of(0x1400L, 0x1404L, 0x1408L, 0x140cL);
			if (!cases(DISPATCHES[i]).equals(want)) bad.append(" " + NAMES[i] + " has cases " + cases(DISPATCHES[i]) + ";");
		}
		if (bad.length() > 0) throw new AssertionError("latch-look-back:" + bad);
		println("C6000_LATCH_LOOK_BACK_OK");
	}

	/** The computed jump targets of the dispatch at {@code at}, in order. */
	private java.util.List<Long> cases(long at) {
		var cases = new java.util.TreeSet<Long>();
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if (ref.getReferenceType() == RefType.COMPUTED_JUMP) cases.add(ref.getToAddress().getOffset());
		return new java.util.ArrayList<>(cases);
	}
}
