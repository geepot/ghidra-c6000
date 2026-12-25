// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-sure-reach.py image: sure, sure2 and nest nest branches around calls. A landing is
// "sure" (its latch set on every run) only where every way to it sets it: after a call the look-back does not
// read what was written before the call's landing (sure), and a run that leaves the stretch with nothing in
// flight and falls onto a landing passes it clear (nest). Expect every instruction in its function, the two
// window ends conditional, and every call reached. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class C6000LatchSureReachTest extends GhidraScript {
	private static final long[][] FUNCTIONS = { { 0x1000L, 0x1073L }, { 0x1074L, 0x10e7L }, { 0x10e8L, 0x11a7L },
		{ 0x11a8L, 0x11b7L }, { 0x11b8L, 0x11c7L }, { 0x11c8L, 0x11d7L }, { 0x11d8L, 0x11e7L }, { 0x11e8L, 0x11f7L } };
	private static final String[] NAMES = { "sure", "sure2", "nest", "g", "h", "g1", "g2", "g3" };
	/** Window ends whose own predicate is not known: a conditional jump. */
	private static final long[] CONDITIONAL = { 0x1044L, 0x10b8L, 0x1124L };
	/** Function index, callee index: the calls each must reach. */
	private static final int[][] CALLS = { { 0, 3 }, { 0, 4 }, { 1, 3 }, { 1, 4 }, { 2, 5 }, { 2, 6 }, { 2, 7 } };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < NAMES.length; i++) {
				Address at = toAddr(FUNCTIONS[i][0]);
				currentProgram.getSymbolTable().addExternalEntryPoint(at);
				disassemble(at);
				createFunction(at, NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (int i = 0; i < 3; i++) {
			Function f = getFunctionAt(toAddr(FUNCTIONS[i][0]));
			if (f == null) { bad.append(' ').append(NAMES[i]).append(" missing;"); continue; }
			for (Instruction insn : currentProgram.getListing().getInstructions(
					new ghidra.program.model.address.AddressSet(toAddr(FUNCTIONS[i][0]), toAddr(FUNCTIONS[i][1])), true))
				if (!f.getBody().contains(insn.getMinAddress())) bad.append(' ').append(insn.getMinAddress()).append(" not in ").append(NAMES[i]).append(';');
		}
		for (long at : CONDITIONAL) {
			Instruction insn = getInstructionAt(toAddr(at));
			if (insn == null || !insn.getFlowType().isConditional() || !insn.getFlowType().isJump())
				bad.append(' ').append(toAddr(at)).append(" is ").append(insn == null ? "missing" : insn.getFlowType()).append(", not a conditional jump;");
		}
		for (int[] call : CALLS) {
			Function f = getFunctionAt(toAddr(FUNCTIONS[call[0]][0]));
			boolean found = false;
			for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(toAddr(FUNCTIONS[call[1]][0])))
				if (ref.getReferenceType().isCall() && f != null && f.getBody().contains(ref.getFromAddress())) found = true;
			if (!found) bad.append(' ').append(NAMES[call[0]]).append(" does not call ").append(NAMES[call[1]]).append(';');
		}
		if (bad.length() > 0) throw new AssertionError("latch-sure-reach:" + bad);
		println("C6000_LATCH_SURE_REACH_OK");
	}
}
