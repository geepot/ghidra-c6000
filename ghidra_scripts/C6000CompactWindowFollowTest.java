// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In an auto-analysed tests/fixtures/compact-window-follow.py image: the instruction after a
// conditional compact branch's window (one 32-bit slot) is decoded, is its fall-through and lies in
// the function.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000CompactWindowFollowTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Instruction branch = getInstructionAt(toAddr(0x1002L));
		Instruction slot = getInstructionAt(toAddr(0x1004L));
		Instruction next = getInstructionAt(toAddr(0x1008L));
		if (branch == null || !branch.toString().contains("BNOP") || slot == null || slot.getLength() != 4)
			throw new AssertionError("fixture shape changed: " + branch + " / " + slot);
		StringBuilder bad = new StringBuilder();
		if (next == null || !next.toString().startsWith("MV.L1 A14,A4"))
			bad.append(" 1008 is not decoded as MV.L1 A14,A4: " + next + ";");
		if (!toAddr(0x1008L).equals(branch.getFallThrough()))
			bad.append(" the branch falls through to " + branch.getFallThrough() + ", not 1008;");
		Function f = getFunctionContaining(toAddr(0x1002L));
		if (f == null || !f.getBody().contains(toAddr(0x1008L)))
			bad.append(" 1008 is not in the function's body: " + (f == null ? null : f.getBody()) + ";");
		if (bad.length() > 0) throw new AssertionError("compact-window-follow:" + bad);
		println("C6000_COMPACT_WINDOW_FOLLOW_OK");
	}
}
