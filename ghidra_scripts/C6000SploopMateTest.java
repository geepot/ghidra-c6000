// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/sploop-mate.py image: a masked write stays in the loop where the register is
// read before the write lands, and a reader behind it, in its packet or its delay slots, has the hazard warning. Run as
// preScript with "prepare", then as postScript.

import java.util.Set;
import java.util.TreeSet;

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class C6000SploopMateTest extends GhidraScript {
	/** Per function: entry, SPLOOP, the body's first packet, the last instruction of the SPKERNEL packet. */
	private static final long[][] LOOPS = { { 0x1000L, 0x1014L, 0x1018L, 0x1034L }, { 0x1048L, 0x105cL, 0x1060L, 0x107cL },
		{ 0x1090L, 0x10a4L, 0x10a8L, 0x10c4L } };
	private static final Set<Long> READERS = Set.of(0x1020L, 0x10b4L);

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long[] loop : LOOPS) {
				Address a = toAddr(loop[0]);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, loop == LOOPS[0] ? "sm" : loop == LOOPS[1] ? "sn" : "sl");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (long[] loop : LOOPS) {
			Instruction end = getInstructionAt(toAddr(loop[3]));
			boolean back = false;
			if (end != null) for (Address to : end.getFlows()) back |= to.equals(toAddr(loop[2]));
			if (!back) bad.append(" ").append(toAddr(loop[3])).append(" does not flow back to ").append(toAddr(loop[2])).append(';');
			boolean kept = false;
			for (var mark : currentProgram.getBookmarkManager().getBookmarks(toAddr(loop[1])))
				kept |= mark.getComment().contains("lifted as a loop (0 masked moved up, 1 kept)");
			if (!kept) bad.append(" the masked write does not stay in the loop at ").append(toAddr(loop[1])).append(';');
		}
		var marks = currentProgram.getBookmarkManager().getBookmarksIterator("Warning");
		Set<Long> warned = new TreeSet<>();
		while (marks.hasNext()) {
			var mark = marks.next();
			if (!mark.getCategory().equals("C6000 Same-Packet Hazard")) continue;
			if (READERS.contains(mark.getAddress().getOffset())) warned.add(mark.getAddress().getOffset());
			else bad.append(" hazard warning at ").append(mark.getAddress()).append(';');
		}
		if (!warned.equals(READERS)) bad.append(" hazard warnings at ").append(warned).append(", want ").append(new TreeSet<>(READERS)).append(';');
		if (bad.length() > 0) throw new AssertionError("sploop-mate:" + bad);
		println("C6000_SPLOOP_MATE_OK");
	}
}
