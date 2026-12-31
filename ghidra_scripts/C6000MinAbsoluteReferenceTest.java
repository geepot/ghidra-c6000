// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Low halves of predicated MVK/MVKH addresses in a min-absolute-reference.py image: preScript "prepare", then postScript
// with no arguments.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000MinAbsoluteReferenceTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			var block = currentProgram.getMemory().createUninitializedBlock("data", toAddr(0x10000L), 0x10000L, false);
			block.setRead(true);
			block.setWrite(true);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(0x1000L));
			createFunction(toAddr(0x1000L), "f");
			return;
		}
		// Known-good: the completed addresses, in the block.
		expect(0x1018L, 0x10100L, true);
		expect(0x101cL, 0x1f100L, true);
		// Known-bad: the MVK alone, below the lowest block and near the top of the space.
		expect(0x1018L, 0x100L, false);
		expect(0x101cL, 0xfffff100L, false);
		println("C6000_MIN_ABSOLUTE_REFERENCE_OK checks=4");
	}

	private void expect(long at, long to, boolean kept) {
		if (getInstructionAt(toAddr(at)) == null) throw new AssertionError("no instruction at " + toAddr(at));
		boolean has = false;
		var all = new StringBuilder();
		for (var r : getReferencesFrom(toAddr(at))) { has |= r.getToAddress().getOffset() == to; all.append(' ').append(r.getToAddress()); }
		if (has != kept) throw new AssertionError(getInstructionAt(toAddr(at)) + " at " + toAddr(at) + (kept ? " lacks" : " has") +
			" a reference to " + Long.toHexString(to) + "; references:" + all);
	}
}
