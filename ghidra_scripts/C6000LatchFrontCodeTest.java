// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latch-front-code.py image: the calls of h in front and clear land behind 105c and 119c; that in runs lands behind
// 10fc, or its nest has a C6000 Nested Delay Window warning. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000LatchFrontCodeTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x109fL }, { 0x10a0L, 0x113fL }, { 0x1140L, 0x11dfL }, { 0x11e0L, 0x11e7L }, { 0x11e8L, 0x11efL } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		flows(0x1044L, 0x1058L, false);
		flows(0x105cL, 0x11e0L, true);
		flows(0x1184L, 0x1198L, false);
		flows(0x119cL, 0x11e0L, true);
		boolean warned = false;
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator(toAddr(0x10d0L), true); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getAddress().getOffset() >= 0x1100L) break;
			warned |= mark.getCategory().equals("C6000 Nested Delay Window");
		}
		if (!warned) flows(0x10fcL, 0x11e0L, true);
		if (bad.length() > 0) throw new AssertionError("latch-front-code:" + bad);
		println("C6000_LATCH_FRONT_CODE_OK");
	}

	/** The instruction at {@code at} has a flow to {@code to}, a call or a jump. */
	private void flows(long at, long to, boolean call) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if ((call ? ref.getReferenceType().isCall() : ref.getReferenceType().isJump()) && ref.getToAddress().equals(toAddr(to))) return;
		bad.append(" no " + (call ? "call of " : "jump to ") + Long.toHexString(to) + " behind " + Long.toHexString(at) + ";");
	}
}
