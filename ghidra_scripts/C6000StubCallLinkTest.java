// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/stub-call-link.py image: c calls its stub behind 1020; e does not call its own behind 10a0.
// Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000StubCallLinkTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x1053L }, { 0x1080L, 0x10d7L }, { 0x1100L, 0x110fL }, { 0x1120L, 0x1127L }, { 0x1128L, 0x1137L } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			return;
		}
		flows(0x1020L, 0x1044L, true);
		flows(0x1028L, 0x1120L, true);
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(0x10a0L)))
			if (ref.getReferenceType().isCall()) bad.append(" 10a0 calls " + ref.getToAddress() + ";");
		if (bad.length() > 0) throw new AssertionError("stub-call-link:" + bad);
		println("C6000_STUB_CALL_LINK_OK");
	}

	/** The instruction at {@code at} has a flow to {@code to}, a call or a jump. */
	private void flows(long at, long to, boolean call) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if ((call ? ref.getReferenceType().isCall() : ref.getReferenceType().isJump()) && ref.getToAddress().equals(toAddr(to))) return;
		bad.append(" no " + (call ? "call of " : "jump to ") + Long.toHexString(to) + " behind " + Long.toHexString(at) + ";");
	}
}
