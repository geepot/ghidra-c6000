// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/code-pointer-header.py image: cb (800010a0), whose address f joins in one execute packet across a
// fetch packet's header, is a function; cn (800010c0), whose halves have a call between them, is not. In
// code-pointer-slots.py ("prepare slots", then "slots"), the same for 80001080, whose halves f joins around a jump, and
// 800010a0. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;

public class C6000CodePointerHeaderTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		boolean slots = java.util.Arrays.asList(getScriptArgs()).contains("slots");
		long cb = slots ? 0x80001080L : 0x800010a0L, cn = slots ? 0x800010a0L : 0x800010c0L;
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Every constant reference analyzer: the join under test must not depend on it.
			for (String name : getCurrentAnalysisOptionsAndValues(currentProgram).keySet())
				if (name.endsWith("Constant Reference Analyzer")) setAnalysisOption(currentProgram, name, "false");
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : slots ? new long[] { 0x80001000L, 0x80001040L } : new long[] { 0x80001000L, 0x80001040L, 0x80001080L }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		if (getFunctionAt(toAddr(cb)) == null) bad.append(" no function at cb (" + Long.toHexString(cb) + "), whose address f puts together;");
		if (getFunctionAt(toAddr(cn)) != null) bad.append(" a function at cn (" + Long.toHexString(cn) + "), whose low half may have changed;");
		if (bad.length() > 0) throw new AssertionError("code-pointer-" + (slots ? "slots:" : "header:") + bad);
		println("C6000_CODE_POINTER_HEADER_OK");
	}
}
