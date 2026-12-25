// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/code-pointer-stray.py image: cb (80001060), whose address f passes on, is a function though n, code
// no function owns, has a write reference to it; w (800010a0), which the function m writes, is not. Run as preScript
// with "prepare", which makes n's reference, then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class C6000CodePointerStrayTest extends GhidraScript {
	private static final long F = 0x80001000L, N = 0x80001020L, G = 0x80001040L, CB = 0x80001060L, M = 0x80001080L, D = 0x800010a0L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, N, G, CB, M, D }) disassemble(toAddr(at));
			for (long at : new long[] { F, G, M }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				createFunction(toAddr(at), "f_" + Long.toHexString(at));
			}
			currentProgram.getReferenceManager().addMemoryReference(toAddr(N + 4), toAddr(CB), RefType.WRITE, SourceType.ANALYSIS, 1);
			return;
		}
		StringBuilder bad = new StringBuilder();
		boolean stray = false, real = false;
		for (var ref : getReferencesTo(toAddr(CB))) stray |= ref.getReferenceType().isWrite();
		for (var ref : getReferencesTo(toAddr(D))) real |= ref.getReferenceType().isWrite();
		if (!stray || !real) bad.append(" the write references the case is about are gone (cb " + stray + ", w " + real + ");");
		if (getFunctionContaining(toAddr(N)) != null) bad.append(" n belongs to a function;");
		if (getFunctionAt(toAddr(CB)) == null) bad.append(" no function at cb, whose address f passes to g;");
		if (getFunctionAt(toAddr(D)) != null) bad.append(" a function at w, which m writes;");
		if (bad.length() > 0) throw new AssertionError("code-pointer-stray:" + bad);
		println("C6000_CODE_POINTER_STRAY_OK");
	}
}
