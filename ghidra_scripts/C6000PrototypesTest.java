// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/prototypes.py image, after analysis (C6000 Prototypes): add takes A4 and B4 and returns A4, sink takes
// A4 and returns nothing, wide takes A4 and returns A5:A4; named keeps the signature the test gave it and jumps has none.
// Run as preScript with "prepare", then as postScript.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;

public class C6000PrototypesTest extends GhidraScript {
	private static final String[] NAMES = { "add", "sink", "wide", "named", "jumps", "u" };
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (int i = 0; i < NAMES.length; i++) {
				var at = toAddr(0x1000L + 0x20L * i);
				currentProgram.getSymbolTable().addExternalEntryPoint(at);
				disassemble(at);
				createFunction(at, NAMES[i]);
			}
			function(3).updateFunction(null, new ReturnParameterImpl(IntegerDataType.dataType, currentProgram),
				FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED,
				new ParameterImpl("only", IntegerDataType.dataType, currentProgram));
			return;
		}
		want(0, "A4 B4", "A4");
		want(1, "A4", "");
		want(2, "A4", "A5 A4");
		want(3, "A4", "A4");
		if (function(3).getSignatureSource() != SourceType.USER_DEFINED || !function(3).getParameter(0).getName().equals("only"))
			bad.append(" named's own signature is gone: ").append(function(3).getSignature().getPrototypeString()).append(';');
		if (function(4).getSignatureSource() != SourceType.DEFAULT)
			bad.append(" jumps has a signature: ").append(function(4).getSignature().getPrototypeString()).append(';');
		if (bad.length() > 0) throw new AssertionError("prototypes:" + bad);
		println("C6000_PROTOTYPES_OK");
	}

	/** Function {@code i} takes {@code params}, one register each, and returns in {@code ret}, high half first; "" for nothing. */
	private void want(int i, String params, String ret) {
		Function f = function(i);
		StringBuilder got = new StringBuilder();
		for (Parameter p : f.getParameters()) got.append(got.length() > 0 ? " " : "").append(p.getRegister() == null ? p.getVariableStorage().toString() : p.getRegister().getName());
		var storage = f.getReturn().getVariableStorage();
		StringBuilder back = new StringBuilder();
		if (f.getReturn().getLength() >= 4 && storage != null && storage.getRegisters() != null)
			for (var r : storage.getRegisters()) back.append(back.length() > 0 ? " " : "").append(r.getName().replace("_", " "));
		if (!got.toString().equals(params) || !back.toString().equals(ret))
			bad.append(' ').append(NAMES[i]).append(" takes [").append(got).append("] and returns [").append(back).append("], not [").append(params).append("] and [").append(ret).append("];");
	}

	private Function function(int i) {
		Function f = getFunctionAt(toAddr(0x1000L + 0x20L * i));
		if (f == null) throw new AssertionError("prototypes: " + NAMES[i] + " missing");
		return f;
	}
}
