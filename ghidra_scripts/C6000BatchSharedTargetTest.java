// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/batch-shared-target.py image: b's MVKH has its reference to T = 0x02000040, an
// address outside memory that a's store references first (SymbolicPropogator.makeReference keeps a
// speculative reference outside memory only where one already goes). Run as preScript with
// "prepare", then as postScript.
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;

public class C6000BatchSharedTargetTest extends GhidraScript {
	private static final long A = 0x1000L, B = 0x1020L, H = 0x1040L, T = 0x02000040L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (long at : new long[] { A, B, H }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			declare(createFunction(toAddr(A), "a"), false);
			declare(createFunction(toAddr(B), "b"), false);
			declare(createFunction(toAddr(H), "h"), true);
			return;
		}
		boolean a = false, b = false;
		for (var ref : currentProgram.getReferenceManager().getReferencesTo(toAddr(T))) {
			long from = ref.getFromAddress().getOffset();
			if (from >= A && from < B) a = true;
			if (from >= B && from < H) b = true;
			println("C6000_BATCH_SHARED_TARGET_REF " + ref.getFromAddress() + " " + ref.getReferenceType());
		}
		if (!a) throw new AssertionError("batch-shared-target: a's store has no reference to " + toAddr(T));
		if (!b) throw new AssertionError("batch-shared-target: b's argument has no reference to " + toAddr(T) +
			", though a's store references it and a is walked first");
		println("C6000_BATCH_SHARED_TARGET_OK");
	}

	/** void(void), or void(undefined4 in A4). */
	private void declare(Function f, boolean param) throws Exception {
		List<Variable> params = new ArrayList<>();
		if (param)
			params.add(new ParameterImpl(null, Undefined4DataType.dataType, new VariableStorage(currentProgram, currentProgram.getRegister("A4")), currentProgram));
		f.updateFunction(null, new ReturnParameterImpl(VoidDataType.dataType, currentProgram), params,
			FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
	}
}
