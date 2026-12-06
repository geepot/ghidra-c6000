// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/abi-stack-ilc.py image: the callee's eleventh argument, at SP+4, is a
// stack parameter, and every calling convention keeps ILC and RILC across a call. Run as
// preScript with "prepare", then as postScript.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.List;

public class C6000AbiStackIlcTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			disassemble(toAddr(0x1000L));
			createFunction(toAddr(0x1000L), "f");
			return;
		}
		StringBuilder bad = new StringBuilder();
		for (PrototypeModel model : currentProgram.getCompilerSpec().getCallingConventions()) {
			List<String> kept = new ArrayList<>();
			for (Varnode v : model.getUnaffectedList()) {
				if (v.isRegister()) kept.add(currentProgram.getRegister(v).getName());
			}
			if (!kept.contains("ILC") || !kept.contains("RILC")) {
				bad.append(" ").append(model.getName()).append(" does not keep ILC and RILC;");
			}
		}
		Function f = getFunctionAt(toAddr(0x1000L));
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			if (f == null) bad.append(" no function at 1000;");
			else {
				DecompileResults r = decompiler.decompileFunction(f, 30, monitor);
				if (!r.decompileCompleted()) throw new AssertionError(r.getErrorMessage());
				HighFunction high = r.getHighFunction();
				List<String> inputs = new ArrayList<>();
				for (int i = 0; i < high.getLocalSymbolMap().getNumParams(); i++) {
					VariableStorage storage = high.getLocalSymbolMap().getParamSymbol(i).getStorage();
					inputs.add(storage.toString());
				}
				String c = r.getDecompiledFunction().getC();
				if (inputs.size() != 11 || !inputs.get(10).equals("Stack[0x4]:4") || c.contains("in_stack")) {
					bad.append(" inputs ").append(inputs).append(":\n").append(c);
				}
			}
		}
		finally {
			decompiler.dispose();
		}
		if (bad.length() > 0) throw new AssertionError("abi-stack-ilc:" + bad);
		println("C6000_ABI_STACK_ILC_OK");
	}
}
