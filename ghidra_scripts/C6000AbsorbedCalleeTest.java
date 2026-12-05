// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check a tests/fixtures/absorbed-callee.py image: code that saves B3, calls, and gets it back is a
// callee of its own, not part of the function that branches to it with a link.
// Run as preScript with "prepare CASES.json", then as postScript with CASES.json.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import java.nio.file.*;

public class C6000AbsorbedCalleeTest extends GhidraScript {
	private static final class Case {
		String name;
		long entry, callee, h;
		boolean call;
	}

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		boolean prepare = args.length == 2 && args[0].equals("prepare");
		if (!prepare && args.length != 1) throw new IllegalArgumentException("Expected [prepare] CASES.json");
		var cases = new com.google.gson.Gson().fromJson(Files.readString(Paths.get(args[args.length - 1])), Case[].class);
		if (prepare) {
			C6000PacketContext.prime(currentProgram, monitor);
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(cases[0].entry));
			for (var item : cases) {
				for (long at : new long[] { item.entry, item.h }) {
					disassemble(toAddr(at));
					createFunction(toAddr(at), at == item.entry ? item.name : item.name + "_h");
				}
			}
			return;
		}
		StringBuilder failures = new StringBuilder();
		for (var item : cases) {
			var f = getFunctionAt(toAddr(item.entry));
			if (f == null) { failures.append(item.name + ": no function\n"); continue; }
			var callee = getFunctionAt(toAddr(item.callee));
			boolean inside = f.getBody().contains(toAddr(item.callee));
			var decompiler = new ghidra.app.decompiler.DecompInterface();
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(f, 60, monitor);
			String c = result.decompileCompleted() ? result.getDecompiledFunction().getC() : String.valueOf(result.getErrorMessage());
			decompiler.dispose();
			println(item.name + " body=" + f.getBody() + " callee=" + callee + " C:\n" + c);
			if (item.call) {
				if (callee == null) failures.append(item.name + ": no function at " + toAddr(item.callee) + "\n");
				else if (!c.contains(callee.getName() + "(")) failures.append(item.name + ": C does not call " + callee.getName() + "\n");
				if (inside) failures.append(item.name + ": " + toAddr(item.callee) + " is inside " + f.getName() + "\n");
			}
			else if (callee != null || !inside) failures.append(item.name + ": the jump to " + toAddr(item.callee) + " is no longer kept in " + f.getName() + "\n");
		}
		if (failures.length() > 0) throw new AssertionError(failures.toString());
		println("C6000_ABSORBED_CALLEE_OK cases=" + cases.length);
	}
}
