// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/control-writes.py image: six functions whose only effect is a control-register
// write (DINT, RINT, MVC to CSR, IER, ICR) that nothing reads before the return. Each function's C
// should keep the write (ICR's as an IFR write), and key should return the old CSR. Run as preScript
// with "prepare", then as postScript.

import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class C6000ControlWritesTest extends GhidraScript {
	private static final String[] NAMES = { "off", "on", "key", "restore", "mask", "ack" };
	private static final String[] WRITES = { "CSR", "CSR", "CSR", "CSR", "IER", "IFR" };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (int i = 0; i < NAMES.length; i++) {
				long at = 0x1000L + 0x20L * i;
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
				createFunction(toAddr(at), NAMES[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			for (int i = 0; i < NAMES.length; i++) {
				Function f = getFunctionAt(toAddr(0x1000L + 0x20L * i));
				if (f == null) { bad.append(" ").append(NAMES[i]).append(" missing;"); continue; }
				DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
				if (!result.decompileCompleted()) { bad.append(" ").append(NAMES[i]).append(" decompile failed;"); continue; }
				String c = result.getDecompiledFunction().getC();
				if (!Pattern.compile("(^|\\W)(in_)?" + WRITES[i] + "\\s*=[^=]", Pattern.MULTILINE).matcher(c).find())
					bad.append(" ").append(NAMES[i]).append(" drops its ").append(WRITES[i]).append(" write:\n").append(c);
				if (NAMES[i].equals("key") && !Pattern.compile("return\\s+\\S[^;]*;").matcher(c).find())
					bad.append(" key returns no value:\n").append(c);
			}
		} finally {
			decompiler.dispose();
		}
		if (bad.length() > 0) throw new AssertionError("control-writes:" + bad);
		println("C6000_CONTROL_WRITES_OK");
	}
}
