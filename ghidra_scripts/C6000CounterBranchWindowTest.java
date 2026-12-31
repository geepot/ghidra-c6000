// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Execute the ordinary listing of tests/fixtures/counter-branch-window.py. Usage: <cases.tsv>.

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;

public class C6000CounterBranchWindowTest extends C6000ParallelInputsTest {
	private static final Map<String, List<String>> C = Map.of(
		"parallel-counter", List.of("return -1 < param_1;"),
		"sum-loop", List.of("do {", "+ iVar", "while (bVar"),
		"late-load", List.of("return *param_3;"),
		"kept-guard", List.of("in_A1"),
		"kept-guard-slot", List.of("in_A1"));

	@Override
	protected void run() throws Exception {
		List<String> rows = Files.readAllLines(Path.of(getScriptArgs()[0]));
		// Windows need an owner, and nothing calls these.
		for (String row : rows) {
			Address start = toAddr(hex(row.split("\t")[1]));
			disassemble(start);
			if (getFunctionAt(start) == null) createFunction(start, null);
		}
		analyzeChanges(currentProgram);
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (String row : rows) {
				String[] f = row.split("\t");
				check(f);
				List<String> expected = C.get(f[0]);
				if (expected == null) continue;
				var function = getFunctionAt(toAddr(hex(f[1])));
				String c = decompiler.decompileFunction(function, 30, monitor).getDecompiledFunction().getC();
				for (String part : expected) {
					if (!c.contains(part)) failures.add(f[0] + " lacks " + part + " in " + c);
				}
				if (c.contains("PRIOR")) failures.add("internal register in " + c);
			}
		}
		finally {
			decompiler.dispose();
		}
		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_COUNTER_BRANCH_WINDOW_OK cases=" + rows.size());
	}
}
