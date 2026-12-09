// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/return-landing.py image: A's unconditional return has a NOP 5 as its delay
// slots that another jump lands on, and that jump's path has its own return in flight, so the NOP 5
// ends A on every path and N, the code after it, is not part of A.
// In a return-landing-body.py image (args "body"), A is created before analysis with a body that
// runs on into N, and must lose N, and decompile, once L ends it.
// Run as preScript with "prepare" [body], then as postScript [body].

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000ReturnLandingTest extends GhidraScript {
	private static final long MAIN = 0x1000L;
	private long A = 0x1020L, L = 0x1050L, N = 0x1054L;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		boolean body = args.length > 0 && args[args.length - 1].equals("body");
		if (body) { A = 0x1014L; L = 0x1044L; N = 0x1048L; }
		if (args.length > 0 && args[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(MAIN));
			disassemble(toAddr(MAIN));
			createFunction(toAddr(MAIN), "main");
			if (body) {
				disassemble(toAddr(A));
				createFunction(toAddr(A), "A");
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function a = getFunctionAt(toAddr(A));
		if (a == null) bad.append(" no function at A;");
		else if (a.getBody().contains(toAddr(N))) bad.append(" A's body ").append(a.getBody()).append(" runs into N;");
		if (body && a != null) {
			var decompiler = new ghidra.app.decompiler.DecompInterface();
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(a, 30, monitor);
			if (!result.decompileCompleted()) bad.append(" A does not decompile: ").append(result.getErrorMessage()).append(';');
			decompiler.dispose();
		}
		Instruction last = getInstructionAt(toAddr(L));
		if (last == null) bad.append(" L not decoded;");
		else if (!last.getFlowType().isTerminal() || last.getFlowType().isConditional())
			bad.append(" L's flow is ").append(last.getFlowType()).append(", not a plain terminator;");
		if (bad.length() > 0) {
			// What the listing made of A, for the report.
			for (Instruction insn : currentProgram.getListing().getInstructions(toAddr(A), true)) {
				if (insn.getMinAddress().getOffset() >= N) break;
				bad.append("\n  ").append(insn.getMinAddress()).append(' ').append(insn).append(" | ").append(insn.getFlowType());
			}
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) bad.append("\n  F ").append(f.getName()).append(' ').append(f.getBody());
			for (var it = currentProgram.getBookmarkManager().getBookmarksIterator(); it.hasNext();) {
				var b = it.next();
				if (b.getTypeString().equals("Warning") || b.getTypeString().equals("Error")) bad.append("\n  W ").append(b.getAddress()).append(' ').append(b.getCategory()).append(": ").append(b.getComment());
			}
			throw new AssertionError("return-landing:" + bad);
		}
		println("C6000_RETURN_LANDING_OK");
	}
}
