// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/return-landing.py image: A's unconditional return has a NOP 5 as its delay
// slots that another jump lands on, and that jump's path has its own return in flight, so the NOP 5
// ends A on every path and N, the code after it, is not part of A.
// In a return-landing-body.py image (args "body"), A is created before analysis with a body that
// runs on into N, and must lose N, and decompile, once L ends it.
// In a return-landing-switch.py image (args "switch"), the same, with N a switch whose table is
// stored as A's (as a switch recovered while that body stood): A must still decompile.
// In a return-landing-owned.py image (args "owned"), main calls N too: N must hold the switch.
// In a return-landing-narrow.py image (args "narrow"), A's flow also reaches S, code of the function
// M before A: A is created with a body without S, and must not gain it when it loses N. (Earlier
// analysis decides U and what M keeps; a refit to the whole reach would take S as well.)
// Run as preScript with "prepare" [body|switch|owned|narrow], then as postScript with the same mode.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000ReturnLandingTest extends GhidraScript {
	private static final long MAIN = 0x1000L;
	private long A = 0x1020L, L = 0x1050L, N = 0x1054L;
	/** In the narrow image: M, a function before A; f, after N; S, M's code after A. */
	private static final long M = 0x1018L, F = 0x1084L, U = 0x1088L, S = 0x1090L;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		boolean owned = args.length > 0 && args[args.length - 1].equals("owned");
		boolean stored = owned || args.length > 0 && args[args.length - 1].equals("switch");
		boolean narrow = args.length > 0 && args[args.length - 1].equals("narrow");
		boolean body = stored || narrow || args.length > 0 && args[args.length - 1].equals("body");
		if (body) { A = 0x1014L; L = 0x1044L; N = 0x1048L; }
		// main's call of M, M's start before A, and A's two jumps out.
		if (narrow) { A = 0x1028L; L = 0x1068L; N = 0x106cL; }
		// main's second CALLP moves everything after it by one word.
		long shift = owned ? 4 : 0;
		if (owned) { A += shift; L += shift; N += shift; }
		if (args.length > 0 && args[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(MAIN));
			disassemble(toAddr(MAIN));
			createFunction(toAddr(MAIN), "main");
			if (narrow) {
				// Unanalyzed, main's CALLPs are not calls yet and its body runs on through M and A: main
				// and M get the bodies their code has, M's in two parts. Then A, with the body its flow
				// reaches through N, less U and S, as an earlier analysis may leave it.
				getFunctionAt(toAddr(MAIN)).setBody(new ghidra.program.model.address.AddressSet(toAddr(MAIN), toAddr(M - 1)));
				disassemble(toAddr(A));
				disassemble(toAddr(M));
				createFunction(toAddr(M), "M");
				var mBody = new ghidra.program.model.address.AddressSet(toAddr(M), toAddr(A - 1));
				mBody.add(toAddr(S), toAddr(S + 0xf));
				getFunctionAt(toAddr(M)).setBody(mBody);
				currentProgram.getFunctionManager().createFunction("A", toAddr(A),
					new ghidra.program.model.address.AddressSet(toAddr(A), toAddr(F - 1)), ghidra.program.model.symbol.SourceType.USER_DEFINED);
			}
			else if (body) {
				disassemble(toAddr(A));
				createFunction(toAddr(A), "A");
			}
			if (stored) {
				// N's indirect branch and its two cases, stored with A as the jump-table analyzer stores one.
				var cases = new java.util.ArrayList<ghidra.program.model.address.Address>(java.util.List.of(toAddr(0x1064L + shift), toAddr(0x106cL + shift)));
				new ghidra.program.model.pcode.JumpTable(toAddr(0x105cL + shift), cases, true, 0).writeOverride(getFunctionAt(toAddr(A)));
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
		if (narrow && a != null && a.getBody().contains(toAddr(S))) bad.append(" A's body ").append(a.getBody()).append(" took in S, M's code;");
		// U is reached only by A's delayed [!A1] B U, whose flow Ghidra's FollowFlow does not see: a
		// refit to FollowFlow's reach would cut it, the plugin's own reach keeps it.
		if (narrow && a != null && !a.getBody().contains(toAddr(U))) bad.append(" A's body ").append(a.getBody()).append(" lost U, A's own code;");
		if (owned) {
			// The indirect branch is N's now, and so is its stored switch.
			Function n = getFunctionAt(toAddr(N));
			if (n == null) bad.append(" no function at N;");
			else {
				var decompiler = new ghidra.app.decompiler.DecompInterface();
				decompiler.openProgram(currentProgram);
				var result = decompiler.decompileFunction(n, 30, monitor);
				String c = result.decompileCompleted() ? result.getDecompiledFunction().getC() : "";
				if (!c.contains("switch")) bad.append(" N's C has no switch: ").append(result.decompileCompleted() ? "\n" + c : result.getErrorMessage()).append(';');
				decompiler.dispose();
			}
		}
		// The [!B1] return's landing in address order (before the unconditional B B3) is reached only on
		// the call path, where that return was not issued: it lands nothing, so A's C tests B1 once.
		if (!body && a != null) {
			var decompiler = new ghidra.app.decompiler.DecompInterface();
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(a, 30, monitor);
			String c = result.decompileCompleted() ? result.getDecompiledFunction().getC() : "";
			if (c.contains("param_1 == 0")) bad.append(" A's C has a dead return:\n").append(c);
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
