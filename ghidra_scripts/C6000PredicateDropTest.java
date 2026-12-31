// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/predicate-drop.py image: "prepare" (before analysis) declares f1 and f3; after
// analysis, [A0] MVK 5,B4 at 0x1010 runs either way (c_drop), [A0] MVK 7,A4 at 0x1018 and f3's [A0]
// MVKs at 0x1044 and 0x104c keep their predicates, NOP 4 at 0x1008 carries ADDKPC alone, and f1's C
// calls h(7,5) with at most one parameter. In predicate-drop-latched.py ("prepare-latched", then
// "latched"): f's branches at 0x1010 and 0x1018 are latched, f's [A0] MVK 5,B4 at 0x100c runs either
// way and f2's at 0x104c keeps its predicate. In predicate-drop-late.py ("prepare-late", then "late"):
// g has one parameter and g2 two, f's [A0] MVK 5,B4 at 0x100c runs either way and f2's at 0x104c keeps
// its predicate. In predicate-drop-amr.py ("prepare-amr", then "amr"): f's [A0] MVK 5,B4 at 0x1008 runs
// either way, as ADDAW B6,1,B4 does not read B4, and f2's at 0x1028 keeps its predicate. In
// predicate-drop-window.py ("prepare-window", then "window"): all seven [A0] setup instructions in the
// window of pd's [A0] B (mixed widths and a header) run either way, and pd decompiles with no unreachable block.
// In predicate-drop-compact.py ("prepare-compact", then "compact"): the same, and the 16-bit [A0] MVK at 0x1038.
// In predicate-drop-self.py ("prepare-self", then "self"): [!A0] MVK 0,A8 is dropped, [!A0] MVKH (reads A8) is not.
// In predicate-drop-mate.py ("prepare-mate", then "mate"): f's [B1] MVK 0x400,A5 at 0x100c keeps its predicate (the
// next member of its packet reads A5), g's at 0x1050, behind the member that reads it, does not, nor does h's
// [A0] MVK 5,B4 at 0x1088, beside a branch whose delay slot reads B4.
// In predicate-drop-sploop.py ("prepare-sploop", then "sploop"): f's [A0] MVK 5,B4 at 0x100c runs either way (its
// SPLOOPW loop does not read B4) and f2's at 0x108c keeps its predicate (its loop stores B4).
import java.math.BigInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000PredicateDropTest extends GhidraScript {
	private static final long F1 = 0x1000L, F3 = 0x1034L;

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-latched")) {
			for (long at : new long[] { 0x1000L, 0x1040L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-late")) {
			for (long at : new long[] { 0x1000L, 0x1040L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-sploop")) {
			for (long at : new long[] { 0x1000L, 0x1080L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("sploop")) {
			params(0x1100L, 1);                 // g uses A4 only
			expect(0x100cL, "c_drop", 1);        // where A0 is zero, g, the loop and the return do not read B4
			expect(0x108cL, "c_drop", 0);        // where A0 is zero, f2's loop stores B4
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-mate")) {
			for (long at : new long[] { 0x1000L, 0x1040L, 0x1080L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("mate")) {
			expect(0x100cL, "c_drop", 0);        // the CMPEQ behind it in the packet reads A5 as it was
			expect(0x1050L, "c_drop", 1);        // the CMPEQ comes first
			expect(0x1088L, "c_drop", 1);        // the branch behind it reads A0; its delay slot reads B4 a packet later
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-self")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("self")) {
			expect(0x1008L, "c_drop", 1);        // MVK 0,A8: nothing reads A8 where A0 is nonzero
			expect(0x100cL, "c_drop", 0);        // MVKH reads A8's low half: unguarded it reads the old A8
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-amr")) {
			for (long at : new long[] { 0x1000L, 0x1020L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-window")) {
			for (long at : new long[] { 0x1000L, 0x108cL }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare-compact")) {
			for (long at : new long[] { 0x1000L, 0x1090L }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		boolean compact = getScriptArgs().length > 0 && getScriptArgs()[0].equals("compact");
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("window") || compact) {
			// In the branch's packet (its p-code holds its slots), the next, single ones, and past the header;
			// with "compact" the 16-bit [A0] MVK at 0x1038 too.
			for (long at : new long[] { 0x1018L, 0x101cL, 0x1020L, 0x1024L, 0x1030L, 0x1034L, 0x1040L }) expect(at, "c_drop", 1);
			if (compact) expect(0x1038L, "c_drop", 1);
			var pd = getFunctionAt(toAddr(0x1000L));
			if (pd == null) throw new AssertionError("predicate-drop-window: no function at 0x1000");
			var decompiler = new DecompInterface();
			decompiler.openProgram(currentProgram);
			var result = decompiler.decompileFunction(pd, 60, monitor);
			if (result == null || !result.decompileCompleted()) throw new AssertionError("predicate-drop-window: pd does not decompile");
			String c = result.getDecompiledFunction().getC();
			println("C6000_PREDICATE_DROP_C\n" + c);
			if (c.contains("unreachable block")) throw new AssertionError("predicate-drop-window: pd has an unreachable block");
			if (c.contains("in_")) throw new AssertionError("predicate-drop-window: pd reads an unset register");
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("amr")) {
			expect(0x1008L, "c_drop", 1);        // ADDAW B6,1,B4 writes B4 without reading it
			expect(0x1028L, "c_drop", 0);        // ADDAW B4,1,B4 reads it
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("late")) {
			params(0x1080L, 1);                 // g uses A4 only (C6000 Prototypes)
			params(0x10a0L, 2);                 // g2 uses A4 and B4
			expect(0x100cL, "c_drop", 1);        // where A0 is zero, g and the return do not read B4
			expect(0x104cL, "c_drop", 0);        // where A0 is zero, g2 reads B4
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("latched")) {
			expect(0x1010L, "c_inert_wrap", 1);  // [!A0] B zero, latched
			expect(0x1018L, "c_inert_wrap", 1);  // [A0] B use, in its window, latched
			expect(0x100cL, "c_drop", 1);        // where A0 is zero, zero writes B4 first
			expect(0x104cL, "c_drop", 0);        // where A0 is zero, zero2 reads B4
			println("C6000_PREDICATE_DROP_OK");
			return;
		}
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare")) {
			for (long at : new long[] { F1, F3 }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_PREDICATE_DROP_PREPARED");
			return;
		}
		expect(0x1010L, "c_drop", 1);       // B4: nothing reads it where A0 is zero
		expect(0x1018L, "c_drop", 0);       // A4: the ADD reads it
		expect(0x1044L, "c_drop", 0);       // f3's B4: MV B4,A5 reads it in the window
		expect(0x104cL, "c_drop", 0);
		// Regions after drops: only ADDKPC lies between two tests of A0.
		expect(0x1008L, "c_hoist", 1);
		expect(0x1008L, "c_hoist_n", 1);
		expect(0x1014L, "c_hoisted", 0);
		expect(0x101cL, "c_hoisted", 1);
		var f1 = getFunctionAt(toAddr(F1));
		if (f1 == null) throw new AssertionError("predicate-drop: no function at " + toAddr(F1));
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f1, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("predicate-drop: f1 does not decompile: " + (result == null ? "no result" : result.getErrorMessage()));
		String c = result.getDecompiledFunction().getC();
		println("C6000_PREDICATE_DROP_C\n" + c);
		if (!c.contains("(7,5)")) throw new AssertionError("predicate-drop: f1's C does not call h(7,5):\n" + c);
		if (f1.getParameterCount() > 1)
			throw new AssertionError("predicate-drop: f1 has " + f1.getParameterCount() + " parameters, B4 merged with its input:\n" + c);
		println("C6000_PREDICATE_DROP_OK");
	}

	private void params(long at, int n) {
		var f = getFunctionAt(toAddr(at));
		if (f == null || f.getParameterCount() != n)
			throw new AssertionError("predicate-drop: " + toAddr(at) + " has " + (f == null ? "no function" : f.getParameterCount() + " parameters: " + f.getSignature()) + ", not " + n);
	}

	private void expect(long at, String field, int want) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("predicate-drop: no instruction at " + toAddr(at));
		BigInteger v = ins.getValue(currentProgram.getRegister(field), false);
		int got = v == null ? 0 : v.intValue();
		println("C6000_PREDICATE_DROP " + ins.getAddress() + " " + ins + " " + field + "=" + got);
		if (got != want) throw new AssertionError("predicate-drop: " + ins + " at " + ins.getAddress() + " has " + field + "=" + got + ", expected " + want);
	}
}
