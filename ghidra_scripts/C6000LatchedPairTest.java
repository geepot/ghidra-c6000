// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-pair.py image: "prepare" (before analysis) declares f, g1 and g2; after
// analysis, the three branches on A1 are latched, each later one records the negation of the one
// before it ([A1] B g1 at 0x1014 that of [!A1] B l at 0x1010, [!A1] B g2 at 0x1018 that of g1's), and
// in f's decompiled blocks nothing after the call of g1 branches two ways (A1 is not tested again).
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;

public class C6000LatchedPairTest extends GhidraScript {
	private static final long F = 0x1000L, FIRST = 0x1010L, CALL = 0x1014L, PARTNER = 0x1018L, G1 = 0x1038L, G2 = 0x1048L;

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare")) {
			for (long at : new long[] { F, G1, G2 }) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_LATCHED_PAIR_PREPARED");
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("latched-pair: no function at " + toAddr(F));
		for (var ins = getInstructionAt(toAddr(FIRST)); ins != null && ins.getAddress().getOffset() < 0x1060; ins = getInstructionAfter(ins)) {
			println("C6000_LATCHED_PAIR_PCODE " + ins.getAddress() + " " + ins + " " + ins.getFlowType());
			for (var op : ins.getPcode()) println("    " + op);
		}
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("latched-pair: f does not decompile: " + (result == null ? "no result" : result.getErrorMessage()));
		String c = result.getDecompiledFunction().getC();
		println("C6000_LATCHED_PAIR_C\n" + c);
		for (long at : new long[] { FIRST, CALL, PARTNER })
			if (field(at, "c_inert_wrap") != 1) throw new AssertionError("latched-pair: " + toAddr(at) + " is not latched");
		expect(FIRST, "c_lcopy", 0);
		expect(CALL, "c_lcopy", 1);
		expect(CALL, "c_lcopy_t", field(FIRST, "c_latch_t"));
		expect(CALL, "c_lcopy_neg", 1);
		expect(PARTNER, "c_lcopy", 1);
		expect(PARTNER, "c_lcopy_t", field(CALL, "c_latch_t"));
		expect(PARTNER, "c_lcopy_neg", 1);
		PcodeBlockBasic g1 = null;
		for (PcodeBlockBasic block : result.getHighFunction().getBasicBlocks()) {
			for (var it = block.getIterator(); it.hasNext();) {
				PcodeOp op = it.next();
				if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).getOffset() == G1) g1 = block;
			}
		}
		if (g1 == null) throw new AssertionError("latched-pair: f does not call g1:\n" + c);
		Set<PcodeBlock> seen = new HashSet<>();
		var work = new ArrayDeque<PcodeBlock>();
		work.add(g1);
		while (!work.isEmpty()) {
			PcodeBlock b = work.pop();
			if (!seen.add(b)) continue;
			if (b.getOutSize() > 1) throw new AssertionError("latched-pair: f tests again after g1's call:\n" + c);
			for (int i = 0; i < b.getOutSize(); i++) work.add(b.getOut(i));
		}
		println("C6000_LATCHED_PAIR_OK");
	}

	private int field(long at, String name) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("latched-pair: no instruction at " + toAddr(at));
		var reg = currentProgram.getRegister(name);
		if (reg == null) throw new AssertionError("latched-pair: no context field " + name);
		BigInteger v = ins.getValue(reg, false);
		return v == null ? 0 : v.intValue();
	}

	private void expect(long at, String name, int want) {
		int got = field(at, name);
		println("C6000_LATCHED_PAIR " + toAddr(at) + " " + getInstructionAt(toAddr(at)) + " " + name + "=" + got);
		if (got != want) throw new AssertionError("latched-pair: " + getInstructionAt(toAddr(at)) + " at " + toAddr(at) + " has " + name + "=" + got + ", expected " + want);
	}
}
