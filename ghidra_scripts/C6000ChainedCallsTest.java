// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/chained-calls.py image: "prepare" (before analysis) declares f, g1, g2 and g3;
// after analysis, every branch of the chain is latched (the calls at 0x1010, 0x102c and 0x1048, the
// skips at 0x1020, 0x103c and 0x1058), f keeps no C6000 Nested Delay Window warning, and f's C calls
// g1, g2 and g3.
import java.math.BigInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;

public class C6000ChainedCallsTest extends GhidraScript {
	private static final long F = 0x1000L, END = 0x1068L;
	private static final long[] CHAIN = { 0x1010L, 0x1020L, 0x102cL, 0x103cL, 0x1048L, 0x1058L };
	private static final long[] CALLEES = { 0x1080L, 0x108cL, 0x1098L };

	@Override
	protected void run() throws Exception {
		if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			for (long at : CALLEES) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
			println("C6000_CHAINED_CALLS_PREPARED");
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("chained-calls: no function at " + toAddr(F));
		for (var ins = getInstructionAt(toAddr(0x1010L)); ins != null && ins.getAddress().getOffset() < END; ins = getInstructionAfter(ins))
			println("C6000_CHAINED_CALLS_LISTING " + ins.getAddress() + " " + ins + " " + ins.getFlowType());
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("chained-calls: f does not decompile: " + (result == null ? "no result" : result.getErrorMessage()));
		String c = result.getDecompiledFunction().getC();
		println("C6000_CHAINED_CALLS_C\n" + c);
		var bookmarks = currentProgram.getBookmarkManager().getBookmarksIterator(toAddr(F), true);
		while (bookmarks.hasNext()) {
			Bookmark b = bookmarks.next();
			if (b.getAddress().getOffset() >= END) break;
			if (b.getCategory().equals("C6000 Nested Delay Window")) throw new AssertionError("chained-calls: " + b.getAddress() + " is still nested: " + b.getComment());
		}
		for (long at : CHAIN) if (field(at, "c_inert_wrap") == 0) throw new AssertionError("chained-calls: " + toAddr(at) + " " + getInstructionAt(toAddr(at)) + " is not latched");
		for (long callee : CALLEES) {
			boolean called = false;
			for (PcodeBlockBasic block : result.getHighFunction().getBasicBlocks())
				for (var it = block.getIterator(); it.hasNext();) {
					PcodeOp op = it.next();
					called |= op.getOpcode() == PcodeOp.CALL && op.getInput(0).getOffset() == callee;
				}
			if (!called) throw new AssertionError("chained-calls: f does not call " + toAddr(callee) + ":\n" + c);
		}
		println("C6000_CHAINED_CALLS_OK");
	}

	private int field(long at, String name) {
		var ins = getInstructionAt(toAddr(at));
		if (ins == null) throw new AssertionError("chained-calls: no instruction at " + toAddr(at));
		var reg = currentProgram.getRegister(name);
		if (reg == null) throw new AssertionError("chained-calls: no context field " + name);
		BigInteger v = ins.getValue(reg, false);
		return v == null ? 0 : v.intValue();
	}
}
