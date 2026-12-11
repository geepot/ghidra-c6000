// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/predicate-rewrite.py image: f's second branch on A0, latched behind the first,
// is not taken when the halfword is 2 (A0 is rewritten between the two branches), so its landing, the
// [A0] EXTU at 0x104c, tests its latch and runs on, and f's body and C hold the code behind it.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000PredicateRewriteTest extends GhidraScript {
	private static final long F = 0x1000L, SECOND = 0x102cL, LANDING = 0x104cL, BEHIND = 0x1050L, T = 0x1064L;

	@Override
	protected void run() throws Exception {
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("predicate-rewrite: no function at " + toAddr(F));
		println("C6000_PREDICATE_REWRITE_BODY " + f.getBody());
		// The shape: the second branch is latched, and lands at 0x104c.
		var second = getInstructionAt(toAddr(SECOND));
		var landing = getInstructionAt(toAddr(LANDING));
		if (second == null || landing == null || !java.util.Arrays.asList(landing.getFlows()).contains(toAddr(T)))
			throw new AssertionError("predicate-rewrite: the second branch does not land at " + toAddr(LANDING) + " (" + landing +
				"), so the fixture no longer tests a latched landing");
		if (landing.getFallThrough() == null || !landing.getFallThrough().equals(toAddr(BEHIND)))
			throw new AssertionError("predicate-rewrite: the landing at " + toAddr(LANDING) + " has no fall-through (" +
				landing.getFlowType() + "), though with the halfword 2 neither branch is taken");
		if (!f.getBody().contains(toAddr(BEHIND)))
			throw new AssertionError("predicate-rewrite: f's body " + f.getBody() + " leaves out " + toAddr(BEHIND));
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("predicate-rewrite: f does not decompile");
		String c = result.getDecompiledFunction().getC();
		println("C6000_PREDICATE_REWRITE_C\n" + c);
		for (String expect : new String[] { "+ 0x77", "+ 0x11" })
			if (!c.contains(expect)) throw new AssertionError("predicate-rewrite: f's C lacks " + expect + ":\n" + c);
		println("C6000_PREDICATE_REWRITE_OK");
	}
}
