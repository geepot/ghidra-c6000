// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-call-link.py image: f's branch to h, latched behind its jump to g, has
// its link written by ADDKPC in its last delay slot, and h, code of f's body, saves that link and
// comes back through it after a jump-and-call pair: it is a call that returns to ret. Its landing, the
// ADDKPC at 0x1024, must call h and fall through to ret, and f's body and C hold ret. f2's, whose h2
// sets a link the call does not land in front of, stays a jump; f3's, whose h3 calls first, is a call
// too. Run as preScript with "prepare", then as postScript.
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000LatchedCallLinkTest extends GhidraScript {
	private static final long F = 0x1000L, TO_H = 0x1010L, LANDING = 0x1024L, RET = 0x1028L, G = 0x1080L, H = 0x1038L, K = 0x1074L,
		F2 = 0x10a0L, LANDING2 = 0x10c4L, H2 = 0x10d8L, K2 = 0x1114L, G2 = 0x1120L,
		F3 = 0x1140L, LANDING3 = 0x1164L, RET3 = 0x1168L, H3 = 0x1178L, K3 = 0x11c4L, G3 = 0x11d0L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			for (long at : new long[] { F, G, K, F2, G2, K2, F3, G3, K3 }) {
				disassemble(toAddr(at));
				if (!new CreateFunctionCmd(toAddr(at)).applyTo(currentProgram, monitor))
					throw new AssertionError("latched-call-link: no function made at " + toAddr(at));
			}
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("latched-call-link: no function at " + toAddr(F));
		println("C6000_LATCHED_CALL_LINK_BODY " + f.getBody());
		var landing = getInstructionAt(toAddr(LANDING));
		var branch = getInstructionAt(toAddr(TO_H));
		// The shape: the branch to h is latched and lands at the ADDKPC.
		if (branch == null || landing == null || !java.util.Arrays.asList(landing.getFlows()).contains(toAddr(H)))
			throw new AssertionError("latched-call-link: the branch to h does not land at " + toAddr(LANDING) + " (" + landing +
				"), so the fixture no longer tests a latched call");
		if (!landing.getFlowType().isCall() || landing.getFallThrough() == null || !landing.getFallThrough().equals(toAddr(RET)))
			throw new AssertionError("latched-call-link: the landing at " + toAddr(LANDING) + " is " + landing.getFlowType() +
				" (override " + landing.getFlowOverride() + "), not a call that returns to " + toAddr(RET));
		if (!f.getBody().contains(toAddr(RET)))
			throw new AssertionError("latched-call-link: f's body " + f.getBody() + " leaves out ret at " + toAddr(RET));
		var decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		var result = decompiler.decompileFunction(f, 60, monitor);
		if (result == null || !result.decompileCompleted()) throw new AssertionError("latched-call-link: f does not decompile");
		String c = result.getDecompiledFunction().getC();
		println("C6000_LATCHED_CALL_LINK_C\n" + c);
		for (String expect : new String[] { "+ 0x55" })
			if (!c.contains(expect)) throw new AssertionError("latched-call-link: f's C lacks " + expect + ":\n" + c);
		// h3 calls k3 first, then decides its jump and its pair on registers written after that call.
		var landing3 = getInstructionAt(toAddr(LANDING3));
		if (landing3 == null || !java.util.Arrays.asList(landing3.getFlows()).contains(toAddr(H3)))
			throw new AssertionError("latched-call-link: f3's branch to h3 does not land at " + toAddr(LANDING3) + " (" + landing3 + ")");
		if (!landing3.getFlowType().isCall() || landing3.getFallThrough() == null || !landing3.getFallThrough().equals(toAddr(RET3)))
			throw new AssertionError("latched-call-link: f3's landing at " + toAddr(LANDING3) + " is " + landing3.getFlowType() +
				", not a call that returns to " + toAddr(RET3));
		// The control: hj2's link is one instruction early, so h2 is not shown to return through it.
		var landing2 = getInstructionAt(toAddr(LANDING2));
		if (landing2 == null || !java.util.Arrays.asList(landing2.getFlows()).contains(toAddr(H2)))
			throw new AssertionError("latched-call-link: f2's branch to h2 does not land at " + toAddr(LANDING2) + " (" + landing2 + ")");
		if (landing2.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f2's landing at " + toAddr(LANDING2) + " is a call, though h2's link is not where k2's call lands");
		println("C6000_LATCHED_CALL_LINK_OK");
	}
}
