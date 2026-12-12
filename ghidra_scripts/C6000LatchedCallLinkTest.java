// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/latched-call-link.py image: f's branch to h, latched behind its jump to g, has
// its link written by ADDKPC in its last delay slot, and h, code of f's body, saves that link and
// comes back through it after a jump-and-call pair: it is a call that returns to ret. Its landing, the
// ADDKPC at 0x1024, must call h and fall through to ret, and f's body and C hold ret. f2's, whose h2
// sets a link the call does not land in front of, stays a jump; f3's, whose h3 calls first, is a call
// too, and so are f4's, whose h4 has a branch on the other predicate inside its pair, and f6's, whose
// h6 has its epilogue in that branch's window, and f8's, f11's and f12's, whose h8, h11 and h12
// return from inside a window; f5's and f7's, whose h5 and h7 rewrite B0 between their BNOP and the branch behind it, and
// f9's, f10's and f13's, whose h9, h10 and h13 return without B3 given back, stay jumps. Run as preScript with "prepare", then as postScript.
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;

public class C6000LatchedCallLinkTest extends GhidraScript {
	private static final long F = 0x1000L, TO_H = 0x1010L, LANDING = 0x1024L, RET = 0x1028L, G = 0x1080L, H = 0x1038L, K = 0x1074L,
		F2 = 0x10a0L, LANDING2 = 0x10c4L, H2 = 0x10d8L, K2 = 0x1114L, G2 = 0x1120L,
		F3 = 0x1140L, LANDING3 = 0x1164L, RET3 = 0x1168L, H3 = 0x1178L, K3 = 0x11c4L, G3 = 0x11d0L,
		F4 = 0x11e0L, LANDING4 = 0x1204L, RET4 = 0x1208L, H4 = 0x1218L, K4 = 0x1268L, G4 = 0x1274L,
		F5 = 0x1280L, LANDING5 = 0x12a4L, H5 = 0x12b8L, K5 = 0x130cL, G5 = 0x1318L,
		F6 = 0x1340L, LANDING6 = 0x1364L, RET6 = 0x1368L, H6 = 0x1378L, K6 = 0x13d4L, G6 = 0x13e0L,
		F7 = 0x1400L, LANDING7 = 0x1424L, H7 = 0x1438L, K7 = 0x1494L, G7 = 0x14a0L,
		F8 = 0x14c0L, LANDING8 = 0x14e4L, RET8 = 0x14e8L, H8 = 0x14f8L, K8 = 0x1548L, G8 = 0x1554L,
		F9 = 0x1560L, LANDING9 = 0x1584L, H9 = 0x1598L, K9 = 0x15e8L, G9 = 0x15f4L,
		F10 = 0x1600L, LANDING10 = 0x1624L, H10 = 0x1638L, K10 = 0x1688L, G10 = 0x1694L,
		F11 = 0x16a0L, LANDING11 = 0x16c4L, RET11 = 0x16c8L, H11 = 0x16d8L, K11 = 0x1738L, G11 = 0x1744L,
		F12 = 0x1760L, LANDING12 = 0x1784L, RET12 = 0x1788L, H12 = 0x1798L, K12 = 0x17fcL, G12 = 0x1808L,
		F13 = 0x1820L, LANDING13 = 0x1844L, H13 = 0x1858L, K13 = 0x18a8L, G13 = 0x18b4L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			for (long at : new long[] { F, G, K, F2, G2, K2, F3, G3, K3, F4, G4, K4, F5, G5, K5, F6, G6, K6, F7, G7, K7, F8, G8, K8, F9, G9, K9, F10, G10, K10, F11, G11, K11, F12, G12, K12, F13, G13, K13 }) {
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
		// h4's pair has a branch on the other predicate between the jump and the call.
		var landing4 = getInstructionAt(toAddr(LANDING4));
		if (landing4 == null || !java.util.Arrays.asList(landing4.getFlows()).contains(toAddr(H4)))
			throw new AssertionError("latched-call-link: f4's branch to h4 does not land at " + toAddr(LANDING4) + " (" + landing4 + ")");
		if (!landing4.getFlowType().isCall() || landing4.getFallThrough() == null || !landing4.getFallThrough().equals(toAddr(RET4)))
			throw new AssertionError("latched-call-link: f4's landing at " + toAddr(LANDING4) + " is " + landing4.getFlowType() +
				", not a call that returns to " + toAddr(RET4));
		// h6's other branch surely goes where the pair does not, with the epilogue in its window.
		var landing6 = getInstructionAt(toAddr(LANDING6));
		if (landing6 == null || !java.util.Arrays.asList(landing6.getFlows()).contains(toAddr(H6)))
			throw new AssertionError("latched-call-link: f6's branch to h6 does not land at " + toAddr(LANDING6) + " (" + landing6 + ")");
		if (!landing6.getFlowType().isCall() || landing6.getFallThrough() == null || !landing6.getFallThrough().equals(toAddr(RET6)))
			throw new AssertionError("latched-call-link: f6's landing at " + toAddr(LANDING6) + " is " + landing6.getFlowType() +
				", not a call that returns to " + toAddr(RET6));
		// h8 returns on [B0] from inside its BNOP's window, with B3 given back first.
		var landing8 = getInstructionAt(toAddr(LANDING8));
		if (landing8 == null || !java.util.Arrays.asList(landing8.getFlows()).contains(toAddr(H8)))
			throw new AssertionError("latched-call-link: f8's branch to h8 does not land at " + toAddr(LANDING8) + " (" + landing8 + ")");
		if (!landing8.getFlowType().isCall() || landing8.getFallThrough() == null || !landing8.getFallThrough().equals(toAddr(RET8)))
			throw new AssertionError("latched-call-link: f8's landing at " + toAddr(LANDING8) + " is " + landing8.getFlowType() +
				", not a call that returns to " + toAddr(RET8));
		// h11's [!B0] branch gives B3 back in its own window, past a reload on [B0] that does not run there.
		var landing11 = getInstructionAt(toAddr(LANDING11));
		if (landing11 == null || !java.util.Arrays.asList(landing11.getFlows()).contains(toAddr(H11)))
			throw new AssertionError("latched-call-link: f11's branch to h11 does not land at " + toAddr(LANDING11) + " (" + landing11 + ")");
		if (!landing11.getFlowType().isCall() || landing11.getFallThrough() == null || !landing11.getFallThrough().equals(toAddr(RET11)))
			throw new AssertionError("latched-call-link: f11's landing at " + toAddr(LANDING11) + " is " + landing11.getFlowType() +
				", not a call that returns to " + toAddr(RET11));
		// h12 returns unpredicated in its sure branch's window.
		var landing12 = getInstructionAt(toAddr(LANDING12));
		if (landing12 == null || !java.util.Arrays.asList(landing12.getFlows()).contains(toAddr(H12)))
			throw new AssertionError("latched-call-link: f12's branch to h12 does not land at " + toAddr(LANDING12) + " (" + landing12 + ")");
		if (!landing12.getFlowType().isCall() || landing12.getFallThrough() == null || !landing12.getFallThrough().equals(toAddr(RET12)))
			throw new AssertionError("latched-call-link: f12's landing at " + toAddr(LANDING12) + " is " + landing12.getFlowType() +
				", not a call that returns to " + toAddr(RET12));
		// The control: hj2's link is one instruction early, so h2 is not shown to return through it.
		var landing2 = getInstructionAt(toAddr(LANDING2));
		if (landing2 == null || !java.util.Arrays.asList(landing2.getFlows()).contains(toAddr(H2)))
			throw new AssertionError("latched-call-link: f2's branch to h2 does not land at " + toAddr(LANDING2) + " (" + landing2 + ")");
		if (landing2.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f2's landing at " + toAddr(LANDING2) + " is a call, though h2's link is not where k2's call lands");
		// The control: h5 rewrites B0 between its BNOP and its call, so the call may go alone.
		var landing5 = getInstructionAt(toAddr(LANDING5));
		if (landing5 == null || !java.util.Arrays.asList(landing5.getFlows()).contains(toAddr(H5)))
			throw new AssertionError("latched-call-link: f5's branch to h5 does not land at " + toAddr(LANDING5) + " (" + landing5 + ")");
		if (landing5.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f5's landing at " + toAddr(LANDING5) + " is a call, though h5's call may go without its jump");
		// The control: h7's other branch never goes, so it runs on with its link gone.
		var landing7 = getInstructionAt(toAddr(LANDING7));
		if (landing7 == null || !java.util.Arrays.asList(landing7.getFlows()).contains(toAddr(H7)))
			throw new AssertionError("latched-call-link: f7's branch to h7 does not land at " + toAddr(LANDING7) + " (" + landing7 + ")");
		if (landing7.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f7's landing at " + toAddr(LANDING7) + " is a call, though h7 runs on with its link gone");
		// The control: h9's return reads B3 before it is given back.
		var landing9 = getInstructionAt(toAddr(LANDING9));
		if (landing9 == null || !java.util.Arrays.asList(landing9.getFlows()).contains(toAddr(H9)))
			throw new AssertionError("latched-call-link: f9's branch to h9 does not land at " + toAddr(LANDING9) + " (" + landing9 + ")");
		if (landing9.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f9's landing at " + toAddr(LANDING9) + " is a call, though h9 returns through B3 as its call left it");
		// The control: h10 gives B3 back only on the other predicate.
		var landing10 = getInstructionAt(toAddr(LANDING10));
		if (landing10 == null || !java.util.Arrays.asList(landing10.getFlows()).contains(toAddr(H10)))
			throw new AssertionError("latched-call-link: f10's branch to h10 does not land at " + toAddr(LANDING10) + " (" + landing10 + ")");
		if (landing10.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f10's landing at " + toAddr(LANDING10) + " is a call, though h10 gives B3 back only where its return does not go");
		// The control: h13's unpredicated return goes also where its jump does not, with B3 not given back.
		var landing13 = getInstructionAt(toAddr(LANDING13));
		if (landing13 == null || !java.util.Arrays.asList(landing13.getFlows()).contains(toAddr(H13)))
			throw new AssertionError("latched-call-link: f13's branch to h13 does not land at " + toAddr(LANDING13) + " (" + landing13 + ")");
		if (landing13.getFlowType().isCall())
			throw new AssertionError("latched-call-link: f13's landing at " + toAddr(LANDING13) + " is a call, though h13 returns without B3 given back where its jump does not go");
		println("C6000_LATCHED_CALL_LINK_OK");
	}
}
