// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/named-landing-reach.py image: f, a function the user named, holds t again.
// f's branch to t is latched behind the BNOP to u; it lands at that BNOP, whose p-code alone goes
// to t (the BNOP has no reference for it). prepare makes f with the body a fix-up after the latch
// leaves it, up to its return's packet; C6000 Unowned Code must give f the code it runs into, t
// as well as u, as it does for a function no one named. Run as preScript with "prepare", then as
// postScript.
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;

public class C6000NamedLandingReachTest extends GhidraScript {
	private static final long F = 0x1000L, RETURN_PACKET_END = 0x1023L, T = 0x1040L, U = 0x1060L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(F));
			disassemble(toAddr(F));
			var body = new AddressSet(toAddr(F), toAddr(RETURN_PACKET_END));
			if (!new CreateFunctionCmd("f", toAddr(F), body, SourceType.USER_DEFINED).applyTo(currentProgram, monitor))
				throw new AssertionError("named-landing-reach: f not made");
			return;
		}
		var f = getFunctionAt(toAddr(F));
		if (f == null || f.getSymbol().getSource() != SourceType.USER_DEFINED)
			throw new AssertionError("named-landing-reach: no function f named by the user at " + toAddr(F));
		println("C6000_NAMED_LANDING_REACH_BODY " + f.getBody());
		// The shape: the branch to t has no flow of its own, and nothing references t.
		if (getReferencesTo(toAddr(T)).length != 0)
			throw new AssertionError("named-landing-reach: t is referenced, so the fixture no longer tests a p-code-only landing");
		if (!f.getBody().contains(toAddr(U)))
			throw new AssertionError("named-landing-reach: f's body " + f.getBody() + " leaves out u at " + toAddr(U));
		if (!f.getBody().contains(toAddr(T)))
			throw new AssertionError("named-landing-reach: f's body " + f.getBody() + " leaves out t at " + toAddr(T) +
				", which f's latched branch lands on");
		println("C6000_NAMED_LANDING_REACH_OK");
	}
}
