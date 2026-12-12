// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/settled-switch-cases.py image: the settle pass leaves f's last instruction T with no
// fall-through and gives up the code behind it, a switch whose jump table still names its cases. The cases
// are that switch's code: no function may start at one. Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000SettledSwitchTest extends GhidraScript {
	private static final long F = 0x1000L, T = 0x1044L, G = 0x1080L, W = 0x1084L;
	private static final long[] CASES = { 0x1100L, 0x1108L, 0x1110L };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G, W }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			createFunction(toAddr(W), "w");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("settled-switch-cases: f missing");
		// The fixture holds only where the settle pass took T.
		Instruction t = getInstructionAt(toAddr(T));
		if (t == null || t.getFallThrough() != null) bad.append(" T keeps its fall-through: the settle pass did not take it;");
		for (long at : CASES) {
			Function made = getFunctionAt(toAddr(at));
			if (made != null) bad.append(" a function ").append(made.getName()).append(" at case ").append(toAddr(at)).append(";");
		}
		if (bad.length() > 0) throw new AssertionError("settled-switch-cases:" + bad);
		println("C6000_SETTLED_SWITCH_OK");
	}
}
