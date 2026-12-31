// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/call-packet-args.py image, after analysis (C6000 Prototypes): user writes take's
// argument A4 in the execute packet of the call to take, after the call, so it does not use g's A4 and g
// gets no return; take takes A4. user2 reads A4 after a
// packet that holds a call and writes A4 beside it, so g7 gets no return either. Run as preScript with "prepare", then as postScript.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;

public class C6000CallPacketArgsTest extends GhidraScript {
	private static final String[] NAMES = { "g", "take", "user", "g7", "skip", "user2" };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			for (int i = 0; i < NAMES.length; i++) {
				// Entries and names only: the analysis decodes the code once the compact fetch packets
				// are primed (decoded before, the compact slot after take's CALLP stays undecoded).
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L + 0x20L * i));
				createLabel(toAddr(0x1000L + 0x20L * i), NAMES[i], true);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function g = fn(0), take = fn(1);
		var rs = g.getReturn().getVariableStorage();
		if (rs != null && rs.getRegister() != null && rs.getRegister().getName().equals("A4")) bad.append(" g returns ").append(g.getReturn().getVariableStorage())
			.append(" (user overwrites A4 in the next call's packet): ").append(g.getSignature().getPrototypeString()).append(';');
		boolean a4 = false;
		for (Parameter p : take.getParameters()) if (p.getRegister() != null && p.getRegister().getName().equals("A4")) a4 = true;
		if (!a4) bad.append(" take does not take A4: ").append(take.getSignature().getPrototypeString()).append(';');
		var r7 = fn(3).getReturn().getVariableStorage();
		if (r7 != null && r7.getRegister() != null && r7.getRegister().getName().equals("A4"))
			bad.append(" g7 returns A4 (user2 overwrites it beside the next call): ").append(fn(3).getSignature().getPrototypeString()).append(';');
		if (bad.length() > 0) throw new AssertionError("call-packet-args:" + bad);
		println("C6000_CALL_PACKET_ARGS_OK");
	}

	private Function fn(int i) {
		Function f = getFunctionAt(toAddr(0x1000L + 0x20L * i));
		if (f == null) throw new AssertionError("call-packet-args: " + NAMES[i] + " missing");
		return f;
	}
}
