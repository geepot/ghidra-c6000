// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check which unowned jump targets join a body in a tests/fixtures/unowned-jumps.py image.
// Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import c6000.C6000UnownedJumpAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import java.util.*;

public class C6000UnownedJumpsTest extends GhidraScript {
	private static final long[][] BODIES = { { 0x1000, 0x100f }, { 0x1010, 0x101f }, { 0x1020, 0x102f }, { 0x1030, 0x103f },
		{ 0x1040, 0x104f }, { 0x1084, 0x108f }, { 0x1090, 0x109f }, { 0x10c0, 0x10cf }, { 0x10e0, 0x10ef } };
	/** Calls u5 and is in no function either, so that only the call keeps u5 from f5. */
	private static final long CALLER = 0x10a0;

	@Override
	protected void run() throws Exception {
		var functions = currentProgram.getFunctionManager();
		if (getScriptArgs().length == 1) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (long[] body : BODIES) {
				disassemble(toAddr(body[0]));
				createFunction(toAddr(body[0]), null);
			}
			disassemble(toAddr(CALLER));
			createFunction(toAddr(CALLER), null);
			return;
		}
		// The bodies as a fix-up may leave them: every u in no function.
		for (Function function : functions.getFunctions(true)) functions.removeFunction(function.getEntryPoint());
		for (long[] body : BODIES)
			functions.createFunction(null, toAddr(body[0]), new AddressSet(toAddr(body[0]), toAddr(body[1])),
				ghidra.program.model.symbol.SourceType.ANALYSIS);
		// A computed jump of f1 to the code behind that call, which nothing else goes to.
		currentProgram.getReferenceManager().addMemoryReference(toAddr(0x1008), toAddr(0x10a8),
			ghidra.program.model.symbol.RefType.COMPUTED_JUMP, ghidra.program.model.symbol.SourceType.ANALYSIS, 0);
		// Other code names an address in u7, behind where f7 comes in.
		currentProgram.getReferenceManager().addMemoryReference(toAddr(0x1004), toAddr(0x10d4),
			ghidra.program.model.symbol.RefType.DATA, ghidra.program.model.symbol.SourceType.ANALYSIS, 0);
		// f8 also calls what it jumps to: only its own call keeps u8 from it.
		currentProgram.getReferenceManager().addMemoryReference(toAddr(0x10e8), toAddr(0x10f0),
			ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL, ghidra.program.model.symbol.SourceType.ANALYSIS, 0);
		boolean called = false;
		for (var ref : currentProgram.getReferenceManager().getReferencesTo(toAddr(0x10b0))) called |= ref.getReferenceType().isCall();
		if (!called) throw new AssertionError("no call to u5");
		Map<String, String> before = bodies();
		if (!before.equals(wanted(false))) throw new AssertionError("bodies set: " + before);
		for (int pass = 1; pass <= 2; pass++) {
			new C6000UnownedJumpAnalyzer().added(currentProgram, currentProgram.getMemory(), monitor, new MessageLog());
			if (!bodies().equals(wanted(true))) throw new AssertionError("pass " + pass + ": " + bodies() + ", want " + wanted(true));
		}
		println("C6000_UNOWNED_JUMPS_OK given=1 left=7");
	}

	private Map<String, String> bodies() {
		Map<String, String> map = new TreeMap<>();
		for (Function function : currentProgram.getFunctionManager().getFunctions(true))
			map.put(function.getEntryPoint().toString(), function.getBody().toString());
		return map;
	}

	private Map<String, String> wanted(boolean after) {
		Map<String, String> map = new TreeMap<>();
		for (long[] body : BODIES) {
			AddressSet set = new AddressSet(toAddr(body[0]), toAddr(body[1]));
			if (after && body[0] == 0x1000) set.add(toAddr(0x1050), toAddr(0x105b));
			map.put(toAddr(body[0]).toString(), set.toString());
		}
		return map;
	}
}
