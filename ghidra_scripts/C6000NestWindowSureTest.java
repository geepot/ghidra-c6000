// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/nest-window-sure.py image: f's unconditional loop-back carries a call in its first
// delay slot, and h starts right behind the window. The loop-back's landing, on the window's last
// instruction, is sure: that instruction has no fall-through into h, and f's body holds none of h.
// Run as preScript with "prepare", then as postScript.
import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000NestWindowSureTest extends GhidraScript {
	private static final long F = 0x1000L, LAND = 0x102cL, H = 0x1030L, G = 0x1040L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, H, G }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			createFunction(toAddr(F), "f");
			createFunction(toAddr(H), "h");
			createFunction(toAddr(G), "g");
			return;
		}
		StringBuilder bad = new StringBuilder();
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("nest-window-sure: f missing");
		Instruction land = getInstructionAt(toAddr(LAND));
		if (land == null) bad.append(" the window's last instruction is not decoded;");
		else if (land.getFallThrough() != null) bad.append(" ").append(land).append(" falls through (").append(land.getFlowType()).append(");");
		if (f.getBody().contains(toAddr(H))) bad.append(" f's body holds h;");
		if (bad.length() > 0) throw new AssertionError("nest-window-sure:" + bad);
		println("C6000_NEST_WINDOW_SURE_OK");
	}
}
