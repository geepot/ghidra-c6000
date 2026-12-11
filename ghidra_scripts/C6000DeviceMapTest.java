// SPDX-License-Identifier: Apache-2.0
// @category C6000
// The C674x megamodule map of a tests/fixtures/device-map.py image is applied in Auto, and that of
// a tests/fixtures/device-map-off.py image is not. Run as postScript after auto-analysis with
// 0x1000 as the entry; argument "on" or "off".

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

public class C6000DeviceMapTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		boolean on = getScriptArgs().length > 0 && getScriptArgs()[0].equals("on");
		MemoryBlock block = currentProgram.getMemory().getBlock("megamodule");
		if (on) {
			if (block == null) bad.append(" no megamodule block;");
			else {
				if (!block.getStart().equals(toAddr(0x01800000L)) || block.getSize() != 0x50000L)
					bad.append(" block " + block.getStart() + " size " + Long.toHexString(block.getSize()) + ", want 01800000 size 50000;");
				if (!block.isVolatile()) bad.append(" block not volatile;");
				if (block.isInitialized()) bad.append(" block initialized;");
				if (block.isExecute()) bad.append(" block executable;");
			}
			// One register from each table the map is read from: interrupt controller, power-down,
			// IDMA, bandwidth, cache control, MAR, memory protection, L2 power-down.
			label("EVTFLAG0", 0x01800000L);
			label("INTMUX1", 0x01800104L);
			label("INTDMASK", 0x01800188L);
			label("PDCCMD", 0x01810000L);
			label("IDMA1_COUNT", 0x01820110L);
			label("MDMAARBE", 0x0182020cL);
			label("L1DCFG", 0x01840040L);
			label("L1DINV", 0x01845048L);
			label("MAR255", 0x018483fcL);
			label("L2MPPA63", 0x0184a2fcL);
			label("L1DMPPA31", 0x0184ae7cL);
			label("L2PDSTAT1", 0x0184c064L);
			// Every register of SPRUFK5A's tables but the two below, and nothing else.
			int named = 0;
			for (Symbol s : currentProgram.getSymbolTable().getSymbols(new ghidra.program.model.address.AddressSet(toAddr(0x01800000L), toAddr(0x0184ffffL)), ghidra.program.model.symbol.SymbolType.LABEL, true))
				named++;
			if (named != 502) bad.append(" " + named + " registers named, want 502;");
			// Left out on purpose: only on AET devices, and given outside the interrupt controller.
			if (!getSymbols("AEGMUX0", null).isEmpty()) bad.append(" AEGMUX0 named;");
		}
		else {
			if (block != null) bad.append(" megamodule block made;");
			if (!getSymbols("INTMUX1", null).isEmpty() || !getSymbols("L2CFG", null).isEmpty()) bad.append(" registers named;");
		}
		if (bad.length() > 0) throw new AssertionError("device-map " + (on ? "on" : "off") + ":" + bad);
		println("C6000_DEVICE_MAP_OK");
	}

	private void label(String name, long at) {
		var found = getSymbols(name, null);
		if (found.size() != 1 || found.get(0).getAddress().getOffset() != at)
			bad.append(" " + name + " at " + (found.isEmpty() ? "nowhere" : found.get(0).getAddress()) + ", want " + Long.toHexString(at) + ";");
		for (Symbol s : found)
			if (s.getSource() != ghidra.program.model.symbol.SourceType.ANALYSIS) bad.append(" " + name + " source " + s.getSource() + ";");
	}
}
