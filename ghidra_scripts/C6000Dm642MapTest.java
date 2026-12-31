// SPDX-License-Identifier: Apache-2.0
// @category C6000
//
// Check the DM642 variant (C6000:*:32:dm642) against dm642-map.py: the peripheral windows of
// SPRS200N Table 2-3 exist and are volatile, the data manual's registers are named and typed,
// and a store followed by a poll of a register is not folded into an endless loop.
// Usage: C6000Dm642MapTest.java

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.AddressLabelInfo;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.app.script.GhidraScript;

public class C6000Dm642MapTest extends GhidraScript {
	/** SPRS200N Table 2-3: name, start, length of every register window and data port. */
	private static final Object[][] WINDOWS = {
		{ "EMIFA_REGS", 0x01800000L, 0x40000L }, { "L2_REGS", 0x01840000L, 0x40000L },
		{ "HPI_REGS", 0x01880000L, 0x40000L }, { "MCBSP0_REGS", 0x018C0000L, 0x40000L },
		{ "MCBSP1_REGS", 0x01900000L, 0x40000L }, { "TIMER0_REGS", 0x01940000L, 0x40000L },
		{ "TIMER1_REGS", 0x01980000L, 0x40000L }, { "INTSEL_REGS", 0x019C0000L, 0x40000L },
		{ "EDMA_REGS", 0x01A00000L, 0x40000L }, { "TIMER2_REGS", 0x01AC0000L, 0x40000L },
		{ "GP0_REGS", 0x01B00000L, 0x3F000L }, { "DEVCFG_REGS", 0x01B3F000L, 0x1000L },
		{ "I2C0_REGS", 0x01B40000L, 0x4000L }, { "MCASP0_REGS", 0x01B4C000L, 0x4000L },
		{ "EMU_REGS", 0x01BC0000L, 0x40000L }, { "PCI_REGS", 0x01C00000L, 0x40000L },
		{ "VP0_REGS", 0x01C40000L, 0x4000L }, { "VP1_REGS", 0x01C44000L, 0x4000L },
		{ "VP2_REGS", 0x01C48000L, 0x4000L }, { "VIC_REGS", 0x01C4C000L, 0x4000L },
		{ "EMAC_CTRL", 0x01C80000L, 0x1000L }, { "EMAC_WRAP", 0x01C81000L, 0x2000L },
		{ "EWRAP_REGS", 0x01C83000L, 0x800L }, { "MDIO_REGS", 0x01C83800L, 0x800L },
		{ "QDMA_REGS", 0x02000000L, 0x34L }, { "MCBSP0_DATA", 0x30000000L, 0x4000000L },
		{ "MCBSP1_DATA", 0x34000000L, 0x4000000L }, { "MCASP0_DATA", 0x3C000000L, 0x100000L },
		{ "VP0A_DATA", 0x74000000L, 0x2000000L }, { "VP0B_DATA", 0x76000000L, 0x2000000L },
		{ "VP1A_DATA", 0x78000000L, 0x2000000L }, { "VP1B_DATA", 0x7A000000L, 0x2000000L },
		{ "VP2A_DATA", 0x7C000000L, 0x2000000L }, { "VP2B_DATA", 0x7E000000L, 0x2000000L },
	};

	/** Registers from the data manual's tables, one or more per peripheral. */
	private static final Object[][] REGISTERS = {
		{ "EMIFA_GBLCTL", 0x01800000L }, { "EMIFA_SDCTL", 0x01800018L }, { "EMIFA_CESEC3", 0x01800054L },
		{ "CCFG", 0x01840000L }, { "L2ALLOC3", 0x0184200CL }, { "L2WBINV", 0x01845004L },
		{ "MAR128", 0x01848200L }, { "HPIC", 0x01880000L }, { "SPCR0", 0x018C0008L },
		{ "DRR1", 0x01900000L }, { "CTL0", 0x01940000L }, { "CNT1", 0x01980008L },
		{ "MUXL", 0x019C0004L }, { "CIERH", 0x01A0FFA8L }, { "ESRL", 0x01A0FFFCL },
		{ "CTL2", 0x01AC0000L }, { "GPEN", 0x01B00000L }, { "GPVAL", 0x01B00008L },
		{ "PERCFG", 0x01B3F000L }, { "DEVSTAT", 0x01B3F004L }, { "JTAGID", 0x01B3F008L },
		{ "PCFGLOCK", 0x01B3F018L }, { "I2CMDR0", 0x01B40024L }, { "MCASP0_GBLCTL", 0x01B4C044L },
		{ "RSTSRC", 0x01C00000L }, { "PCIIEN", 0x01C0000CL }, { "HSR", 0x01C1FFF0L },
		{ "VP0_PID", 0x01C40000L }, { "VP1_PCR", 0x01C44004L }, { "VP2_VD_CTL", 0x01C48204L },
		{ "VICCTL", 0x01C4C000L }, { "TXCONTROL", 0x01C80004L }, { "MDIO_CONTROL", 0x01C83804L },
		{ "QOPT", 0x02000000L }, { "QSIDX", 0x02000030L },
	};

	private static final long BASE = 0x1000L;

	private static void require(boolean condition, String message) {
		if (!condition) {
			throw new AssertionError(message);
		}
	}

	@Override
	protected void run() throws Exception {
		String variant = currentProgram.getLanguage().getLanguageDescription().getVariant();
		require(variant.equals("dm642"), "loaded as variant " + variant + ", expected dm642");

		int checks = 0;
		for (Object[] window : WINDOWS) {
			MemoryBlock block = currentProgram.getMemory().getBlock((String) window[0]);
			long start = (Long) window[1];
			long length = (Long) window[2];
			require(block != null, "missing memory block " + window[0]);
			require(block.getStart().getOffset() == start && block.getSize() == length,
				window[0] + ": " + block.getStart() + " size 0x" + Long.toHexString(block.getSize()) +
					", expected 0x" + Long.toHexString(start) + " size 0x" + Long.toHexString(length));
			require(block.isVolatile() && block.isRead() && block.isWrite() && !block.isExecute(),
				window[0] + " is not a volatile read/write block");
			require(!block.isInitialized(), window[0] + " holds bytes it cannot have");
			checks++;
		}

		for (Object[] register : REGISTERS) {
			Address at = toAddr((Long) register[1]);
			boolean named = false;
			for (Symbol symbol : currentProgram.getSymbolTable().getSymbols(at)) {
				named |= symbol.getName().equals(register[0]);
			}
			require(named, "no symbol " + register[0] + " at " + at);
			Data data = currentProgram.getListing().getDefinedDataAt(at);
			require(data != null && data.getDataType() instanceof DWordDataType,
				register[0] + " at " + at + " is not typed as a dword: " + data);
			checks++;
		}

		// Every named register the language declares must have been typed
		int registers = 0;
		for (AddressLabelInfo info : currentProgram.getLanguage().getDefaultSymbols()) {
			if (!Boolean.TRUE.equals(info.isVolatile())) {
				continue;
			}
			Data data = currentProgram.getListing().getDefinedDataAt(info.getAddress());
			require(data != null && data.getLength() == info.getByteSize(),
				info.getLabel() + " at " + info.getAddress() + " was not defined: " + data);
			registers++;
		}
		require(registers >= 600, "only " + registers + " registers declared");

		Function function = getFunctionAt(toAddr(BASE));
		require(function != null, "no function at the entry");
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
			require(result.decompileCompleted(), "decompiler failed: " + result.getErrorMessage());
			String c = result.getDecompiledFunction().getC();
			require(c.matches("(?s).*EMIFA_GBLCTL\\s*=\\s*0xa20a0;.*"), "EMIFA_GBLCTL write lost:\n" + c);
			require(c.matches("(?s).*L2WBINV\\s*=\\s*1;.*"), "L2WBINV write lost:\n" + c);
			require(c.matches("(?s).*=\\s*L2WBINV;.*"), "the L2WBINV poll read was folded away:\n" + c);
			require(!c.contains("true"), "the wait became an endless loop:\n" + c);
			checks += 4;
		}
		finally {
			decompiler.dispose();
		}
		println("C6000_DM642_MAP_OK blocks=" + WINDOWS.length + " registers=" + registers +
			" checks=" + checks);
	}
}
