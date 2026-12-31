// SPDX-License-Identifier: Apache-2.0
// @category C6000
// The megamodule and device maps of the tests/fixtures/device-map*.py images. As preScript with
// "prepare": sets the device-map-option fixture's options and its entry; with "prepare-dm6446" or
// "prepare-dm6446-auto": the device-map-dm6446 fixtures' entries, and for the first the option. As postScript after auto-analysis:
// "on", "off", "family", "c6747", "weak", "unlock", "refs", "callback", "pointer", "option", "dm6446" or "dm6446-auto", the fixture's expectations.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

public class C6000DeviceMapTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	/** What each function of the device-map-dm6446 image returns, by the names of the DM6446's map; null: no register. */
	private static final String[] DM6446 = { "INTMUX1", "PDCCMD", "SYSTEM_INTGEN", "EDMA3_CC0_PARAM5_DST", "EDMA3_CC0_SHADOW1_IPRH",
		"PLLC1_PLLM", "PSC_MDSTAT39", "ASP_PCR", "GPIO_DIR01", "VICP_CFG_SEQ_CTRL", "VICP_CFG_VLCD_MODE", "EMIFA_CTRL_A2CR", null };

	@Override
	protected void run() throws Exception {
		String mode = getScriptArgs().length > 0 ? getScriptArgs()[0] : "";
		if (mode.equals("board")) {
			// A block of the user's own in CS2, without bytes, as an import script makes for a board
			// device: it is no image, so CS2 stays a device window around it.
			var b = currentProgram.getMemory().createUninitializedBlock("board", toAddr(0x60000000L), 0x1000, false);
			b.setVolatile(true);
			return;
		}
		if (mode.equals("prepare")) {
			Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
			option(options, "C6000 Device Memory Map.Device memory map", "C6742");
			option(options, "C6000 Device Memory Map.EMIFA CS4", "MEMORY");
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			return;
		}
		if (mode.startsWith("prepare-dm6446")) {
			if (mode.equals("prepare-dm6446"))
				option(currentProgram.getOptions(Program.ANALYSIS_PROPERTIES), "C6000 Device Memory Map.Device memory map", "DM6446");
			for (int k = 0; k < DM6446.length; k++) currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L + 0x20 * k));
			return;
		}
		boolean megamodule = !mode.equals("off");
		MemoryBlock mm = currentProgram.getMemory().getBlock("megamodule");
		if (!megamodule) {
			if (mm != null) bad.append(" megamodule block made;");
			if (!getSymbols("INTMUX1", null).isEmpty() || !getSymbols("L2CFG", null).isEmpty()) bad.append(" registers named;");
		}
		else {
			megamodule(mm);
			// The device-map fixture reads INTMUX1.
			if (mode.equals("on")) referenced("INTMUX1", 0x01800104L);
		}
		switch (mode) {
			case "family" -> {
				// The C6746 and the C6748 share these.
				reg("MCBSP0", 0x01d10000L, 0x800);
				reg("UPP", 0x01e16000L, 0x1000);
				reg("TIMER3", 0x01f0d000L, 0x1000);
				reg("SPI1", 0x01f0e000L, 0x1000);
				reg("SYSCFG1", 0x01e2c000L, 0x1000);
				reg("EMIFA_CTRL", 0x68000000L, 0x8000);
				reg("DDR2_CTRL", 0xb0000000L, 0x8000);
				// On-chip memory at its second address alone: the code uses no local address.
				mem("L2RAM_GLOBAL", 0x11800000L, 0x40000, true);
				mem("L2ROM_GLOBAL", 0x11700000L, 0x100000, false);
				none("L2RAM", "L2ROM");
				mem("DDR2", 0xc0000000L, 0x10000000L, true);
				// SDCR is written through EMIFA's base.
				mem("EMIFA_SDRAM", 0x40000000L, 0x20000000L, true);
				// The C6746 lacks these.
				none("SATA", "LCDC", "USB1", "ONCHIP_RAM", "EMIFB_CTRL", "MCASP1_CTRL");
				// CS2 is read (around the board block), CS3's configuration register is addressed;
				// CS4 nothing, CS5 only a constant built in it.
				reg("EMIFA_CS2", 0x60001000L, 0x1fff000);
				reg("EMIFA_CS3", 0x62000000L, 0x2000000);
				none("EMIFA_CS4", "EMIFA_CS5");
				// Registers by SPRUH79C: SYSCFG0 and 1, PSC0 (16 modules) and PSC1 (32), PLLC0 and
				// 1, GPIO, Timer0..3.
				label("SYSCFG0_KICK0R", 0x01c14038L);
				label("SYSCFG0_CHIPREVIDR", 0x01c14024L);
				label("SYSCFG0_CFGCHIP4", 0x01c1418cL);
				label("SYSCFG1_PWRDN", 0x01e2c018L);
				label("PSC0_MDCTL15", 0x01c10a3cL);
				label("PSC1_MDSTAT31", 0x01e2787cL);
				label("PLLC0_RSCTRL", 0x01c110e8L);
				label("PLLC0_PLLDIV7", 0x01c1116cL);
				label("PLLC1_PLLM", 0x01e1a110L);
				label("GPIO_INTSTAT8", 0x01e260d4L);
				label("TIMER3_CMP7", 0x01f0d07cL);
				base("GPIO", 0x01e26000L);
				base("UART1", 0x01d0c000L);
				label("GPIO_REVID", 0x01e26000L);
				unnamed("PSC0_MDCTL16", "PLLC1_PREDIV", "PLLC1_PLLDIV4");
				peripherals(371);
				// The other peripherals: PaRAM and shadow regions; registers that share an address;
				// USB endpoints and queues; the FIFO control blocks; registers the manual misprints.
				label("EDMA3_CC0_PARAM127_CCNT", 0x01c04ffcL);
				label("EDMA3_CC1_SHADOW3_QSECR", 0x01e32694L);
				label("EDMA3_TC2_DFMPPRXY3", 0x01e383d4L);
				label("UART1_RBR", 0x01d0c000L);
				label("UART1_THR", 0x01d0c000L);
				label("USB0_EP4_HOST_RXINTERVAL", 0x01e0054dL);
				label("USB0_QSTATC63", 0x01e06bf8L);
				label("MCBSP0_FIFO_CTRL_RFIFOSTS", 0x01d1081cL);
				label("MCASP0_CTRL_PDSET", 0x01d0001cL);
				label("VPIF_C1VCFG0", 0x01e170b0L);
				label("MPU2_PROG7_MPEAR", 0x01e15264L);
				label("EHRPWM1_PCCTL", 0x01f0203cL);
				label("HRPWM0_HRCNFG", 0x01f01040L);
				label("DDR2_CTRL_DRPYC1R", 0xb00000e4L);
				label("SPI1_INTVEC1", 0x01f0e064L);
				// SATA is the C6748's alone; eQEP, EMIFB and McASP1 the C6745/C6747's.
				unnamed("SATA_P0PHYSR", "EQEP0_QPOSCNT", "EMIFB_CTRL_SDCFG", "MCASP1_CTRL_REV");
				labels(4302);
			}
			case "c6747" -> {
				reg("MCASP2_CTRL", 0x01d08000L, 0x1000);
				reg("SPI1", 0x01e12000L, 0x1000);
				reg("LCDC", 0x01e13000L, 0x1000);
				reg("USB1", 0x01e25000L, 0x1000);
				reg("EQEP1", 0x01f0a000L, 0x1000);
				reg("EMIFB_CTRL", 0xb0000000L, 0x8000);
				mem("EMIFB_SDRAM", 0xc0000000L, 0x10000000L, true);
				mem("ONCHIP_RAM", 0x80000000L, 0x20000, true);
				none("SYSCFG1", "MCBSP0", "DDR2", "DDR2_CTRL", "EMIFA_CS2");
				// The image is L2 RAM at its second address; the rest of it is filled. The code
				// neither reads nor writes the local address, so in Auto it is not mapped onto it.
				mem("L2RAM_GLOBAL", 0x11800100L, 0x40000 - 0x100, true);
				none("L2RAM");
				// Registers by SPRUH91D: its name for the silicon revision register, OCSEL and
				// OSCDIV (which the C6745 lacks), no RSCTRL.
				label("SYSCFG0_CHIPREVID", 0x01c14024L);
				label("PLLC0_OCSEL", 0x01c11104L);
				label("PLLC0_OSCDIV", 0x01c11124L);
				label("GPIO_DIR01", 0x01e26010L);
				unnamed("PLLC0_RSCTRL", "SYSCFG0_CHIPREVIDR");
				peripherals(297);
				label("EQEP1_QCPRDLAT", 0x01f0a040L);
				label("EMIFB_CTRL_SDCFG", 0xb0000008L);
				label("MCASP2_AFIFO_AFIFOREV", 0x01d09000L);
				label("SPI1_SPIFMT3", 0x01e1205cL);
				unnamed("DDR2_CTRL_SDCR", "MCBSP0_DRR", "VPIF_REVID", "EDMA3_CC1_CCCFG");
				labels(3152);
			}
			case "weak" -> {
				none("UART0", "I2C0", "SYSCFG0", "L2RAM", "DDR2");
				peripherals(0);
				labels(0);
			}
			case "unlock", "refs" -> {
				if (mode.equals("refs")) {
					// The small integer's load: the first propagation pass reads it from 2000h, before
					// any block is made; the second pass must not take that away.
					referenced("2000h", 0x2000L);
					// The code reads L2 RAM at its local address: made there, the second mapped onto it.
					mem("L2RAM", 0x00800000L, 0x10000, true);
					mapped("L2RAM_GLOBAL", 0x11800000L, 0x10000, 0x00800000L);
				}
				// All five devices: what they share, named where both manuals agree.
				reg("SYSCFG0", 0x01c14000L, 0x1000);
				reg("TIMER1", 0x01c21000L, 0x1000);
				none("SYSCFG1", "PLLC1", "TIMER2", "TIMER3");
				label("SYSCFG0_KICK1R", 0x01c1403cL);
				label("PLLC0_PLLM", 0x01c11110L);
				label("PSC1_MDCTL31", 0x01e27a7cL);
				label("TIMER1_INTCTLSTAT", 0x01c21044L);
				unnamed("SYSCFG0_CHIPREVIDR", "SYSCFG0_CHIPREVID", "PLLC0_RSCTRL", "PLLC0_OCSEL", "PLLC0_OSCDIV");
				peripherals(294);
				// Blocks every device has; not SPI1, which the families place apart, nor USB0.
				label("EDMA3_CC0_PARAM0_OPT", 0x01c04000L);
				label("UART0_LSR", 0x01c42014L);
				label("EMIFA_CTRL_NANDERRVAL2", 0x680000dcL);
				unnamed("SPI1_SPIGCR0", "USB0_REVID", "SPI0_SPIGCR0");
				labels(1933);
			}
			case "callback" -> {
				// The callback passed by address: code and a function, though its first word read
				// as a value is in the megamodule block, at no register.
				var at = toAddr(0x1200L);
				if (getInstructionAt(at) == null) bad.append(" no instruction at 1200;");
				var data = getDataContaining(at);
				if (data != null && data.isDefined()) bad.append(" data at 1200: " + data.getDataType().getName() + ";");
				if (getFunctionAt(at) == null) bad.append(" no function at 1200;");
				if (currentProgram.getReferenceManager().hasReferencesTo(toAddr(0x01830028L))) bad.append(" a reference to 01830028;");
			}
			case "pointer" -> {
				// A register's address passed by address: a pointer to it, no code.
				var at = toAddr(0x1400L);
				if (getInstructionContaining(at) != null) bad.append(" an instruction at 1400;");
				var data = getDataAt(at);
				if (data == null || !data.isPointer()) bad.append(" no pointer at 1400: " + (data == null ? "none" : data.getDataType().getName()) + ";");
				boolean refers = false;
				for (var r : getReferencesFrom(at))
					refers |= r.getToAddress().getOffset() == 0x01840000L;
				if (!refers) bad.append(" 1400 does not refer to L2CFG;");
			}
			case "option" -> {
				// A device chosen by the option: both addresses, as in Auto where the code uses the local.
				mem("L2RAM", 0x00800000L, 0x10000, true);
				mapped("L2RAM_GLOBAL", 0x11800000L, 0x10000, 0x00800000L);
				reg("SPI1", 0x01f0e000L, 0x1000);
				reg("SYSCFG0", 0x01c14000L, 0x1000);
				// No SDCR written: no EMIFA SDRAM, though the device has it.
				none("SPI0", "MMCSD0", "UART1", "MCBSP0", "EMIFA_CS2", "EMIFA_CS3", "EMIFA_CS5", "EMIFA_SDRAM");
				mem("EMIFA_CS4", 0x64000000L, 0x2000000, true);
				label("PLLC1_EMUCNT1", 0x01e1a1f4L);
				peripherals(323);
				label("MCBSP1_XCERE3", 0x01d1103cL);
				unnamed("MCBSP0_DRR", "USB0_REVID", "UART1_RBR");
				labels(3299);
			}
			case "dm6446" -> {
				// SPRS283H Tables 2-3 and 2-4.
				mem("L2RAM", 0x00800000L, 0x10000, true);
				mapped("L2RAM_GLOBAL", 0x11800000L, 0x10000, 0x00800000L);
				mem("L1PRAM", 0x00e08000L, 0x8000, true);
				mem("L1DRAM", 0x00f04000L, 0xc000, true);
				mapped("L1DRAM_CACHE_GLOBAL", 0x11f10000L, 0x8000, 0x00f10000L);
				reg("DDR2_CTRL", 0x20000000L, 0x8000);
				reg("EDMA3_CC0", 0x01c00000L, 0x10000);
				reg("SYSTEM", 0x01c40000L, 0x800);
				reg("PLLC1", 0x01c40800L, 0x400);
				reg("PSC", 0x01c41000L, 0x1000);
				reg("VICP_CFG", 0x01cc0000L, 0x20000);
				reg("VICP", 0x11100000L, 0x100000);
				reg("MMCSD", 0x01e10000L, 0x10000);
				// The C674x's blocks, DDR2, and the VICP at its local address, are not made.
				none("DDR2", "SYSCFG0", "PSC0", "PLLC0", "MMCSD0", "SPI0", "L2ROM", "EMIFA_SDRAM");
				if (getMemoryBlock(toAddr(0x00100000L)) != null) bad.append(" a block at the VICP's local address;");
				// CS2 is read at its shadow address, CS3's configuration register speaks for both of its addresses.
				reg("EMIFA_CS2_SHADOW", 0x42000000L, 0x2000000);
				reg("EMIFA_CS3", 0x04000000L, 0x2000000);
				reg("EMIFA_CS3_SHADOW", 0x44000000L, 0x2000000);
				none("EMIFA_CS2", "EMIFA_CS4", "EMIFA_CS4_SHADOW", "EMIFA_CS5", "EMIFA_CS5_SHADOW");
				label("EDMA3_CC0_PID", 0x01c00000L);
				label("EDMA3_CC0_QUETCMAP", 0x01c00280L);
				label("EDMA3_CC0_DRAEH3", 0x01c0035cL);
				label("EDMA3_CC0_ICRH", 0x01c01074L);
				label("EDMA3_CC0_SHADOW3_QSECR", 0x01c02694L);
				label("EDMA3_CC0_PARAM127_CCNT", 0x01c04ffcL);
				label("EDMA3_TC1_DFMPPRXY3", 0x01c107d4L);
				label("UART1_THR", 0x01c20400L);
				label("UART2_PWREMU_MGMT", 0x01c20830L);
				label("I2C_ICPID2", 0x01c21038L);
				label("TIMER0_TIM12", 0x01c21410L);
				label("PWM2_PH1D", 0x01c22818L);
				label("SYSTEM_VDD3P3V_PWDN", 0x01c40048L);
				label("PLLC2_SYSTAT", 0x01c40d50L);
				label("PSC_MDCTL40", 0x01c41aa0L);
				label("SPI_INTVECT1", 0x01c66864L);
				label("GPIO_INTSTAT4", 0x01c67084L);
				label("MMCSD_MMCFIFOCTL", 0x01e10074L);
				label("DDR2_CTRL_VTPIOCR", 0x200000f0L);
				label("VICP_CFG_BUFSW", 0x01cdf900L);
				label("VICP_CFG_INTC_AERR", 0x01cdfa40L);
				label("VICP_CFG_WDATA", 0x01cdfc10L);
				label("VICP_CFG_IMX_INTR_EN", 0x01cdfd08L);
				label("VICP_CFG_VLCD_CTL", 0x01cdfe5aL);
				label("VICP_CFG_VLCD_NRBITS_THRED", 0x01cdfe8aL);
				label("VICP_CFG_SEQ_BOOT", 0x01cdff08L);
				label("VICP_IMXCMDBUF", 0x11114000L);
				base("PSC", 0x01c41000L);
				unnamed("PLLC2_PLLDIV3", "PSC_MDCTL41", "GPIO_DIR45", "SYSCFG0_REVID");
				labels(1841);
				decompiled();
			}
			case "dm6446-auto" -> {
				none("SYSTEM", "PLLC1", "PSC", "EDMA3_CC0", "GPIO", "VICP_CFG", "ASP", "EMIFA_CTRL", "EMIFA_CS3", "EMIFA_CS2_SHADOW",
					"MMCSD0", "SPI0", "L2RAM", "DDR2");
				labels(0);
			}
			default -> {}
		}
		if (bad.length() > 0) throw new AssertionError("device-map " + mode + ":" + bad);
		println("C6000_DEVICE_MAP_OK");
	}

	/** Each function of the device-map-dm6446 image returns the register by its name in the C. */
	private void decompiled() throws Exception {
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (int k = 0; k < DM6446.length; k++) {
				var function = getFunctionAt(toAddr(0x1000L + 0x20 * k));
				var results = function == null ? null : decompiler.decompileFunction(function, 30, monitor);
				String c = results == null ? "no function" : results.decompileCompleted() ? results.getDecompiledFunction().getC() : results.getErrorMessage();
				if (DM6446[k] != null && !c.contains("return " + DM6446[k] + ";") && !c.contains("= " + DM6446[k] + ";"))
					bad.append(" " + DM6446[k] + " not read by name: " + c + ";");
			}
		}
		finally {
			decompiler.dispose();
		}
	}

	/** Sets an enum analysis option by its constant's name, with the enum class of its default. */
	@SuppressWarnings({ "unchecked", "rawtypes" })
	private static void option(Options options, String name, String value) {
		Enum current = options.getEnum(name, null);
		if (current == null) throw new AssertionError("no option " + name);
		options.setEnum(name, Enum.valueOf(current.getDeclaringClass(), value));
	}

	/** Constant propagation, run again once the block is there, refers to the register at {@code at}. */
	private void referenced(String name, long at) {
		if (!currentProgram.getReferenceManager().hasReferencesTo(toAddr(at))) bad.append(" no reference to " + name + ";");
	}

	private void megamodule(MemoryBlock block) {
		if (block == null) {
			bad.append(" no megamodule block;");
			return;
		}
		if (!block.getStart().equals(toAddr(0x01800000L)) || block.getSize() != 0x50000L)
			bad.append(" block " + block.getStart() + " size " + Long.toHexString(block.getSize()) + ", want 01800000 size 50000;");
		if (!block.isVolatile()) bad.append(" block not volatile;");
		if (block.isInitialized()) bad.append(" block initialized;");
		if (block.isExecute()) bad.append(" block executable;");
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
		for (Symbol s : currentProgram.getSymbolTable().getSymbols(new AddressSet(toAddr(0x01800000L), toAddr(0x0184ffffL)), SymbolType.LABEL, true))
			named++;
		if (named != 502) bad.append(" " + named + " registers named, want 502;");
		// Left out on purpose: only on AET devices, and given outside the interrupt controller.
		if (!getSymbols("AEGMUX0", null).isEmpty()) bad.append(" AEGMUX0 named;");
	}

	private MemoryBlock block(String name, long start, long size) {
		MemoryBlock b = currentProgram.getMemory().getBlock(name);
		if (b == null) {
			bad.append(" no block " + name + ";");
			return null;
		}
		if (b.getStart().getOffset() != start || b.getSize() != size)
			bad.append(" " + name + " at " + b.getStart() + " size " + Long.toHexString(b.getSize()) + ", want " + Long.toHexString(start) + " size " + Long.toHexString(size) + ";");
		if (b.isInitialized() || b.isExecute()) bad.append(" " + name + " initialized or executable;");
		return b;
	}

	private void reg(String name, long start, long size) {
		MemoryBlock b = block(name, start, size);
		if (b != null && !b.isVolatile()) bad.append(" " + name + " not volatile;");
	}

	private void mem(String name, long start, long size, boolean write) {
		MemoryBlock b = block(name, start, size);
		if (b == null) return;
		if (b.isVolatile()) bad.append(" " + name + " volatile;");
		if (b.isWrite() != write) bad.append(" " + name + " write " + b.isWrite() + ";");
		if (b.isMapped()) bad.append(" " + name + " mapped;");
	}

	private void mapped(String name, long start, long size, long onto) {
		MemoryBlock b = currentProgram.getMemory().getBlock(name);
		if (b == null) {
			bad.append(" no block " + name + ";");
			return;
		}
		if (b.getStart().getOffset() != start || b.getSize() != size)
			bad.append(" " + name + " at " + b.getStart() + " size " + Long.toHexString(b.getSize()) + ";");
		var info = b.getSourceInfos().get(0).getMappedRange();
		if (!b.isMapped() || info.isEmpty() || info.get().getMinAddress().getOffset() != onto)
			bad.append(" " + name + " not mapped onto " + Long.toHexString(onto) + ";");
	}

	private void none(String... names) {
		for (String n : names)
			if (currentProgram.getMemory().getBlock(n) != null) bad.append(" block " + n + " made;");
	}

	private void unnamed(String... names) {
		for (String n : names)
			if (!getSymbols(n, null).isEmpty()) bad.append(" " + n + " named;");
	}

	/** The peripheral registers named: every label of a SYSCFG, PSC, PLLC, GPIO or timer block. */
	private void peripherals(int want) {
		int named = 0;
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false))
			if (s.getSymbolType() == SymbolType.LABEL && s.getName().matches("(SYSCFG[01]|PSC[01]|PLLC[01]|GPIO|TIMER[0-3])_\\w+")) named++;
		if (named != want) bad.append(" " + named + " peripheral registers named, want " + want + ";");
	}

	/**
	 * Every register name the device map gives: the labels in its volatile blocks but the
	 * megamodule, and but each block's own name at its base (base).
	 */
	private void labels(int want) {
		int named = 0;
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
			MemoryBlock b = currentProgram.getMemory().getBlock(s.getAddress());
			if (s.getSymbolType() == SymbolType.LABEL && s.getSource() == SourceType.ANALYSIS && b != null && b.isVolatile() &&
				!b.getName().equals("megamodule") && !s.getName().equals(b.getName())) named++;
		}
		if (named != want) bad.append(" " + named + " names in peripheral blocks, want " + want + ";");
	}

	/** The block's own name, the primary label at its base, ahead of the register there. */
	private void base(String name, long at) {
		Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(toAddr(at));
		if (s == null || !s.getName().equals(name)) bad.append(" primary at " + Long.toHexString(at) + " " + s + ", want " + name + ";");
	}

	private void label(String name, long at) {
		var found = getSymbols(name, null);
		if (found.size() != 1 || found.get(0).getAddress().getOffset() != at)
			bad.append(" " + name + " at " + (found.isEmpty() ? "nowhere" : found.get(0).getAddress()) + ", want " + Long.toHexString(at) + ";");
		for (Symbol s : found)
			if (s.getSource() != SourceType.ANALYSIS) bad.append(" " + name + " source " + s.getSource() + ";");
	}
}
