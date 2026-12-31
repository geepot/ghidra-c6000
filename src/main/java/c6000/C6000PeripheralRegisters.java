// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.Map;
import java.util.TreeMap;

/**
 * The register names of the C674x devices' peripheral blocks ({@link C6000DeviceMaps}), by offset
 * from the block's start, from the register tables of the technical reference manuals: SPRUH79C
 * for the C6742, C6746 and C6748, SPRUH91D for the C6745 and C6747, and for the DM6446 the DM644x
 * peripheral guides ({@link #dm6446}). Each name carries its
 * block's name, as SYSCFG0_KICK0R or TIMER1_TCR, since the peripherals share register names.
 * Registers that share an address (a read-only and a write-only register, or one per mode) are
 * given as one entry, their names apart by '/', the first the manual's first.
 * <p>
 * Blocks that hold data rather than registers (the McASP and McBSP data ports, the EMAC control
 * module RAM) get no names. The PaRAM of EDMA3 channel controllers is named by set and entry.
 * <p>
 * The two C674x manuals give the same layouts but for the rows noted where they are built; a register
 * that one device lacks, or that the manuals name differently, is named only on the devices that
 * have it by that name ({@link #shared}).
 */
final class C6000PeripheralRegisters {
	private C6000PeripheralRegisters() {
	}

	/** The registers of the block {@code block} on {@code device} (one device bit), by offset; empty if none are known. */
	static Map<Long, String> of(String block, int device) {
		Map<Long, String> r = new TreeMap<>();
		if (device == C6000DeviceMaps.DM6446) dm6446(r, block);
		else switch (block) {
			case "SYSCFG0" -> syscfg0(r, device);
			case "SYSCFG1" -> {
				if (!c6745Family(device)) syscfg1(r);
			}
			case "PSC0" -> psc(r, 16);
			case "PSC1" -> psc(r, 32);
			case "PLLC0" -> pllc(r, true, device);
			case "PLLC1" -> {
				if (!c6745Family(device)) pllc(r, false, device);
			}
			case "GPIO" -> gpio(r, "01", "23", "45", "67", "8");
			case "TIMER0", "TIMER1", "TIMER2", "TIMER3" -> timer(r);
			case "EDMA3_CC0", "EDMA3_CC1" -> edma3cc(r);
			case "EDMA3_TC0", "EDMA3_TC1", "EDMA3_TC2" -> edma3tc(r);
			case "I2C0", "I2C1" -> i2c(r);
			case "RTC" -> rtc(r);
			case "MMCSD0", "MMCSD1" -> mmcsd(r);
			case "SPI0", "SPI1" -> spi(r);
			case "UART0", "UART1", "UART2" -> uart(r);
			case "MCASP0_CTRL", "MCASP1_CTRL", "MCASP2_CTRL" -> mcasp(r);
			case "MCASP0_AFIFO", "MCASP1_AFIFO", "MCASP2_AFIFO" -> fifo(r, "AFIFOREV");
			case "MCBSP0", "MCBSP1" -> mcbsp(r);
			case "MCBSP0_FIFO_CTRL", "MCBSP1_FIFO_CTRL" -> fifo(r, "BFIFOREV");
			case "USB0" -> usb0(r);
			case "USB1" -> usb1(r);
			case "UHPI" -> hpi(r);
			case "LCDC" -> lcdc(r);
			case "MPU1" -> mpu(r, false);
			case "MPU2" -> mpu(r, true);
			case "UPP" -> upp(r);
			case "VPIF" -> vpif(r);
			case "SATA" -> sata(r);
			case "EMAC_CM" -> emacControl(r);
			case "EMAC" -> emac(r);
			case "MDIO" -> mdio(r);
			case "EHRPWM0", "EHRPWM1", "EHRPWM2" -> epwm(r);
			case "HRPWM0", "HRPWM1", "HRPWM2" -> r.put(0x40L, "HRCNFG");
			case "ECAP0", "ECAP1", "ECAP2" -> ecap(r);
			case "EQEP0", "EQEP1" -> eqep(r);
			case "EMIFA_CTRL" -> emifa(r);
			case "DDR2_CTRL" -> ddr2(r);
			case "EMIFB_CTRL" -> emifb(r);
			default -> {
			}
		}
		Map<Long, String> named = new TreeMap<>();
		r.forEach((offset, names) -> named.put(offset, block + "_" + names.replace("/", "/" + block + "_")));
		return named;
	}

	/** The registers of {@code block} that every device in {@code devices} has, by the same name at the same offset. */
	static Map<Long, String> shared(String block, int devices) {
		Map<Long, String> common = null;
		for (int d = 1; d <= C6000DeviceMaps.EVERY; d <<= 1) {
			if ((devices & d) == 0) continue;
			Map<Long, String> each = of(block, d);
			if (common == null) common = new TreeMap<>(each);
			else common.entrySet().removeIf(e -> !e.getValue().equals(each.get(e.getKey())));
		}
		return common == null ? Map.of() : common;
	}

	private static boolean c6745Family(int device) {
		return (device & (C6000DeviceMaps.C6745 | C6000DeviceMaps.C6747)) != 0;
	}

	/**
	 * SYSCFG0: SPRUH79C Table 10-3, SPRUH91D Table 10-4 (there SYSCFG, at the same address). The
	 * die identification registers are internal-use only. SPRUH79C calls the silicon revision
	 * register CHIPREVIDR, SPRUH91D CHIPREVID.
	 */
	private static void syscfg0(Map<Long, String> r, int device) {
		r.put(0x000L, "REVID");
		family(r, 0x008L, "DIEIDR", 0, 4);
		r.put(0x018L, "DEVIDR0");
		words(r, 0x020L, "BOOTCFG", c6745Family(device) ? "CHIPREVID" : "CHIPREVIDR");
		words(r, 0x038L, "KICK0R", "KICK1R");
		r.put(0x044L, "HOST1CFG");
		// Interrupt raw status/set, enable status/clear, enable set and clear; end of interrupt;
		// fault address and status.
		words(r, 0x0e0L, "IRAWSTAT", "IENSTAT", "IENSET", "IENCLR", "EOI", "FLTADDRR", "FLTSTAT");
		family(r, 0x110L, "MSTPRI", 0, 3);
		family(r, 0x120L, "PINMUX", 0, 20);
		words(r, 0x170L, "SUSPSRC", "CHIPSIG", "CHIPSIG_CLR");
		family(r, 0x17cL, "CFGCHIP", 0, 5);
	}

	/** SYSCFG1: SPRUH79C Table 10-4; the C6745 and C6747 have no SYSCFG1. */
	private static void syscfg1(Map<Long, String> r) {
		words(r, 0x000L, "VTPIO_CTL", "DDR_SLEW", "DEEPSLEEP", "PUPD_ENA", "PUPD_SEL", "RXACTIVE", "PWRDN");
	}

	/**
	 * A power and sleep controller: SPRUH79C and SPRUH91D Tables 8-6 (PSC0, modules 0-15) and 8-7
	 * (PSC1, modules 0-31): the error registers, power domains 0 and 1, a status and a control
	 * register per module.
	 */
	private static void psc(Map<Long, String> r, int modules) {
		r.put(0x000L, "REVID");
		r.put(0x018L, "INTEVAL");
		r.put(0x040L, "MERRPR0");
		r.put(0x050L, "MERRCR0");
		r.put(0x060L, "PERRPR");
		r.put(0x068L, "PERRCR");
		r.put(0x120L, "PTCMD");
		r.put(0x128L, "PTSTAT");
		family(r, 0x200L, "PDSTAT", 0, 2);
		family(r, 0x300L, "PDCTL", 0, 2);
		family(r, 0x400L, "PDCFG", 0, 2);
		family(r, 0x800L, "MDSTAT", 0, modules);
		family(r, 0xa00L, "MDCTL", 0, modules);
	}

	/**
	 * A PLL controller: SPRUH79C Tables 7-2 (PLLC0) and 7-3 (PLLC1), SPRUH91D Table 7-2 (its one
	 * PLLC). PLLC1 lacks the reset registers, the pre-divider and PLLDIV4..7. SPRUH91D has no
	 * RSCTRL, and notes that the C6745 does not support OCSEL and OSCDIV.
	 */
	private static void pllc(Map<Long, String> r, boolean first, int device) {
		boolean c6745 = (device & C6000DeviceMaps.C6745) != 0;
		r.put(0x000L, "REVID");
		if (first) {
			r.put(0x0e4L, "RSTYPE");
			if (!c6745Family(device)) r.put(0x0e8L, "RSCTRL");
		}
		r.put(0x100L, "PLLCTL");
		if (!c6745) r.put(0x104L, "OCSEL");
		r.put(0x110L, "PLLM");
		if (first) r.put(0x114L, "PREDIV");
		words(r, 0x118L, "PLLDIV1", "PLLDIV2", "PLLDIV3");
		if (!c6745) r.put(0x124L, "OSCDIV");
		r.put(0x128L, "POSTDIV");
		words(r, 0x138L, "PLLCMD", "PLLSTAT", "ALNCTL", "DCHANGE", "CKEN", "CKSTAT", "SYSTAT");
		if (first) family(r, 0x160L, "PLLDIV", 4, 4);
		family(r, 0x1f0L, "EMUCNT", 0, 2);
	}

	/**
	 * GPIO: SPRUH79C Table 19-2, SPRUH91D Table 20-2. Ten registers per pair of 16-bit banks, the
	 * pairs 01, 23, 45 and 67, and bank 8 alone.
	 */
	private static void gpio(Map<Long, String> r, String... banks) {
		r.put(0x00L, "REVID");
		r.put(0x08L, "BINTEN");
		String[] regs = { "DIR", "OUT_DATA", "SET_DATA", "CLR_DATA", "IN_DATA", "SET_RIS_TRIG", "CLR_RIS_TRIG",
			"SET_FAL_TRIG", "CLR_FAL_TRIG", "INTSTAT" };
		for (int k = 0; k < banks.length; k++)
			for (int j = 0; j < regs.length; j++) r.put(0x10L + 0x28L * k + 4L * j, regs[j] + banks[k]);
	}

	/** A 64-bit timer: SPRUH79C Table 29-8, SPRUH91D Table 28-8. */
	private static void timer(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "EMUMGT", "GPINTGPEN", "GPDATGPDIR", "TIM12", "TIM34", "PRD12", "PRD34", "TCR", "TGCR", "WDTCR");
		words(r, 0x34L, "REL12", "REL34", "CAP12", "CAP34", "INTCTLSTAT");
		family(r, 0x60L, "CMP", 0, 8);
	}

	/**
	 * An EDMA3 channel controller: SPRUH79C Table 16-23, SPRUH91D Table 16-20. The global
	 * registers; the DMA channel registers at 1000h, and again for each of the four shadow regions
	 * (DRAE0..3) at 2000h + 200h × n (SPRUH79C Figure 16-11; the tables list regions 0 and 1), as
	 * SHADOWn_ER; the PaRAM, 128 sets of eight entries at 4000h (SPRUH79C Table 16-14, SPRUH91D
	 * Table 16-11), as PARAMn_OPT.
	 */
	private static void edma3cc(Map<Long, String> r) {
		words(r, 0x000L, "REVID", "CCCFG");
		family(r, 0x200L, "QCHMAP", 0, 8);
		family(r, 0x240L, "DMAQNUM", 0, 4);
		r.put(0x260L, "QDMAQNUM");
		r.put(0x284L, "QUEPRI");
		r.put(0x300L, "EMR");
		r.put(0x308L, "EMCR");
		words(r, 0x310L, "QEMR", "QEMCR", "CCERR", "CCERRCLR", "EEVAL");
		for (int k = 0; k < 4; k++) {
			r.put(0x340L + 8L * k, "DRAE" + k);
			r.put(0x380L + 4L * k, "QRAE" + k);
		}
		family(r, 0x400L, "Q0E", 0, 16);
		family(r, 0x440L, "Q1E", 0, 16);
		family(r, 0x600L, "QSTAT", 0, 2);
		r.put(0x620L, "QWMTHRA");
		r.put(0x640L, "CCSTAT");
		channels(r, 0x1000L, "");
		for (int k = 0; k < 4; k++) channels(r, 0x2000L + 0x200L * k, "SHADOW" + k + "_");
		String[] entries = { "OPT", "SRC", "A_B_CNT", "DST", "SRC_DST_BIDX", "LINK_BCNTRLD", "SRC_DST_CIDX", "CCNT" };
		for (int set = 0; set < 128; set++)
			for (int k = 0; k < entries.length; k++) r.put(0x4000L + 0x20L * set + 4L * k, "PARAM" + set + "_" + entries[k]);
	}

	/** The DMA and QDMA channel registers of the EDMA3CC, globally or in a shadow region. */
	private static void channels(Map<Long, String> r, long at, String prefix) {
		String[] dma = { "ER", null, "ECR", null, "ESR", null, "CER", null, "EER", null, "EECR", null, "EESR", null, "SER", null,
			"SECR", null, null, null, "IER", null, "IECR", null, "IESR", null, "IPR", null, "ICR", null, "IEVAL" };
		for (int k = 0; k < dma.length; k++)
			if (dma[k] != null) r.put(at + 4L * k, prefix + dma[k]);
		String[] qdma = { "QER", "QEER", "QEECR", "QEESR", "QSER", "QSECR" };
		for (int k = 0; k < qdma.length; k++) r.put(at + 0x80L + 4L * k, prefix + qdma[k]);
	}

	/**
	 * An EDMA3 transfer controller: SPRUH79C Table 16-64, SPRUH91D Table 16-61. The source and
	 * destination active registers, and four destination FIFO register sets of 40h each.
	 */
	private static void edma3tc(Map<Long, String> r) {
		words(r, 0x000L, "REVID", "TCCFG");
		r.put(0x100L, "TCSTAT");
		words(r, 0x120L, "ERRSTAT", "ERREN", "ERRCLR", "ERRDET", "ERRCMD");
		r.put(0x140L, "RDRATE");
		words(r, 0x240L, "SAOPT", "SASRC", "SACNT", "SADST", "SABIDX", "SAMPPRXY", "SACNTRLD", "SASRCBREF", "SADSTBREF");
		words(r, 0x280L, "DFCNTRLD", "DFSRCBREF", "DFDSTBREF");
		for (int k = 0; k < 4; k++)
			words(r, 0x300L + 0x40L * k, "DFOPT" + k, "DFSRC" + k, "DFCNT" + k, "DFDST" + k, "DFBIDX" + k, "DFMPPRXY" + k);
	}

	/** I2C: SPRUH79C Table 21-4, SPRUH91D Table 22-4. */
	private static void i2c(Map<Long, String> r) {
		words(r, 0x00L, "ICOAR", "ICIMR", "ICSTR", "ICCLKL", "ICCLKH", "ICCNT", "ICDRR", "ICSAR", "ICDXR", "ICMDR", "ICIVR",
			"ICEMDR", "ICPSC", "REVID1", "REVID2", "ICDMAC");
		words(r, 0x48L, "ICPFUNC", "ICPDIR", "ICPDIN", "ICPDOUT", "ICPDSET", "ICPDCLR");
	}

	/** RTC: SPRUH79C and SPRUH91D Table 26-2. */
	private static void rtc(Map<Long, String> r) {
		words(r, 0x00L, "SECOND", "MINUTE", "HOUR", "DAY", "MONTH", "YEAR", "DOTW");
		words(r, 0x20L, "ALARMSECOND", "ALARMMINUTE", "ALARMHOUR", "ALARMDAY", "ALARMMONTH", "ALARMYEAR");
		words(r, 0x40L, "CTRL", "STATUS", "INTERRUPT", "COMPLSB", "COMPMSB", "OSC");
		family(r, 0x60L, "SCRATCH", 0, 3);
		words(r, 0x6cL, "KICK0R", "KICK1R");
	}

	/** MMC/SD: SPRUH79C and SPRUH91D Table 25-5. */
	private static void mmcsd(Map<Long, String> r) {
		words(r, 0x00L, "MMCCTL", "MMCCLK", "MMCST0", "MMCST1", "MMCIM", "MMCTOR", "MMCTOD", "MMCBLEN", "MMCNBLK", "MMCNBLC",
			"MMCDRR", "MMCDXR", "MMCCMD", "MMCARGHL", "MMCRSP01", "MMCRSP23", "MMCRSP45", "MMCRSP67", "MMCDRSP");
		r.put(0x50L, "MMCCIDX");
		words(r, 0x64L, "SDIOCTL", "SDIOST0", "SDIOIEN", "SDIOIST", "MMCFIFOCTL");
	}

	/** SPI: SPRUH79C Tables 28-2 and 28-8, SPRUH91D Tables 27-2 and 27-8 (the same registers). */
	private static void spi(Map<Long, String> r) {
		words(r, 0x00L, "SPIGCR0", "SPIGCR1", "SPIINT0", "SPILVL", "SPIFLG");
		family(r, 0x14L, "SPIPC", 0, 6);
		words(r, 0x38L, "SPIDAT0", "SPIDAT1", "SPIBUF", "SPIEMU", "SPIDELAY", "SPIDEF");
		family(r, 0x50L, "SPIFMT", 0, 4);
		r.put(0x64L, "INTVEC1");
	}

	/** UART: SPRUH79C Table 30-6, SPRUH91D Table 29-6. RBR and THR, IIR and FCR share an address. */
	private static void uart(Map<Long, String> r) {
		words(r, 0x00L, "RBR/THR", "IER", "IIR/FCR", "LCR", "MCR", "LSR", "MSR", "SCR", "DLL", "DLH", "REVID1", "REVID2",
			"PWREMU_MGMT", "MDR");
	}

	/**
	 * McASP: SPRUH79C Table 23-7, SPRUH91D Table 24-7, the registers through the configuration
	 * port. PDIN is read and PDSET written at one address; DIT channel status and user data, six
 * each; sixteen serializers.
	 */
	private static void mcasp(Map<Long, String> r) {
		r.put(0x00L, "REV");
		words(r, 0x10L, "PFUNC", "PDIR", "PDOUT", "PDIN/PDSET", "PDCLR");
		words(r, 0x44L, "GBLCTL", "AMUTE", "DLBCTL", "DITCTL");
		words(r, 0x60L, "RGBLCTL", "RMASK", "RFMT", "AFSRCTL", "ACLKRCTL", "AHCLKRCTL", "RTDM", "RINTCTL", "RSTAT", "RSLOT",
			"RCLKCHK", "REVTCTL");
		words(r, 0xa0L, "XGBLCTL", "XMASK", "XFMT", "AFSXCTL", "ACLKXCTL", "AHCLKXCTL", "XTDM", "XINTCTL", "XSTAT", "XSLOT",
			"XCLKCHK", "XEVTCTL");
		family(r, 0x100L, "DITCSRA", 0, 6);
		family(r, 0x118L, "DITCSRB", 0, 6);
		family(r, 0x130L, "DITUDRA", 0, 6);
		family(r, 0x148L, "DITUDRB", 0, 6);
		family(r, 0x180L, "SRCTL", 0, 16);
		family(r, 0x200L, "XBUF", 0, 16);
		family(r, 0x280L, "RBUF", 0, 16);
	}

	/**
	 * A McASP AFIFO (SPRUH79C Table 23-9, SPRUH91D Table 24-9) or McBSP BFIFO (SPRUH79C Table
	 * 24-22) control block: its revision, then write and read FIFO control and status.
	 */
	private static void fifo(Map<Long, String> r, String revision) {
		r.put(0x00L, revision);
		words(r, 0x10L, "WFIFOCTL", "WFIFOSTS", "RFIFOCTL", "RFIFOSTS");
	}

	/** McBSP: SPRUH79C Table 24-22; the C6745 and C6747 have none. */
	private static void mcbsp(Map<Long, String> r) {
		words(r, 0x00L, "DRR", "DXR", "SPCR", "RCR", "XCR", "SRGR", "MCR", "RCERE0", "XCERE0", "PCR", "RCERE1", "XCERE1",
			"RCERE2", "XCERE2", "RCERE3", "XCERE3");
	}

	/**
	 * USB0, the OTG controller: SPRUH79C Table 33-30, SPRUH91D Table 31-30. The wrapper; the common
	 * USB registers; the indexed registers at 410h, whose names depend on the endpoint INDEX
	 * selects and on the mode; the FIFOs; the target endpoint registers of endpoints 0-4 at 480h
	 * and the control and status registers of endpoints 0-4 at 500h, as EPn_TXFUNCADDR and
	 * EPn_TXMAXP; the CPPI DMA, its scheduler, and the queue manager (memory regions 0-15, queues
	 * 0-63).
	 */
	private static void usb0(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "CTRLR", "STATR", "EMUR", "MODE", "AUTOREQ", "SRPFIXTIME", "TEARDOWN", "INTSRCR", "INTSETR",
			"INTCLRR", "INTMSKR", "INTMSKSETR", "INTMSKCLRR", "INTMASKEDR", "EOIR");
		family(r, 0x50L, "GENRNDISSZ", 1, 4);
		r.put(0x400L, "FADDR");
		r.put(0x401L, "POWER");
		r.put(0x402L, "INTRTX");
		r.put(0x404L, "INTRRX");
		r.put(0x406L, "INTRTXE");
		r.put(0x408L, "INTRRXE");
		r.put(0x40aL, "INTRUSB");
		r.put(0x40bL, "INTRUSBE");
		r.put(0x40cL, "FRAME");
		r.put(0x40eL, "INDEX");
		r.put(0x40fL, "TESTMODE");
		r.put(0x410L, "TXMAXP");
		r.put(0x412L, "PERI_CSR0/HOST_CSR0/PERI_TXCSR/HOST_TXCSR");
		r.put(0x414L, "RXMAXP");
		r.put(0x416L, "PERI_RXCSR/HOST_RXCSR");
		r.put(0x418L, "COUNT0/RXCOUNT");
		r.put(0x41aL, "HOST_TYPE0/HOST_TXTYPE");
		r.put(0x41bL, "HOST_NAKLIMIT0/HOST_TXINTERVAL");
		r.put(0x41cL, "HOST_RXTYPE");
		r.put(0x41dL, "HOST_RXINTERVAL");
		r.put(0x41fL, "CONFIGDATA");
		family(r, 0x420L, "FIFO", 0, 5);
		r.put(0x460L, "DEVCTL");
		r.put(0x462L, "TXFIFOSZ");
		r.put(0x463L, "RXFIFOSZ");
		r.put(0x464L, "TXFIFOADDR");
		r.put(0x466L, "RXFIFOADDR");
		r.put(0x46cL, "HWVERS");
		for (int ep = 0; ep < 5; ep++) {
			long at = 0x480L + 8L * ep;
			String p = "EP" + ep + "_";
			r.put(at, p + "TXFUNCADDR");
			r.put(at + 2, p + "TXHUBADDR");
			r.put(at + 3, p + "TXHUBPORT");
			r.put(at + 4, p + "RXFUNCADDR");
			r.put(at + 6, p + "RXHUBADDR");
			r.put(at + 7, p + "RXHUBPORT");
		}
		r.put(0x502L, "EP0_PERI_CSR0/EP0_HOST_CSR0");
		r.put(0x508L, "EP0_COUNT0");
		r.put(0x50aL, "EP0_HOST_TYPE0");
		r.put(0x50bL, "EP0_HOST_NAKLIMIT0");
		r.put(0x50fL, "EP0_CONFIGDATA");
		for (int ep = 1; ep < 5; ep++) {
			long at = 0x500L + 0x10L * ep;
			String p = "EP" + ep + "_";
			r.put(at, p + "TXMAXP");
			r.put(at + 2, p + "PERI_TXCSR/" + p + "HOST_TXCSR");
			r.put(at + 4, p + "RXMAXP");
			r.put(at + 6, p + "PERI_RXCSR/" + p + "HOST_RXCSR");
			r.put(at + 8, p + "RXCOUNT");
			r.put(at + 0xa, p + "HOST_TXTYPE");
			r.put(at + 0xb, p + "HOST_TXINTERVAL");
			r.put(at + 0xc, p + "HOST_RXTYPE");
			r.put(at + 0xd, p + "HOST_RXINTERVAL");
		}
		words(r, 0x1000L, "DMAREVID", "TDFDQ", "DMAEMU");
		for (int k = 0; k < 4; k++) {
			long at = 0x1800L + 0x20L * k;
			r.put(at, "TXGCR" + k);
			words(r, at + 8, "RXGCR" + k, "RXHPCRA" + k, "RXHPCRB" + k);
		}
		r.put(0x2000L, "DMA_SCHED_CTRL");
		family(r, 0x2800L, "WORD", 0, 64);
		r.put(0x4000L, "QMGRREVID");
		r.put(0x4008L, "DIVERSION");
		family(r, 0x4020L, "FDBSC", 0, 4);
		words(r, 0x4080L, "LRAM0BASE", "LRAM0SIZE", "LRAM1BASE");
		family(r, 0x4090L, "PEND", 0, 2);
		for (int k = 0; k < 16; k++) words(r, 0x5000L + 0x10L * k, "QMEMRBASE" + k, "QMEMRCTRL" + k);
		for (int k = 0; k < 64; k++) {
			r.put(0x600cL + 0x10L * k, "CTRLD" + k);
			words(r, 0x6800L + 0x10L * k, "QSTATA" + k, "QSTATB" + k, "QSTATC" + k);
		}
	}

	/** USB1, the OHCI host controller: SPRUH79C Table 32-1, SPRUH91D Table 30-1. */
	private static void usb1(Map<Long, String> r) {
		words(r, 0x00L, "HCREVISION", "HCCONTROL", "HCCOMMANDSTATUS", "HCINTERRUPTSTATUS", "HCINTERRUPTENABLE",
			"HCINTERRUPTDISABLE", "HCHCCA", "HCPERIODCURRENTED", "HCCONTROLHEADED", "HCCONTROLCURRENTED", "HCBULKHEADED",
			"HCBULKCURRENTED", "HCDONEHEAD", "HCFMINTERVAL", "HCFMREMAINING", "HCFMNUMBER", "HCPERIODICSTART", "HCLSTHRESHOLD",
			"HCRHDESCRIPTORA", "HCRHDESCRIPTORB", "HCRHSTATUS", "HCRHPORTSTATUS1", "HCRHPORTSTATUS2");
	}

	/** HPI: SPRUH79C Table 20-6, SPRUH91D Table 21-6. */
	private static void hpi(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "PWREMU_MGMT");
		words(r, 0x0cL, "GPIO_EN", "GPIO_DIR1", "GPIO_DAT1", "GPIO_DIR2", "GPIO_DAT2");
		words(r, 0x30L, "HPIC", "HPIAW", "HPIAR");
	}

	/** LCD controller: SPRUH79C Table 22-9, SPRUH91D Table 23-9. */
	private static void lcdc(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "LCD_CTRL", "LCD_STAT", "LIDD_CTRL", "LIDD_CS0_CONF", "LIDD_CS0_ADDR", "LIDD_CS0_DATA",
			"LIDD_CS1_CONF", "LIDD_CS1_ADDR", "LIDD_CS1_DATA", "RASTER_CTRL", "RASTER_TIMING_0", "RASTER_TIMING_1",
			"RASTER_TIMING_2", "RASTER_SUBPANEL");
		words(r, 0x40L, "LCDDMA_CTRL", "LCDDMA_FB0_BASE", "LCDDMA_FB0_CEILING", "LCDDMA_FB1_BASE", "LCDDMA_FB1_CEILING");
	}

	/**
	 * A memory protection unit: SPRUH79C and SPRUH91D Tables 5-6 (MPU1, six programmable ranges)
	 * and 5-7 (MPU2, a fixed range and twelve programmable ranges). Table 5-7 gives PROG7_MPEAR and
	 * PROG8_MPEAR both at 274h; the ranges are 10h apart, so PROG7_MPEAR is at 264h.
	 */
	private static void mpu(Map<Long, String> r, boolean second) {
		words(r, 0x000L, "REVID", "CONFIG");
		words(r, 0x010L, "IRAWSTAT", "IENSTAT", "IENSET", "IENCLR");
		if (second) words(r, 0x100L, "FXD_MPSAR", "FXD_MPEAR", "FXD_MPPA");
		for (int k = 1; k <= (second ? 12 : 6); k++)
			words(r, 0x200L + 0x10L * (k - 1), "PROG" + k + "_MPSAR", "PROG" + k + "_MPEAR", "PROG" + k + "_MPPA");
		words(r, 0x300L, "FLTADDRR", "FLTSTAT", "FLTCLR");
	}

	/** uPP: SPRUH79C Table 31-10. Channel I and Q DMA descriptor and status registers, three each. */
	private static void upp(Map<Long, String> r) {
		words(r, 0x00L, "UPPID", "UPPCR", "UPDLB");
		words(r, 0x10L, "UPCTL", "UPICR", "UPIVR", "UPTCR", "UPISR", "UPIER", "UPIES", "UPIEC", "UPEOI");
		family(r, 0x40L, "UPID", 0, 3);
		family(r, 0x50L, "UPIS", 0, 3);
		family(r, 0x60L, "UPQD", 0, 3);
		family(r, 0x70L, "UPQS", 0, 3);
	}

	/**
	 * VPIF: SPRUH79C Table 34-5. Channels 0 and 1 capture, 2 and 3 display; each has the same
	 * sixteen words, the display channels also their ancillary data positions and sizes. Table
	 * 34-5 misprints three channel 1 names (C1BANC, H1HCFG, and C1VCFG1 for C1VCFG0); they are
	 * named as the other channels' are.
	 */
	private static void vpif(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "C0CTRL", "C1CTRL", "C2CTRL", "C3CTRL");
		words(r, 0x20L, "INTEN", "INTSET", "INTCLR", "INTSTAT", "INTSTATCLR", "EMUCTRL", "REQSIZE");
		long[] at = { 0x40L, 0x80L, 0xc0L, 0x140L };
		for (int c = 0; c < 4; c++) {
			String p = "C" + c;
			words(r, at[c], p + "TLUMA", p + "BLUMA", p + "TCHROMA", p + "BCHROMA", p + "THANC", p + "BHANC", p + "TVANC",
				p + "BVANC");
			words(r, at[c] + 0x24, p + "IMGOFFSET", p + "HANCOFFSET", p + "HCFG", p + "VCFG0", p + "VCFG1", p + "VCFG2", p + "VSIZE");
			if (c >= 2)
				words(r, at[c] + 0x40, p + "THANCPOS", p + "THANCSIZE", p + "BHANCPOS", p + "BHANCSIZE", p + "TVANCPOS",
					p + "TVANCSIZE", p + "BVANCPOS", p + "BVANCSIZE");
		}
	}

	/** SATA: SPRUH79C Table 27-4, the global registers and port 0's. */
	private static void sata(Map<Long, String> r) {
		words(r, 0x00L, "CAP", "GHC", "IS", "PI", "VS", "CCC_CTL", "CCC_PORTS");
		words(r, 0xa0L, "BISTAFR", "BISTCR", "BISTFCTR", "BISTSR", "BISTDECR");
		r.put(0xe0L, "TIMER1MS");
		words(r, 0xe8L, "GPARAM1R", "GPARAM2R", "PPARAMR", "TESTR", "VERSIONR", "IDR");
		r.put(0x100L, "P0CLB");
		r.put(0x108L, "P0FB");
		words(r, 0x110L, "P0IS", "P0IE", "P0CMD");
		words(r, 0x120L, "P0TFD", "P0SIG", "P0SSTS", "P0SCTL", "P0SERR", "P0SACT", "P0CI", "P0SNTF");
		r.put(0x170L, "P0DMACR");
		words(r, 0x178L, "P0PHYCR", "P0PHYSR");
	}

	/**
	 * EMAC control module: SPRUH79C and SPRUH91D Table 17-8. Interrupt enables, statuses and
	 * pacing limits for cores 0-2.
	 */
	private static void emacControl(Map<Long, String> r) {
		r.put(0x00L, "REVID");
		r.put(0x04L, "SOFTRESET");
		r.put(0x0cL, "INTCONTROL");
		for (int c = 0; c < 3; c++) {
			String p = "C" + c;
			words(r, 0x10L + 0x10L * c, p + "RXTHRESHEN", p + "RXEN", p + "TXEN", p + "MISCEN");
			words(r, 0x40L + 0x10L * c, p + "RXTHRESHSTAT", p + "RXSTAT", p + "TXSTAT", p + "MISCSTAT");
			words(r, 0x70L + 8L * c, p + "RXIMAX", p + "TXIMAX");
		}
	}

	/**
	 * EMAC: SPRUH79C and SPRUH91D Table 17-37. Control and interrupt registers; receive flow
	 * thresholds and free buffer counts per channel; MAC registers; statistics; the head
	 * descriptor and completion pointers of transmit and receive channels 0-7.
	 */
	private static void emac(Map<Long, String> r) {
		words(r, 0x000L, "TXREVID", "TXCONTROL", "TXTEARDOWN");
		words(r, 0x010L, "RXREVID", "RXCONTROL", "RXTEARDOWN");
		words(r, 0x080L, "TXINTSTATRAW", "TXINTSTATMASKED", "TXINTMASKSET", "TXINTMASKCLEAR", "MACINVECTOR", "MACEOIVECTOR");
		words(r, 0x0a0L, "RXINTSTATRAW", "RXINTSTATMASKED", "RXINTMASKSET", "RXINTMASKCLEAR", "MACINTSTATRAW",
			"MACINTSTATMASKED", "MACINTMASKSET", "MACINTMASKCLEAR");
		words(r, 0x100L, "RXMBPENABLE", "RXUNICASTSET", "RXUNICASTCLEAR", "RXMAXLEN", "RXBUFFEROFFSET", "RXFILTERLOWTHRESH");
		for (int k = 0; k < 8; k++) {
			r.put(0x120L + 4L * k, "RX" + k + "FLOWTHRESH");
			r.put(0x140L + 4L * k, "RX" + k + "FREEBUFFER");
			r.put(0x600L + 4L * k, "TX" + k + "HDP");
			r.put(0x620L + 4L * k, "RX" + k + "HDP");
			r.put(0x640L + 4L * k, "TX" + k + "CP");
			r.put(0x660L + 4L * k, "RX" + k + "CP");
		}
		words(r, 0x160L, "MACCONTROL", "MACSTATUS", "EMCONTROL", "FIFOCONTROL", "MACCONFIG", "SOFTRESET");
		words(r, 0x1d0L, "MACSRCADDRLO", "MACSRCADDRHI", "MACHASH1", "MACHASH2", "BOFFTEST", "TPACETEST", "RXPAUSE", "TXPAUSE");
		words(r, 0x200L, "RXGOODFRAMES", "RXBCASTFRAMES", "RXMCASTFRAMES", "RXPAUSEFRAMES", "RXCRCERRORS", "RXALIGNCODEERRORS",
			"RXOVERSIZED", "RXJABBER", "RXUNDERSIZED", "RXFRAGMENTS", "RXFILTERED", "RXQOSFILTERED", "RXOCTETS", "TXGOODFRAMES",
			"TXBCASTFRAMES", "TXMCASTFRAMES", "TXPAUSEFRAMES", "TXDEFERRED", "TXCOLLISION", "TXSINGLECOLL", "TXMULTICOLL",
			"TXEXCESSIVECOLL", "TXLATECOLL", "TXUNDERRUN", "TXCARRIERSENSE", "TXOCTETS", "FRAME64", "FRAME65T127",
			"FRAME128T255", "FRAME256T511", "FRAME512T1023", "FRAME1024TUP", "NETOCTETS", "RXSOFOVERRUNS", "RXMOFOVERRUNS",
			"RXDMAOVERRUNS");
		words(r, 0x500L, "MACADDRLO", "MACADDRHI", "MACINDEX");
	}

	/** MDIO: SPRUH79C and SPRUH91D Table 17-22. */
	private static void mdio(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "CONTROL", "ALIVE", "LINK", "LINKINTRAW", "LINKINTMASKED");
		words(r, 0x20L, "USERINTRAW", "USERINTMASKED", "USERINTMASKSET", "USERINTMASKCLEAR");
		words(r, 0x80L, "USERACCESS0", "USERPHYSEL0", "USERACCESS1", "USERPHYSEL1");
	}

	/**
	 * An ePWM: SPRUH79C Tables 15-51 to 15-84, SPRUH91D Tables 14-51 to 14-84 (and Tables 15-1,
	 * 14-1), sixteen-bit registers. TBPHSHR and CMPAHR belong to the HRPWM extension; its HRCNFG
	 * is at 1040h, in the HRPWM block that follows.
	 */
	private static void epwm(Map<Long, String> r) {
		String[] regs = { "TBCTL", "TBSTS", "TBPHSHR", "TBPHS", "TBCNT", "TBPRD", null, "CMPCTL", "CMPAHR", "CMPA", "CMPB",
			"AQCTLA", "AQCTLB", "AQSFRC", "AQCSFRC", "DBCTL", "DBRED", "DBFED", "TZSEL", null, "TZCTL", "TZEINT", "TZFLG",
			"TZCLR", "TZFRC", "ETSEL", "ETPS", "ETFLG", "ETCLR", "ETFRC", "PCCTL" };
		for (int k = 0; k < regs.length; k++)
			if (regs[k] != null) r.put(2L * k, regs[k]);
	}

	/** An eCAP: SPRUH79C Table 14-13, SPRUH91D Table 13-13. */
	private static void ecap(Map<Long, String> r) {
		words(r, 0x00L, "TSCTR", "CTRPHS", "CAP1", "CAP2", "CAP3", "CAP4");
		String[] control = { "ECCTL1", "ECCTL2", "ECEINT", "ECFLG", "ECCLR", "ECFRC" };
		for (int k = 0; k < control.length; k++) r.put(0x28L + 2L * k, control[k]);
		r.put(0x5cL, "REVID");
	}

	/** An eQEP: SPRUH91D Table 15-2; the C6745 and C6747 only. Thirty-two-bit, then sixteen-bit registers. */
	private static void eqep(Map<Long, String> r) {
		words(r, 0x00L, "QPOSCNT", "QPOSINIT", "QPOSMAX", "QPOSCMP", "QPOSILAT", "QPOSSLAT", "QPOSLAT", "QUTMR", "QUPRD");
		String[] half = { "QWDTMR", "QWDPRD", "QDECCTL", "QEPCTL", "QCAPCTL", "QPOSCTL", "QEINT", "QFLG", "QCLR", "QFRC", "QEPSTS",
			"QCTMR", "QCPRD", "QCTMRLAT", "QCPRDLAT" };
		for (int k = 0; k < half.length; k++) r.put(0x24L + 2L * k, half[k]);
		r.put(0x5cL, "REVID");
	}

	/** EMIFA: SPRUH79C and SPRUH91D Table 18-48. */
	private static void emifa(Map<Long, String> r) {
		words(r, 0x00L, "MIDR", "AWCC", "SDCR", "SDRCR", "CE2CFG", "CE3CFG", "CE4CFG", "CE5CFG", "SDTIMR");
		r.put(0x3cL, "SDSRETR");
		words(r, 0x40L, "INTRAW", "INTMSK", "INTMSKSET", "INTMSKCLR");
		words(r, 0x60L, "NANDFCR", "NANDFSR");
		words(r, 0x70L, "NANDF1ECC", "NANDF2ECC", "NANDF3ECC", "NANDF4ECC");
		r.put(0xbcL, "NAND4BITECCLOAD");
		family(r, 0xc0L, "NAND4BITECC", 1, 4);
		words(r, 0xd0L, "NANDERRADD1", "NANDERRADD2", "NANDERRVAL1", "NANDERRVAL2");
	}

	/** The DDR2/mDDR controller: SPRUH79C Table 13-21; the C6742, C6746 and C6748. */
	private static void ddr2(Map<Long, String> r) {
		words(r, 0x00L, "REVID", "SDRSTAT", "SDCR", "SDRCR", "SDTIMR1", "SDTIMR2");
		words(r, 0x1cL, "SDCR2", "PBBPR");
		words(r, 0x40L, "PC1", "PC2", "PCC", "PCMRS", "PCT");
		r.put(0x60L, "DRPYRCR");
		words(r, 0xc0L, "IRR", "IMR", "IMSR", "IMCR");
		r.put(0xe4L, "DRPYC1R");
	}

	/** EMIFB, the SDRAM controller: SPRUH91D Table 19-23; the C6745 and C6747. */
	private static void emifb(Map<Long, String> r) {
		r.put(0x00L, "REVID");
		words(r, 0x08L, "SDCFG", "SDRFC", "SDTIM1", "SDTIM2");
		words(r, 0x1cL, "SDCFG2", "BPRIO");
		words(r, 0x40L, "PC1", "PC2", "PCC", "PCMRS", "PCT");
		words(r, 0xc0L, "IRR", "IMR", "IMSR", "IMCR");
	}

	/**
	 * The DM6446's blocks. Most tables are those of the DM644x peripheral guides. Where a guide's text
	 * gives only the names (the PSC, the DDR2 controller, the system module, EDMA3's offsets), the
	 * offsets are those of TI's DM644x flash utilities (device.h) and, for EDMA3, of the same module in
	 * SPRUH79C. The USB, ATA/CF, HPI, VPSS, EMAC, MDIO and VLYNQ registers are not named.
	 */
	private static void dm6446(Map<Long, String> r, String block) {
		switch (block) {
			// SPRUE23 Tables 4-10 and 4-68: 64 channels, so each channel register has a high word.
			case "EDMA3_CC0" -> dm6446edma3cc(r);
			case "EDMA3_TC0", "EDMA3_TC1" -> {
				edma3tc(r);
				r.put(0x000L, "PID");
			}
			// SPRUE33A Table 6.
			case "UART0", "UART1", "UART2" -> {
				words(r, 0x00L, "RBR/THR", "IER", "IIR/FCR", "LCR", "MCR", "LSR");
				words(r, 0x20L, "DLL", "DLH", "PID1", "PID2", "PWREMU_MGMT");
			}
			// SPRUE27F Table 4.
			case "I2C" -> words(r, 0x00L, "ICOAR", "ICIMR", "ICSTR", "ICCLKL", "ICCLKH", "ICCNT", "ICDRR", "ICSAR", "ICDXR",
				"ICMDR", "ICIVR", "ICEMDR", "ICPSC", "ICPID1", "ICPID2");
			// SPRUE26 Table 11.
			case "TIMER0", "TIMER1", "TIMER2" -> {
				words(r, 0x00L, "PID12", "EMUMGT");
				words(r, 0x10L, "TIM12", "TIM34", "PRD12", "PRD34", "TCR", "TGCR", "WDTCR");
			}
			// SPRUE31A Table 1.
			case "PWM0", "PWM1", "PWM2" -> words(r, 0x00L, "PID", "PCR", "CFG", "START", "RPT", "PER", "PH1D");
			// The names of SPRUE14C chapter 10. INTGEN raises the interrupts between the ARM and the DSP.
			case "SYSTEM" -> {
				words(r, 0x00L, "PINMUX0", "PINMUX1", "DSPBOOTADDR", "SUSPSRC", "INTGEN", "BOOTCFG");
				r.put(0x28L, "DEVICE_ID");
				words(r, 0x34L, "USBPHY_CTL", "CHP_SHRTSW", "MSTPRI0", "MSTPRI1", "VPSS_CLKCTL", "VDD3P3V_PWDN", "DDRVTPER");
			}
			// SPRUE14C Tables 6-3 and 6-4. PLLDIV4 is listed as not used.
			case "PLLC1", "PLLC2" -> {
				boolean first = block.equals("PLLC1");
				r.put(0x000L, "PID");
				if (first) r.put(0x0e4L, "RSTYPE");
				r.put(0x100L, "PLLCTL");
				r.put(0x110L, "PLLM");
				words(r, 0x118L, "PLLDIV1", "PLLDIV2");
				if (first) r.put(0x120L, "PLLDIV3");
				words(r, 0x128L, "POSTDIV", "BPDIV");
				words(r, 0x138L, "PLLCMD", "PLLSTAT", "ALNCTL", "DCHANGE", "CKEN", "CKSTAT", "SYSTAT");
				if (first) r.put(0x164L, "PLLDIV5");
			}
			// SPRUE14C Table 7-5.
			case "PSC" -> {
				r.put(0x000L, "PID");
				r.put(0x018L, "INTEVAL");
				family(r, 0x040L, "MERRPR", 0, 2);
				family(r, 0x050L, "MERRCR", 0, 2);
				r.put(0x060L, "PERRPR");
				r.put(0x068L, "PERRCR");
				r.put(0x070L, "EPCPR");
				r.put(0x078L, "EPCCR");
				r.put(0x120L, "PTCMD");
				r.put(0x128L, "PTSTAT");
				family(r, 0x200L, "PDSTAT", 0, 2);
				family(r, 0x300L, "PDCTL", 0, 2);
				family(r, 0x800L, "MDSTAT", 0, 41);
				family(r, 0xa00L, "MDCTL", 0, 41);
			}
			// SPRUE32A Table 3.
			case "SPI" -> {
				words(r, 0x00L, "SPIGCR0", "SPIGCR1", "SPIINT", "SPILVL", "SPIFLG", "SPIPC0");
				r.put(0x1cL, "SPIPC2");
				words(r, 0x3cL, "SPIDAT1", "SPIBUF", "SPIEMU", "SPIDELAY", "SPIDEF");
				family(r, 0x50L, "SPIFMT", 0, 4);
				family(r, 0x60L, "INTVECT", 0, 2);
			}
			// SPRUE25A Table 4: five banks.
			case "GPIO" -> {
				gpio(r, "01", "23", "4");
				r.put(0x00L, "PID");
			}
			// SPRUE20C Table 31.
			case "EMIFA_CTRL" -> {
				r.put(0x04L, "AWCCR");
				words(r, 0x10L, "A1CR", "A2CR", "A3CR", "A4CR");
				words(r, 0x40L, "EIRR", "EIMR", "EIMSR", "EIMCR");
				words(r, 0x60L, "NANDFCR", "NANDFSR");
				words(r, 0x70L, "NANDF1ECC", "NANDF2ECC", "NANDF3ECC", "NANDF4ECC");
			}
			// SPRUE29B Table 17.
			case "ASP" -> {
				words(r, 0x00L, "DRR", "DXR", "SPCR", "RCR", "XCR", "SRGR");
				r.put(0x24L, "PCR");
			}
			// SPRUE30D Table 5.
			case "MMCSD" -> mmcsd(r);
			// SPRUE22E Table 20.
			case "DDR2_CTRL" -> {
				words(r, 0x04L, "SDRSTAT", "SDBCR", "SDRCR", "SDTIMR", "SDTIMR2");
				r.put(0x20L, "PBBPR");
				words(r, 0xc0L, "IRR", "IMR", "IMSR", "IMCR");
				r.put(0xe4L, "DDRPHYCR");
				r.put(0xf0L, "VTPIOCR");
			}
			case "VICP_CFG" -> vicp(r);
			// The coprocessor's working memories: TI Framework Components, ires/vicp/_vicp.h.
			case "VICP" -> {
				r.put(0x00000L, "IMGBUF");
				r.put(0x04000L, "IMGBUF_A");
				r.put(0x06000L, "IMGBUF_B");
				r.put(0x08000L, "IMXCOEFFBUF");
				r.put(0x10000L, "SEQ_PMEM");
				r.put(0x11000L, "VLCDDATA");
				r.put(0x12000L, "VLCDBUF");
				r.put(0x13000L, "QIQBUF");
				r.put(0x14000L, "IMXCMDBUF");
			}
			default -> {
			}
		}
	}

	/** The DM6446's EDMA3 channel controller: SPRUE23 Table 4-10, the PaRAM by its section 4.2. */
	private static void dm6446edma3cc(Map<Long, String> r) {
		edma3cc(r);
		r.put(0x000L, "PID");
		family(r, 0x240L, "DMAQNUM", 0, 8);
		r.put(0x280L, "QUETCMAP");
		r.put(0x304L, "EMRH");
		r.put(0x30cL, "EMCRH");
		for (int k = 0; k < 4; k++) r.put(0x344L + 8L * k, "DRAEH" + k);
		highChannels(r, 0x1000L, "");
		for (int k = 0; k < 4; k++) highChannels(r, 0x2000L + 0x200L * k, "SHADOW" + k + "_");
	}

	/** The high words, channels 32-63, of the DMA channel registers {@link #channels} names. */
	private static void highChannels(Map<Long, String> r, long at, String prefix) {
		for (long low = 0; low <= 0x70; low += 8) {
			String name = r.get(at + low);
			if (name != null) r.put(at + low + 4, name + "H");
		}
	}

	/**
	 * The control registers of the DM6446's video and imaging coprocessor (VICP). No TI manual
	 * describes them. The names and offsets are those of Code Composer Studio's register files
	 * cslr_imcop_001.xml, cslr_imx_001.xml, cslr_seq_001.xml and cslr_vlcd_001.xml, which give no
	 * base addresses; the bases are where TI's own DM644x VICP library (SPRC847) and encoders use
	 * the registers. The VLCD's registers are 16 bits wide.
	 */
	private static void vicp(Map<Long, String> r) {
		r.put(0x1f400L, "SEQDATA");
		r.put(0x1f800L, "CLKC");
		r.put(0x1f900L, "BUFSW");
		words(r, 0x1fa00L, "INTC_GEN", "INTC_CFG", "INTC_STAT", "INTC_MSK", "INTC_ARMCFG", "INTC_DSPCFG", "INTC_SDMACFG",
			"INTC_LDMACFG", "INTC_IMXCFG", "INTC_VLCDCFG");
		words(r, 0x1fa30L, "INTC_DBGC", "INTC_HWBPA", "INTC_BPST", "INTC_TMR", "INTC_AERR");
		words(r, 0x1fb00L, "LDMA_ADR", "LDMA_CTRL");
		words(r, 0x1fc00L, "DMA", "RADDR", "WADDR", "RDATA", "WDATA");
		words(r, 0x1fd00L, "IMX_EMU", "IMX_START", "IMX_INTR_EN", "IMX_BUSY", "IMX_CMDPTR", "IMX_ABORT");
		// OFLEV_MAX0TAB and OFLEV_MAX1TAB are spelt as in the file.
		String[] vlcd = { "START", "MODE", "QIN_ADDR", "QOUT_ADDR", "IQIN_ADDR", "IQOUT_ADDR", "VLCDIN_ADDR", "VLCDOUT_ADDR", "DC_PRED0",
			"DC_PRED1", "DC_PRED2", "DC_PRED3", "DC_PRED4", "DC_PRED5", "IDC_PRED0", "IDC_PRED1", "IDC_PRED2", "IDC_PRED3",
			"IDC_PRED4", "IDC_PRED5", "MPEG_INVQ", "MPEG_Q", "MPEG_DELTA_Q", "MPEG_DELTA_IQ", "MPEG_THRED", "MPEG_CBP",
			"LUMA_VECTOR", "HUFFTAB_DCY", "HUFFTAB_DCUV", "HUFFTAB_AC0", "HUFFTAB_AC1", "OFLEV_MAX0TAB", "OFLEV_MAX1TAB",
			"CTLTAB_DCY", "CTLTAB_DCUV", "CTLTAB_AC0", "CTLTAB_AC1", "OFFSET_DCY", "OFFSET_DCUV", "OFFSET_AC0",
			"OFFSET_AC1", "SYMTAB_DCY", "SYMTAB_DCUV", "SYMTAB_AC0", "SYMTAB_AC1", "CTL", "VLD_NRBIT_DC", "VLD_NRBIT_AC",
			"BITS_BPTR", "BITS_WORD", "BYTE_ALIGN", "HEAD_ADDR", "HEAD_NUM", "QIQ_CONFIG0", "QIQ_CONFIG1", "QIQ_CONFIG2",
			"QIQ_CONFIG3", "QIQ_CONFIG4", "QIQ_CONFIG5", "VLD_ERRCTL", "VLD_ERRSTAT", "RING_START", "RING_END", "CLKCTRL",
			"VLD_PREFIX_DC", "VLD_PREFIX_AC", "WMV9_CFG", "FIRST_FRAME", "H264_MODE", "NRBITS_THRED" };
		for (int k = 0; k < vlcd.length; k++) r.put(0x1fe00L + 2L * k, "VLCD_" + vlcd[k]);
		words(r, 0x1ff00L, "SEQ_PID", "SEQ_CTRL", "SEQ_BOOT", "SEQ_AREG", "SEQ_BREG", "SEQ_CREG", "SEQ_PREG", "SEQ_P2REG",
			"SEQ_PCREG", "SEQ_STATUS");
	}

	/** {@code stem}{@code first} .. a word apart from {@code at}. */
	private static void family(Map<Long, String> r, long at, String stem, int first, int count) {
		for (int k = 0; k < count; k++) r.put(at + 4L * k, stem + (first + k));
	}

	/** Registers a word apart from {@code at}. */
	private static void words(Map<Long, String> r, long at, String... names) {
		for (int k = 0; k < names.length; k++) r.put(at + 4L * k, names[k]);
	}
}
