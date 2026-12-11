// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.Map;
import java.util.TreeMap;

/**
 * The register names of the C674x devices' peripheral blocks ({@link C6000DeviceMaps}), by offset
 * from the block's start, from the register tables of the technical reference manuals: SPRUH79C
 * for the C6742, C6746 and C6748, SPRUH91D for the C6745 and C6747. Each name carries its
 * block's name, as SYSCFG0_KICK0R or TIMER1_TCR, since the peripherals share register names.
 * <p>
 * The two manuals give the same layouts but for the rows noted where they are built; a register
 * that one device lacks, or that the manuals name differently, is named only on the devices that
 * have it by that name ({@link #shared}).
 */
final class C6000PeripheralRegisters {
	private C6000PeripheralRegisters() {
	}

	/** The registers of the block {@code block} on {@code device} (one device bit), by offset; empty if none are known. */
	static Map<Long, String> of(String block, int device) {
		Map<Long, String> r = new TreeMap<>();
		switch (block) {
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
			case "GPIO" -> gpio(r);
			case "TIMER0", "TIMER1", "TIMER2", "TIMER3" -> timer(r);
			default -> {
			}
		}
		Map<Long, String> named = new TreeMap<>();
		r.forEach((offset, name) -> named.put(offset, block + "_" + name));
		return named;
	}

	/** The registers of {@code block} that every device in {@code devices} has, by the same name at the same offset. */
	static Map<Long, String> shared(String block, int devices) {
		Map<Long, String> common = null;
		for (int d = 1; d <= C6000DeviceMaps.ALL; d <<= 1) {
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
	private static void gpio(Map<Long, String> r) {
		r.put(0x00L, "REVID");
		r.put(0x08L, "BINTEN");
		String[] banks = { "01", "23", "45", "67", "8" };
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

	/** {@code stem}{@code first} .. a word apart from {@code at}. */
	private static void family(Map<Long, String> r, long at, String stem, int first, int count) {
		for (int k = 0; k < count; k++) r.put(at + 4L * k, stem + (first + k));
	}

	/** Registers a word apart from {@code at}. */
	private static void words(Map<Long, String> r, long at, String... names) {
		for (int k = 0; k < names.length; k++) r.put(at + 4L * k, names[k]);
	}
}
