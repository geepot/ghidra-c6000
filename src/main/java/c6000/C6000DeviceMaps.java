// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The DSP memory maps of the C674x devices, from their data sheets' "Top Level Memory Map"
 * tables (the DSP column): C6742 SPRS587F, C6746 SPRS591F and C6748 SPRS590G, Table 3-4 each;
 * C6747 and C6745 SPRS377F, Tables 3-4 and 3-5. The megamodule's own rows (0180 0000h..0184
 * FFFFh) are {@link C6000DeviceMapAnalyzer}'s megamodule block and are not repeated here.
 * <p>
 * The block names are the data sheets' names, made identifiers; where the two families name the
 * same block differently (EDMA3 CC or Channel Controller, Timer0 or Timer64P 0, SYSCFG or
 * SYSCFG0), one name is used. SPRS377F's C6745 table lists MPU1 and GPIO over the slots of the
 * C6747's LCD controller and USB1, with the size of one block: they are taken at that size, at
 * the end of the slot, where the C6747 has them.
 */
final class C6000DeviceMaps {
	static final int C6742 = 1, C6746 = 2, C6748 = 4, C6747 = 8, C6745 = 16;
	static final int ALL = C6742 | C6746 | C6748 | C6747 | C6745;
	static final String[] DEVICE_NAMES = { "C6742", "C6746", "C6748", "C6747", "C6745" };

	/**
	 * Peripheral registers (volatile); memory; a memory's second address; an EMIFA chip-select window
	 * (SDRAM at CS0, async at CS2..CS5), whose pin the board may give another function.
	 */
	enum Kind { REG, MEM, MIRROR, ASYNC }

	/** A row: where, how large, its name, its kind, and the devices that have it at that size. */
	record Block(long start, long size, String name, Kind kind, int devices) {
		long end() {
			return start + size - 1;
		}
	}

	/** The local address of a mirror's memory: the data sheets list L2 and L1 again at 1100 0000h above it. */
	static long local(long mirror) {
		return mirror - 0x11000000L;
	}

	/** The system blocks: an address in one of these speaks for the device family. */
	static final List<String> SYSTEM = List.of("SYSCFG0", "SYSCFG1", "PSC0", "PSC1", "PLLC0", "PLLC1");

	/**
	 * The SYSCFG unlock (SPRUH79C 10.5.5, SPRUH91D the same): KICK0R and KICK1R of SYSCFG0, and the
	 * keys that must be written to them. The RTC has kick registers of its own, elsewhere.
	 */
	static final long KICK0R = 0x01c14038L, KICK1R = 0x01c1403cL, KEY0 = 0x83e70b13L, KEY1 = 0x95a4f1e0L;

	/**
	 * EMIFA's SDRAM configuration register SDCR (SPRUH79C, SPRUH91D 18.4.3): a write starts the
	 * SDRAM auto-initialisation (18.2.4.4, Table 18-7), so SDRAM is attached at CS0.
	 */
	static final long SDCR = 0x68000008L;

	/** The EMIFA async configuration registers CE2CFG..CE5CFG (SPRUH79C, SPRUH91D 18.4.5). */
	static long ceCfg(int cs) {
		return 0x68000010L + 4L * (cs - 2);
	}

	/** Every row, in address order. */
	static final List<Block> BLOCKS;

	static {
		List<Block> r = new ArrayList<>();
		r.add(new Block(0x00700000L, 0x100000L, "L2ROM", Kind.MEM, ALL));
		r.add(new Block(0x00800000L, 0x10000L, "L2RAM", Kind.MEM, C6742));
		r.add(new Block(0x00800000L, 0x40000L, "L2RAM", Kind.MEM, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x00e00000L, 0x8000L, "L1PRAM", Kind.MEM, ALL));
		r.add(new Block(0x00f00000L, 0x8000L, "L1DRAM", Kind.MEM, ALL));
		r.add(new Block(0x01c00000L, 0x8000L, "EDMA3_CC0", Kind.REG, ALL));
		r.add(new Block(0x01c08000L, 0x400L, "EDMA3_TC0", Kind.REG, ALL));
		r.add(new Block(0x01c08400L, 0x400L, "EDMA3_TC1", Kind.REG, ALL));
		r.add(new Block(0x01c10000L, 0x1000L, "PSC0", Kind.REG, ALL));
		r.add(new Block(0x01c11000L, 0x1000L, "PLLC0", Kind.REG, ALL));
		r.add(new Block(0x01c14000L, 0x1000L, "SYSCFG0", Kind.REG, ALL));
		r.add(new Block(0x01c20000L, 0x1000L, "TIMER0", Kind.REG, ALL));
		r.add(new Block(0x01c21000L, 0x1000L, "TIMER1", Kind.REG, ALL));
		r.add(new Block(0x01c22000L, 0x1000L, "I2C0", Kind.REG, ALL));
		r.add(new Block(0x01c23000L, 0x1000L, "RTC", Kind.REG, C6742 | C6746 | C6748 | C6747));
		r.add(new Block(0x01c40000L, 0x1000L, "MMCSD0", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01c41000L, 0x1000L, "SPI0", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01c42000L, 0x1000L, "UART0", Kind.REG, ALL));
		r.add(new Block(0x01d00000L, 0x1000L, "MCASP0_CTRL", Kind.REG, ALL));
		r.add(new Block(0x01d01000L, 0x1000L, "MCASP0_AFIFO", Kind.REG, ALL));
		r.add(new Block(0x01d02000L, 0x1000L, "MCASP0_DATA", Kind.REG, ALL));
		r.add(new Block(0x01d04000L, 0x1000L, "MCASP1_CTRL", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01d05000L, 0x1000L, "MCASP1_AFIFO", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01d06000L, 0x1000L, "MCASP1_DATA", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01d08000L, 0x1000L, "MCASP2_CTRL", Kind.REG, C6747));
		r.add(new Block(0x01d09000L, 0x1000L, "MCASP2_AFIFO", Kind.REG, C6747));
		r.add(new Block(0x01d0a000L, 0x1000L, "MCASP2_DATA", Kind.REG, C6747));
		r.add(new Block(0x01d0c000L, 0x1000L, "UART1", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01d0d000L, 0x1000L, "UART2", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01d10000L, 0x800L, "MCBSP0", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01d10800L, 0x800L, "MCBSP0_FIFO_CTRL", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01d11000L, 0x800L, "MCBSP1", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01d11800L, 0x800L, "MCBSP1_FIFO_CTRL", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01e00000L, 0x10000L, "USB0", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e10000L, 0x1000L, "UHPI", Kind.REG, C6742 | C6746 | C6748 | C6747));
		r.add(new Block(0x01e12000L, 0x1000L, "SPI1", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01e13000L, 0x1000L, "LCDC", Kind.REG, C6748 | C6747));
		r.add(new Block(0x01e14000L, 0x1000L, "MPU1", Kind.REG, ALL));
		r.add(new Block(0x01e15000L, 0x1000L, "MPU2", Kind.REG, ALL));
		r.add(new Block(0x01e16000L, 0x1000L, "UPP", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01e17000L, 0x1000L, "VPIF", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01e18000L, 0x2000L, "SATA", Kind.REG, C6748));
		r.add(new Block(0x01e1a000L, 0x1000L, "PLLC1", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01e1b000L, 0x1000L, "MMCSD1", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01e20000L, 0x2000L, "EMAC_CM_RAM", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e22000L, 0x1000L, "EMAC_CM", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e23000L, 0x1000L, "EMAC", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e24000L, 0x1000L, "MDIO", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e25000L, 0x1000L, "USB1", Kind.REG, C6748 | C6747));
		r.add(new Block(0x01e26000L, 0x1000L, "GPIO", Kind.REG, ALL));
		r.add(new Block(0x01e27000L, 0x1000L, "PSC1", Kind.REG, ALL));
		r.add(new Block(0x01e28000L, 0x1000L, "I2C1", Kind.REG, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x01e2c000L, 0x1000L, "SYSCFG1", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01e30000L, 0x8000L, "EDMA3_CC1", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01e38000L, 0x400L, "EDMA3_TC2", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01f00000L, 0x1000L, "EHRPWM0", Kind.REG, ALL));
		r.add(new Block(0x01f01000L, 0x1000L, "HRPWM0", Kind.REG, ALL));
		r.add(new Block(0x01f02000L, 0x1000L, "EHRPWM1", Kind.REG, ALL));
		r.add(new Block(0x01f03000L, 0x1000L, "HRPWM1", Kind.REG, ALL));
		r.add(new Block(0x01f04000L, 0x1000L, "EHRPWM2", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01f05000L, 0x1000L, "HRPWM2", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01f06000L, 0x1000L, "ECAP0", Kind.REG, ALL));
		r.add(new Block(0x01f07000L, 0x1000L, "ECAP1", Kind.REG, ALL));
		r.add(new Block(0x01f08000L, 0x1000L, "ECAP2", Kind.REG, ALL));
		r.add(new Block(0x01f09000L, 0x1000L, "EQEP0", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01f0a000L, 0x1000L, "EQEP1", Kind.REG, C6747 | C6745));
		r.add(new Block(0x01f0c000L, 0x1000L, "TIMER2", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01f0d000L, 0x1000L, "TIMER3", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01f0e000L, 0x1000L, "SPI1", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x01f10000L, 0x1000L, "MCBSP0_FIFO_DATA", Kind.REG, C6746 | C6748));
		r.add(new Block(0x01f11000L, 0x1000L, "MCBSP1_FIFO_DATA", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0x11700000L, 0x100000L, "L2ROM_GLOBAL", Kind.MIRROR, ALL));
		r.add(new Block(0x11800000L, 0x10000L, "L2RAM_GLOBAL", Kind.MIRROR, C6742));
		r.add(new Block(0x11800000L, 0x40000L, "L2RAM_GLOBAL", Kind.MIRROR, C6746 | C6748 | C6747 | C6745));
		r.add(new Block(0x11e00000L, 0x8000L, "L1PRAM_GLOBAL", Kind.MIRROR, ALL));
		r.add(new Block(0x11f00000L, 0x8000L, "L1DRAM_GLOBAL", Kind.MIRROR, ALL));
		r.add(new Block(0x40000000L, 0x8000000L, "EMIFA_SDRAM", Kind.ASYNC, C6747));
		r.add(new Block(0x40000000L, 0x20000000L, "EMIFA_SDRAM", Kind.ASYNC, C6742 | C6746 | C6748));
		r.add(new Block(0x60000000L, 0x2000000L, "EMIFA_CS2", Kind.ASYNC, ALL));
		r.add(new Block(0x62000000L, 0x2000000L, "EMIFA_CS3", Kind.ASYNC, ALL));
		r.add(new Block(0x64000000L, 0x2000000L, "EMIFA_CS4", Kind.ASYNC, ALL));
		r.add(new Block(0x66000000L, 0x2000000L, "EMIFA_CS5", Kind.ASYNC, ALL));
		r.add(new Block(0x68000000L, 0x8000L, "EMIFA_CTRL", Kind.REG, ALL));
		r.add(new Block(0x80000000L, 0x20000L, "ONCHIP_RAM", Kind.MEM, C6748 | C6747));
		r.add(new Block(0xb0000000L, 0x8000L, "DDR2_CTRL", Kind.REG, C6742 | C6746 | C6748));
		r.add(new Block(0xb0000000L, 0x8000L, "EMIFB_CTRL", Kind.REG, C6747 | C6745));
		r.add(new Block(0xc0000000L, 0x8000000L, "EMIFB_SDRAM", Kind.MEM, C6745));
		r.add(new Block(0xc0000000L, 0x10000000L, "DDR2", Kind.MEM, C6742 | C6746 | C6748));
		r.add(new Block(0xc0000000L, 0x10000000L, "EMIFB_SDRAM", Kind.MEM, C6747));
		BLOCKS = Collections.unmodifiableList(r);
	}

	private C6000DeviceMaps() {}
}
