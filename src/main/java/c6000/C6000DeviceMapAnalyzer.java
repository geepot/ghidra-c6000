// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Gives the memory-mapped registers of the C674x and C64x+ megamodule (TI SPRUFK5A, SPRU871: the
 * same registers at the same addresses) a volatile block and their names: the interrupt
 * controller, power-down controller, IDMA, bandwidth management, cache control, MAR and memory
 * protection registers, 0180 0000h to 0184 FFFFh. Without a block the
 * decompiler treats them as memory: a read-back nothing uses is deleted, and a polled register
 * is read once.
 * <p>
 * The C64x shares these languages and has no megamodule, though it has cache control registers
 * of the same names (SPRU610). So in Auto the map is applied only when the code builds, with
 * MVK(L) and MVKH, the addresses of registers from at least two parts of the megamodule: the
 * interrupt selector and exception registers, the power-down controller, the IDMA and bandwidth
 * registers, and the cache and memory-protection registers.
 */
public class C6000DeviceMapAnalyzer extends AbstractAnalyzer {
	static final String NAME = "C6000 Device Memory Map";
	static final String OPTION = "Device memory map";
	static final String BLOCK = "megamodule";
	static final long START = 0x01800000L, SIZE = 0x50000L;

	/** The registers by address, from SPRUFK5A's register tables. */
	static final Map<Long, String> REGISTERS = registers();

	public enum DeviceMap {
		AUTO("Auto"), NONE("None"), MEGAMODULE("C674x/C64x+ megamodule");

		private final String label;

		DeviceMap(String label) {
			this.label = label;
		}

		@Override
		public String toString() {
			return label;
		}
	}

	/** The parts of the megamodule Auto looks for. */
	private enum Part { SELECTOR, POWER_DOWN, DMA, CACHE }

	private DeviceMap mode = DeviceMap.AUTO;
	private final Set<Part> seen = EnumSet.noneOf(Part.class);
	private boolean applied;

	public C6000DeviceMapAnalyzer() {
		super(NAME, "Gives the C674x megamodule's registers (SPRUFK5) a volatile memory block and their names",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setDefaultEnablement(true);
		// After the first disassembly, which holds the code that sets the device up, and before
		// constant propagation reads through these addresses.
		setPriority(AnalysisPriority.CODE_ANALYSIS.before().before().before());
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPTION, DeviceMap.AUTO, null,
			"Auto: apply the C674x/C64x+ megamodule map when the code builds the addresses of its registers. " +
				"None: never. C674x/C64x+ megamodule: always.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		mode = options.getEnum(OPTION, DeviceMap.AUTO);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) throws CancelledException {
		if (applied || mode == DeviceMap.NONE) return false;
		if (mode == DeviceMap.AUTO) {
			scan(program, set, monitor);
			if (seen.size() < 2) return false;
		}
		applied = true;
		apply(program, log);
		return true;
	}

	/** Adds the parts whose registers the code in the set builds an address of, MVK(L) then MVKH. */
	private void scan(Program program, AddressSetView set, TaskMonitor monitor) throws CancelledException {
		Map<Register, Long> low = new HashMap<>();
		Address last = null;
		for (Instruction insn : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			// A gap is another run of code: a low half from before it is not this one's.
			if (last == null || !insn.getMinAddress().equals(last)) low.clear();
			last = insn.getMaxAddress().next();
			String mnemonic = insn.getMnemonicString();
			if (insn.getNumOperands() != 2 || !mnemonic.startsWith("MVK")) continue;
			Scalar value = insn.getScalar(0);
			Register dst = insn.getRegister(1);
			if (value == null || dst == null) continue;
			String base = mnemonic.contains(".") ? mnemonic.substring(0, mnemonic.indexOf('.')) : mnemonic;
			if (base.equals("MVK") || base.equals("MVKL")) low.put(dst, value.getUnsignedValue() & 0xffffL);
			else if (base.equals("MVKH")) {
				Long l = low.remove(dst);
				if (l == null) continue;
				long address = (value.getUnsignedValue() & 0xffffL) << 16 | l;
				Part part = part(address);
				if (part != null && REGISTERS.containsKey(address)) seen.add(part);
			}
		}
	}

	/**
	 * The part of the megamodule a register belongs to, by SPRUFK5's register tables; null for the
	 * event registers at 0180 0000h..0180 00ECh, which Auto does not count: at the start of the
	 * register space, an address alone says little about the device.
	 */
	private static Part part(long address) {
		if (address >= 0x01800104L && address <= 0x0180010cL || address >= 0x01800180L && address <= 0x01800188L)
			return Part.SELECTOR;
		if (address == 0x01810000L) return Part.POWER_DOWN;
		if (address >> 16 == 0x0182L) return Part.DMA;
		if (address >> 16 == 0x0184L) return Part.CACHE;
		return null;
	}

	private void apply(Program program, MessageLog log) {
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(START), end = space.getAddress(START + SIZE - 1);
		List<String> notes = new ArrayList<>();
		if (memory.intersects(start, end)) notes.add("memory already holds part of " + start + ".." + end + ": no block made");
		else {
			try {
				MemoryBlock block = memory.createUninitializedBlock(BLOCK, start, SIZE, false);
				block.setRead(true);
				block.setWrite(true);
				block.setExecute(false);
				block.setVolatile(true);
				block.setComment("C674x megamodule registers (SPRUFK5)");
			}
			catch (Exception e) {
				notes.add("no block made: " + e.getMessage());
			}
		}
		int named = 0;
		for (Map.Entry<Long, String> entry : REGISTERS.entrySet()) {
			Address at = space.getAddress(entry.getKey());
			if (!memory.contains(at)) continue;
			try {
				program.getSymbolTable().createLabel(at, entry.getValue(), SourceType.ANALYSIS);
				named++;
			}
			catch (Exception e) {
				notes.add("no name at " + at + ": " + e.getMessage());
			}
		}
		log.appendMsg(getName(), "C674x megamodule map: " + named + " of " + REGISTERS.size() + " registers named" +
			(mode == DeviceMap.AUTO ? " (Auto: the code builds register addresses of " + seen + ")" : "") +
			(notes.isEmpty() ? "" : "; " + String.join("; ", notes)));
	}

	/**
	 * The megamodule's registers, by SPRUFK5A's sections: interrupt controller 7.5; power-down
	 * controller 9.3; IDMA 5.4; bandwidth management 6.3; L1P, L1D and L2 cache control 2.6.3,
	 * 3.4.3, 3.4.4, 4.4.2 to 4.4.4; memory protection 2.9.2, 3.7.2, 4.6.2; L2 power-down 4.5.3;
	 * revision and bus error 10.2 to 10.4. AEGMUX0 and AEGMUX1 (7.5.5) are left out: they exist
	 * on devices with advanced event triggering only, and Table 7-3 (as SPRU871's) gives them at
	 * 0181 0140h, outside the interrupt controller.
	 */
	private static Map<Long, String> registers() {
		Map<Long, String> r = new TreeMap<>();
		// Interrupt controller: event flag, set, clear, mask, masked flag; exception mask and
		// masked flag; the CPU interrupt selectors; exception status and clear; dropped interrupts.
		long intc = 0x01800000L;
		family(r, intc + 0x000, "EVTFLAG", 0, 4);
		family(r, intc + 0x020, "EVTSET", 0, 4);
		family(r, intc + 0x040, "EVTCLR", 0, 4);
		family(r, intc + 0x080, "EVTMASK", 0, 4);
		family(r, intc + 0x0a0, "MEVTFLAG", 0, 4);
		family(r, intc + 0x0c0, "EXPMASK", 0, 4);
		family(r, intc + 0x0e0, "MEXPFLAG", 0, 4);
		family(r, intc + 0x104, "INTMUX", 1, 3);
		words(r, intc + 0x180, "INTXSTAT", "INTXCLR", "INTDMASK");
		r.put(0x01810000L, "PDCCMD");
		r.put(0x01812000L, "MM_REVID");
		// IDMA: channel 1 has no mask register.
		words(r, 0x01820000L, "IDMA0_STAT", "IDMA0_MASK", "IDMA0_SOURCE", "IDMA0_DEST", "IDMA0_COUNT");
		r.put(0x01820100L, "IDMA1_STAT");
		words(r, 0x01820108L, "IDMA1_SOURCE", "IDMA1_DEST", "IDMA1_COUNT");
		// Bandwidth arbitration, by the controller that arbitrates: EMC, L2 (U), L1D (D).
		words(r, 0x01820200L, "CPUARBE", "IDMAARBE", "SDMAARBE", "MDMAARBE");
		words(r, 0x01841000L, "CPUARBU", "IDMAARBU", "SDMAARBU", "UCARBU");
		words(r, 0x01841040L, "CPUARBD", "IDMAARBD", "SDMAARBD", "UCARBD");
		words(r, 0x01820400L, "BUSERR", "BUSERRCLR");
		// Cache configuration and control.
		r.put(0x01840000L, "L2CFG");
		words(r, 0x01840020L, "L1PCFG", "L1PCC");
		words(r, 0x01840040L, "L1DCFG", "L1DCC");
		// Block coherence: a base address and a word count per operation.
		long block = 0x01844000L;
		words(r, block + 0x00, "L2WBAR", "L2WWC");
		words(r, block + 0x10, "L2WIBAR", "L2WIWC", "L2IBAR", "L2IWC", "L1PIBAR", "L1PIWC");
		words(r, block + 0x30, "L1DWIBAR", "L1DWIWC");
		words(r, block + 0x40, "L1DWBAR", "L1DWWC", "L1DIBAR", "L1DIWC");
		// Global coherence.
		long global = 0x01845000L;
		words(r, global + 0x00, "L2WB", "L2WBINV", "L2INV");
		r.put(global + 0x28, "L1PINV");
		words(r, global + 0x40, "L1DWB", "L1DWBINV", "L1DINV");
		// One memory attribute register per 16 MB of the address space.
		family(r, 0x01848000L, "MAR", 0, 256);
		// Memory protection: the same layout for L2, L1P and L1D; the guide calls L1P's fault
		// clear register L1PMPFCLR.
		protection(r, 0x0184a000L, "L2MP", "L2MPFCR", 64);
		protection(r, 0x0184a400L, "L1PMP", "L1PMPFCLR", 32);
		protection(r, 0x0184ac00L, "L1DMP", "L1DMPFCR", 32);
		// L2 power-down, one register of each kind per memory port.
		family(r, 0x0184c040L, "L2PDWAKE", 0, 2);
		family(r, 0x0184c050L, "L2PDSLEEP", 0, 2);
		family(r, 0x0184c060L, "L2PDSTAT", 0, 2);
		return r;
	}

	/** {@code stem}{@code first} .. a word apart from {@code at}. */
	private static void family(Map<Long, String> r, long at, String stem, int first, int count) {
		for (int k = 0; k < count; k++) r.put(at + 4L * k, stem + (first + k));
	}

	/** Registers a word apart from {@code at}. */
	private static void words(Map<Long, String> r, long at, String... names) {
		for (int k = 0; k < names.length; k++) r.put(at + 4L * k, names[k]);
	}

	/** One memory protection controller: fault address, set and clear; locks; page attributes. */
	private static void protection(Map<Long, String> r, long at, String prefix, String clear, int pages) {
		words(r, at, prefix + "FAR", prefix + "FSR", clear);
		family(r, at + 0x100, prefix + "LK", 0, 4);
		words(r, at + 0x110, prefix + "LKCMD", prefix + "LKSTAT");
		family(r, at + 0x200, prefix + "PA", 0, pages);
	}
}
