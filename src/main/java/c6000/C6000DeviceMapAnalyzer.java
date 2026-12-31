// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.Analyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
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
 * <p>
 * A device choice adds the device's memory map ({@link C6000DeviceMaps}): its peripheral
 * register blocks (volatile, their registers named: {@link C6000PeripheralRegisters}), its memories (L2 and L1 also at their second address, as a mapped
 * block of the same memory), and, by evidence or by option, its EMIFA windows: SDRAM at CS0 and
 * async memory at CS2..CS5, chip selects the board may give their pins to something else. Auto
 * adds a device map only on evidence of the family: the SYSCFG unlock (SPRUH79C 10.5.5: the keys
 * built and SYSCFG0's KICK0R and KICK1R addressed or written), or addresses in three peripheral
 * blocks of which one is SYSCFG, a PSC or a PLL controller. An address counts where the code
 * builds it with MVK(L) and MVKH or reads or writes it by a reference of constant propagation,
 * which runs before: compiled code often loads a block's base from a variable. Every peripheral block the code addresses rules
 * out the devices that do not have it there, and only what all remaining devices share is made.
 * Auto chooses among the C674x devices only; the DM6446, a C64x+ device with other peripherals at
 * the same addresses, is by the option alone.
 * Nothing replaces memory that is there: blocks fill the gaps the program leaves.
 */
public class C6000DeviceMapAnalyzer extends AbstractAnalyzer {
	static final String NAME = "C6000 Device Memory Map";
	static final String OPTION = "Device memory map";
	static final String WINDOW = "EMIFA CS";
	static final String BLOCK = "megamodule";
	static final long START = 0x01800000L, SIZE = 0x50000L;
	/** The plugin's constant propagation (C6000BoundedConstantAnalyzer), by its name. */
	static final String PROPAGATION = "C6000 Constant Reference Analyzer";

	/** The registers by address, from SPRUFK5A's register tables. */
	static final Map<Long, String> REGISTERS = registers();

	public enum DeviceMap {
		AUTO("Auto", 0), NONE("None", 0), MEGAMODULE("C674x/C64x+ megamodule", 0),
		C6742("C6742", C6000DeviceMaps.C6742), C6746("C6746", C6000DeviceMaps.C6746),
		C6748("C6748", C6000DeviceMaps.C6748), C6747("C6747", C6000DeviceMaps.C6747),
		C6745("C6745", C6000DeviceMaps.C6745), DM6446("DM6446", C6000DeviceMaps.DM6446);

		private final String label;
		final int device;

		DeviceMap(String label, int device) {
			this.label = label;
			this.device = device;
		}

		@Override
		public String toString() {
			return label;
		}
	}

	/** What an EMIFA window holds, for its option. */
	public enum Window {
		AUTO("Auto"), MEMORY("Memory"), DEVICE("Device (volatile)"), NONE("None");

		private final String label;

		Window(String label) {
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
	/** The EMIFA chip selects with a window: SDRAM at CS0, async memory at CS2..CS5. */
	private static final int[] CS = { 0, 2, 3, 4, 5 };
	private final Window[] windows = { Window.AUTO, Window.AUTO, Window.AUTO, Window.AUTO, Window.AUTO };
	private final Set<Part> seen = EnumSet.noneOf(Part.class);
	/** Every 32-bit constant the code builds with MVK(L) and MVKH. */
	private final Set<Long> built = new HashSet<>();
	/**
	 * Every address the code reads or writes by a reference (constant propagation's), and those it
	 * writes: code that loads a register block's base from a variable builds no address.
	 */
	private final Set<Long> read = new HashSet<>(), written = new HashSet<>();
	private boolean megamodule;
	/** The devices whose map has been applied (their shared part), 0 for none. */
	private int devices;
	private final Set<String> made = new HashSet<>();
	/**
	 * While the extra propagation pass is pending: the code it runs over, and the references from
	 * that code to addresses outside memory before it (propagate). Null otherwise.
	 */
	private AddressSetView pending;
	private Set<List<Long>> unmappedBefore;

	public C6000DeviceMapAnalyzer() {
		super(NAME, "Gives the C674x megamodule's registers (SPRUFK5) a volatile memory block and their names",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setDefaultEnablement(true);
		// After Create Address Tables (DATA_TYPE_PROPOGATION.before()): that step takes any two
		// words whose values lie in memory for a table, and with these blocks in place it turns code
		// whose words happen to fall in them into pointers. Constant propagation, which ran before,
		// is run again once blocks are made (propagate).
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPTION, DeviceMap.AUTO, null,
			"Auto: the megamodule map when the code builds the addresses of its registers, and a device's map " +
				"on evidence of the C674x family. None: never. Otherwise the map of the chosen megamodule or device.");
		options.registerOption(WINDOW + 0, Window.AUTO, null,
			"EMIFA SDRAM window CS0, with a device map. Auto: memory where the program's image lies in it or the code " +
				"writes SDCR, otherwise none: its addresses are also the float constants from 2.0 up.");
		for (int cs = 2; cs <= 5; cs++)
			options.registerOption(WINDOW + cs, Window.AUTO, null,
				"EMIFA async window CS" + cs + ", with a device map. Auto: memory where the program's image lies in it, " +
					"a volatile block where the code reads or writes in it or addresses its configuration register, otherwise none.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		mode = options.getEnum(OPTION, DeviceMap.AUTO);
		for (int k = 0; k < CS.length; k++) windows[k] = options.getEnum(WINDOW + CS[k], Window.AUTO);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) throws CancelledException {
		if (mode == DeviceMap.NONE) return false;
		// The scan first: references to a device's addresses not yet in memory are evidence.
		scan(program, set, monitor);
		if (pending != null && set.contains(pending)) prune(program, monitor);
		// (The family's own evidence is enough: the SYSCFG unlock, or three peripheral blocks with a
		// system block among them, is C674x whether or not the code also builds the addresses of
		// two megamodule parts. A firmware may reach the megamodule through one part only.)
		boolean family = mode.device != 0 || mode == DeviceMap.AUTO && familyEvidence();
		boolean changed = false;
		if (!megamodule && (mode != DeviceMap.AUTO || seen.size() >= 2 || family)) {
			megamodule = true;
			apply(program, log);
			changed = true;
		}
		if (!family) return changed;
		int candidates = mode.device != 0 ? mode.device : candidates();
		if (candidates == 0) {
			if (devices == 0) log.appendMsg(getName(), "device map: the peripheral blocks the code addresses fit no one device; none made");
			return changed;
		}
		if (candidates != devices) {
			devices = candidates;
			changed |= applyDevice(program, log);
		}
		changed |= applyWindows(program, log);
		return propagate(program, changed);
	}

	/**
	 * Runs constant propagation again over the program's code once blocks are made: it adds
	 * references only to addresses in memory (or already referenced), and ran before these blocks
	 * existed. Then this analyzer once more, after it, for the evidence the new references give (a
	 * write of SDCR, once EMIFA's registers are a block); that run schedules again only if it makes
	 * something. Skipped where the user has turned propagation off. The pass is for references into
	 * the device's addresses: those it adds anywhere else outside memory that run removes (prune).
	 */
	private boolean propagate(Program program, boolean changed) {
		if (!changed) return false;
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
		pointersInto(program, manager);
		Analyzer analyzer = manager.getAnalyzer(PROPAGATION);
		if (analyzer == null || !program.getOptions(Program.ANALYSIS_PROPERTIES).getBoolean(PROPAGATION, false)) return true;
		AddressSetView code = program.getMemory().getExecuteSet();
		Analyzer self = manager.getAnalyzer(NAME);
		if (self == null) return true;
		if (pending == null) {
			pending = new AddressSet(code);
			unmappedBefore = unmapped(program, code);
		}
		manager.scheduleOneTimeAnalysis(analyzer, code);
		manager.scheduleOneTimeAnalysis(self, code);
		return true;
	}

	/**
	 * Ghidra's operand reference analysis ("Reference") makes a word of data a pointer where something
	 * refers to it and its value is an address in memory, but it looks at each reference once, as it is
	 * made. A word whose value lies in a block made here, after that look (an initialized variable that
	 * holds a peripheral's base address, which C6000 Auto-Init Tables' record refers to), was left untyped
	 * or not as the order of analysis fell. So the references to such words are given to it once more:
	 * words in memory that is not executable (in executable memory an undecoded word may be a routine
	 * a callback's address names, which C6000 Code Pointers makes later), referred to from data (a
	 * record; code that reads the word is left as it was), and not yet typed.
	 */
	private static void pointersInto(Program program, AutoAnalysisManager manager) {
		Analyzer references = manager.getAnalyzer("Reference");
		if (references == null) return;
		Memory memory = program.getMemory();
		AddressSet blocks = new AddressSet();
		for (MemoryBlock b : memory.getBlocks()) if (!b.isInitialized()) blocks.add(b.getStart(), b.getEnd());
		var listing = program.getListing();
		var refs = program.getReferenceManager();
		AddressSet sources = new AddressSet();
		AddressSet variables = new AddressSet(memory.getLoadedAndInitializedAddressSet());
		for (MemoryBlock b : memory.getBlocks()) if (b.isExecute()) variables.delete(b.getStart(), b.getEnd());
		for (AddressRange range : variables) {
			long first = (range.getMinAddress().getOffset() + 3) & ~3L;
			for (long at = first; at + 3 <= range.getMaxAddress().getOffset(); at += 4) {
				Address word = range.getMinAddress().getNewAddress(at);
				if (!refs.hasReferencesTo(word)) continue;
				Address value;
				try {
					value = word.getNewAddress(memory.getInt(word) & 0xffffffffL);
				}
				catch (Exception e) {
					continue;
				}
				if (!blocks.contains(value) || listing.getInstructionContaining(word) != null) continue;
				var data = listing.getDefinedDataContaining(word);
				if (data != null && !ghidra.program.model.data.Undefined.isUndefined(data.getDataType())) continue;
				for (Reference ref : refs.getReferencesTo(word))
					if (listing.getDefinedDataContaining(ref.getFromAddress()) != null) sources.add(ref.getFromAddress());
			}
		}
		if (!sources.isEmpty()) manager.scheduleOneTimeAnalysis(references, sources);
	}

	/** The references from the code in {@code set} to addresses outside memory, as (from, to, operand). */
	private static Set<List<Long>> unmapped(Program program, AddressSetView set) {
		Set<List<Long>> refs = new HashSet<>();
		Memory memory = program.getMemory();
		for (Instruction insn : program.getListing().getInstructions(set, true))
			for (Reference ref : insn.getReferencesFrom())
				if (ref.isMemoryReference() && ref.getToAddress().isMemoryAddress() && !memory.contains(ref.getToAddress()))
					refs.add(key(ref));
		return refs;
	}

	private static List<Long> key(Reference ref) {
		return List.of(ref.getFromAddress().getOffset(), ref.getToAddress().getOffset(), (long) ref.getOperandIndex());
	}

	/** Whether a block of the chosen device's map, or in Auto of any C674x device's, holds {@code address}. */
	private boolean mapped(long address) {
		int of = mode.device != 0 ? mode.device : C6000DeviceMaps.ALL;
		for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
			if ((b.devices() & of) != 0 && address >= b.start() && address <= b.end()) return true;
		return false;
	}

	/**
	 * Removes the references the extra propagation pass added to addresses outside memory and
	 * outside the maps in question ({@link #mapped}): small integers a register held, taken for addresses.
	 */
	private void prune(Program program, TaskMonitor monitor) throws CancelledException {
		Memory memory = program.getMemory();
		var refs = program.getReferenceManager();
		for (Instruction insn : program.getListing().getInstructions(pending, true)) {
			monitor.checkCancelled();
			for (Reference ref : insn.getReferencesFrom())
				if (ref.isMemoryReference() && ref.getSource() != SourceType.USER_DEFINED && ref.getToAddress().isMemoryAddress() &&
					!memory.contains(ref.getToAddress()) && !mapped(ref.getToAddress().getOffset()) && !unmappedBefore.contains(key(ref)))
					refs.delete(ref);
		}
		pending = null;
		unmappedBefore = null;
	}

	/** The SYSCFG unlock, or addresses in three peripheral blocks one of which is a system block. */
	private boolean familyEvidence() {
		if (unlock()) return true;
		Set<String> touched = touched();
		return touched.size() >= 3 && touched.stream().anyMatch(C6000DeviceMaps.SYSTEM::contains);
	}

	/**
	 * The keys built and KICK0R and KICK1R addressed: built, or written by a reference (SPRUH79C
	 * 10.5.5: the unlock is the two writes, however the address is formed).
	 */
	private boolean unlock() {
		return built.containsAll(List.of(C6000DeviceMaps.KEY0, C6000DeviceMaps.KEY1)) &&
			(built.contains(C6000DeviceMaps.KICK0R) || written.contains(C6000DeviceMaps.KICK0R)) &&
			(built.contains(C6000DeviceMaps.KICK1R) || written.contains(C6000DeviceMaps.KICK1R));
	}

	/** The addresses the code builds or reads and writes by a reference. */
	private Set<Long> addressed() {
		Set<Long> all = new HashSet<>(built);
		all.addAll(read);
		all.addAll(written);
		return all;
	}

	/** The addresses the code reads or writes by a reference. */
	private Set<Long> accessed() {
		Set<Long> all = new HashSet<>(read);
		all.addAll(written);
		return all;
	}

	/** The peripheral blocks, of any C674x device, that the code addresses. */
	private Set<String> touched() {
		Set<String> names = new HashSet<>();
		for (long v : addressed())
			for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
				if ((b.devices() & C6000DeviceMaps.ALL) != 0 && b.kind() == C6000DeviceMaps.Kind.REG && v >= b.start() && v <= b.end()) names.add(b.name());
		return names;
	}

	/** The C674x devices that have a peripheral block at every peripheral address the code addresses. */
	private int candidates() {
		int mask = C6000DeviceMaps.ALL;
		for (long v : addressed()) {
			int have = 0;
			for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
				if (b.kind() == C6000DeviceMaps.Kind.REG && v >= b.start() && v <= b.end()) have |= b.devices() & C6000DeviceMaps.ALL;
			if (have != 0) mask &= have;
		}
		return mask;
	}

	/** The part of the block named {@code name} that every device in {@code devices} has; null if one lacks it. */
	private static long[] shared(String name, int devices) {
		long start = Long.MIN_VALUE, end = Long.MAX_VALUE;
		for (int d = 1; d <= C6000DeviceMaps.EVERY; d <<= 1) {
			if ((devices & d) == 0) continue;
			C6000DeviceMaps.Block row = null;
			for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
				if (b.name().equals(name) && (b.devices() & d) != 0) row = b;
			if (row == null) return null;
			start = Math.max(start, row.start());
			end = Math.min(end, row.end());
		}
		return start <= end ? new long[] { start, end } : null;
	}

	private static String devices(int mask) {
		List<String> names = new ArrayList<>();
		for (int k = 0; k < C6000DeviceMaps.DEVICE_NAMES.length; k++)
			if ((mask & 1 << k) != 0) names.add(C6000DeviceMaps.DEVICE_NAMES[k]);
		return String.join("/", names);
	}

	/** Makes the blocks all of {@link #devices} share that are not made yet. */
	private boolean applyDevice(Program program, MessageLog log) {
		Map<String, C6000DeviceMaps.Kind> kinds = new LinkedHashMap<>();
		for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS) kinds.putIfAbsent(b.name(), b.kind());
		List<String> notes = new ArrayList<>();
		int before = made.size(), named = 0;
		for (Map.Entry<String, C6000DeviceMaps.Kind> e : kinds.entrySet()) {
			String name = e.getKey();
			if (made.contains(name) || e.getValue() == C6000DeviceMaps.Kind.ASYNC || e.getValue() == C6000DeviceMaps.Kind.MIRROR) continue;
			long[] r = shared(name, devices);
			if (r == null) continue;
			if (e.getValue() == C6000DeviceMaps.Kind.REG) {
				fill(program, name, r[0], r[1], true, true, notes);
				named += name(program, name, r, notes);
			}
			else {
				long[] g = shared(name + "_GLOBAL", devices);
				if (g == null || g[1] - g[0] != r[1] - r[0]) fill(program, name, r[0], r[1], false, !name.startsWith("L2ROM"), notes);
				else memoryPair(program, name, r, g, notes);
			}
			made.add(name);
		}
		log.appendMsg(getName(), "device map of " + devices(devices) + (mode == DeviceMap.AUTO ? " (Auto: " + evidence() + ")" : "") +
			": " + (made.size() - before) + " blocks, " + named + " peripheral registers named" + (notes.isEmpty() ? "" : "; " + String.join("; ", notes)));
		return made.size() > before;
	}

	/**
	 * Names the registers of the peripheral block {@code name} that every device of
	 * {@link #devices} has at the same offset from the block's start ({@link C6000PeripheralRegisters}).
	 */
	private int name(Program program, String name, long[] range, List<String> notes) {
		for (int d = 1; d <= C6000DeviceMaps.EVERY; d <<= 1)
			for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
				if ((devices & d) != 0 && (b.devices() & d) != 0 && b.name().equals(name) && b.start() != range[0]) return 0;
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		// The block's name first, at its base, as the primary label: code holds the base in a
		// pointer and adds the offset, and a pointer named after the register at offset 0 misleads.
		Address base = space.getAddress(range[0]);
		if (memory.contains(base)) {
			try {
				program.getSymbolTable().createLabel(base, name, SourceType.ANALYSIS).setPrimary();
			}
			catch (Exception e) {
				notes.add("no name at " + base + ": " + e.getMessage());
			}
		}
		int named = 0;
		for (Map.Entry<Long, String> reg : C6000PeripheralRegisters.shared(name, devices).entrySet()) {
			if (reg.getKey() > range[1] - range[0]) continue;
			Address at = space.getAddress(range[0] + reg.getKey());
			if (!memory.contains(at)) continue;
			// Registers that share the address, each by its name; the first is the primary one.
			for (String label : reg.getValue().split("/")) {
				try {
					program.getSymbolTable().createLabel(at, label, SourceType.ANALYSIS);
				}
				catch (Exception e) {
					notes.add("no name at " + at + ": " + e.getMessage());
				}
			}
			named++;
		}
		return named;
	}

	private String evidence() {
		return (unlock() ? "the SYSCFG unlock; " : "") + "peripheral blocks addressed " + new java.util.TreeSet<>(touched());
	}

	/**
	 * A memory at its local and its second address. Where the program holds one side, the other
	 * is mapped onto it; where it holds neither, the local side is made and the second mapped onto
	 * it; where it holds parts of both, the gaps of each are filled apart. In Auto an address the
	 * program does not hold is made only where the code reads or writes there, and where it holds
	 * neither and the code does not use the local address, the second is made alone: 0080 0000h,
	 * the local L2 RAM, is also FLT_MIN, and with memory there a global holding that float is
	 * taken for a pointer. Compiled code addresses on-chip memory at its second address.
	 */
	private void memoryPair(Program program, String name, long[] local, long[] global, List<String> notes) {
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		boolean write = !name.startsWith("L2ROM");
		boolean atLocal = memory.intersects(space.getAddress(local[0]), space.getAddress(local[1]));
		boolean atGlobal = memory.intersects(space.getAddress(global[0]), space.getAddress(global[1]));
		if (atLocal && atGlobal) {
			fill(program, name, local[0], local[1], false, write, notes);
			fill(program, name + "_GLOBAL", global[0], global[1], false, write, notes);
			notes.add(name + ": the program holds parts at both addresses; not mapped onto each other");
			return;
		}
		boolean useLocal = mode != DeviceMap.AUTO || accessed(local);
		if (!atLocal && !atGlobal && !useLocal) {
			fill(program, name + "_GLOBAL", global[0], global[1], false, write, notes);
			return;
		}
		if (!atLocal && !atGlobal) fill(program, name, local[0], local[1], false, write, notes);
		long[] to = atGlobal ? global : local, from = atGlobal ? local : global;
		String mapped = atGlobal ? name : name + "_GLOBAL";
		if (atGlobal) fill(program, name + "_GLOBAL", global[0], global[1], false, write, notes);
		else if (atLocal) fill(program, name, local[0], local[1], false, write, notes);
		if (atGlobal && !useLocal || atLocal && mode == DeviceMap.AUTO && !accessed(global)) return;
		try {
			MemoryBlock b = memory.createByteMappedBlock(mapped, space.getAddress(from[0]), space.getAddress(to[0]), from[1] - from[0] + 1, false);
			b.setWrite(write);
			b.setComment("the same memory as " + space.getAddress(to[0]));
		}
		catch (Exception e) {
			notes.add(mapped + " not mapped: " + e.getMessage());
		}
	}

	/** Whether the code reads or writes in [range[0], range[1]] by a reference. */
	private boolean accessed(long[] range) {
		return accessed().stream().anyMatch(v -> v >= range[0] && v <= range[1]);
	}

	/** Makes uninitialised blocks over the parts of [start, end] that hold no memory yet. */
	private static void fill(Program program, String name, long start, long end, boolean isVolatile, boolean write, List<String> notes) {
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		AddressSet gaps = new AddressSet(space.getAddress(start), space.getAddress(end)).subtract(memory);
		int k = 0;
		for (AddressRange g : gaps) {
			String n = k++ == 0 ? name : name + "_" + k;
			try {
				MemoryBlock b = memory.createUninitializedBlock(n, g.getMinAddress(), g.getLength(), false);
				b.setRead(true);
				b.setWrite(write);
				b.setExecute(false);
				b.setVolatile(isVolatile);
			}
			catch (Exception e) {
				notes.add(n + " not made: " + e.getMessage());
			}
		}
		if (gaps.isEmpty()) notes.add(name + ": the program already holds all of it");
	}

	/** The EMIFA windows, by option or by evidence; the DM6446 has each async one at two addresses, each judged alone. */
	private boolean applyWindows(Program program, MessageLog log) {
		boolean changed = false;
		Set<Long> addressed = addressed();
		for (int k = 0; k < CS.length; k++) {
			int cs = CS[k];
			for (String name : cs == 0 ? new String[] { "EMIFA_SDRAM" } : new String[] { "EMIFA_CS" + cs, "EMIFA_CS" + cs + "_SHADOW" })
				changed |= applyWindow(program, name, cs, windows[k], addressed, log);
		}
		return changed;
	}

	private boolean applyWindow(Program program, String name, int cs, Window w, Set<Long> addressed, MessageLog log) {
		Memory memory = program.getMemory();
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		long[] r = shared(name, devices);
		if (r == null || made.contains(name)) return false;
		if (w == Window.NONE) return false;
		Address s = space.getAddress(r[0]), e = space.getAddress(r[1]);
		String why = null;
		boolean isVolatile = false;
		if (w == Window.MEMORY) why = "option: memory";
		else if (w == Window.DEVICE) {
			why = "option: device";
			isVolatile = true;
		}
		else if (image(memory, s, e)) why = "the program's image lies in it";
		// SDRAM: an address in it is no evidence, since its range is that of the floats from 2.0 up.
		else if (cs == 0) {
			if (written.contains(C6000DeviceMaps.SDCR) || built.contains(C6000DeviceMaps.SDCR)) why = "the code addresses SDCR";
		}
		else if (addressed.contains(C6000DeviceMaps.asyncConfig(shared("EMIFA_CTRL", devices)[0], cs))) {
			why = "the code addresses its configuration register";
			isVolatile = true;
		}
		else {
			// A read or a write, not a built constant: one there is as often a multiplier
			// (6666 6667h divides by ten) as an address.
			for (long v : accessed())
				if (v >= r[0] && v <= r[1]) {
					why = "the code reads or writes in it";
					isVolatile = true;
					break;
				}
		}
		if (why == null) return false;
		List<String> notes = new ArrayList<>();
		fill(program, name, r[0], r[1], isVolatile, true, notes);
		made.add(name);
		log.appendMsg(getName(), name + (isVolatile ? " volatile" : " memory") + " (" + why + ")" + (notes.isEmpty() ? "" : "; " + String.join("; ", notes)));
		return true;
	}

	/** Whether loaded bytes (an initialised block) lie in [s, e]; a block of the user's own without bytes is no image. */
	private static boolean image(Memory memory, Address s, Address e) {
		for (MemoryBlock b : memory.getBlocks())
			if (b.isInitialized() && b.getStart().compareTo(e) <= 0 && b.getEnd().compareTo(s) >= 0) return true;
		return false;
	}

	/**
	 * Records the constants the code in the set builds, MVK(L) then MVKH, and the megamodule parts
	 * they address; and the addresses its references read and write.
	 */
	private void scan(Program program, AddressSetView set, TaskMonitor monitor) throws CancelledException {
		Map<Register, Long> low = new HashMap<>();
		Address last = null;
		for (Instruction insn : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			// A gap is another run of code: a low half from before it is not this one's.
			if (last == null || !insn.getMinAddress().equals(last)) low.clear();
			last = insn.getMaxAddress().next();
			for (Reference ref : insn.getReferencesFrom()) {
				RefType type = ref.getReferenceType();
				if (!ref.isMemoryReference() || !ref.getToAddress().isMemoryAddress()) continue;
				long to = ref.getToAddress().getOffset();
				if (type.isWrite()) written.add(to);
				else if (type.isRead()) read.add(to);
			}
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
				built.add(address);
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
			(mode == DeviceMap.AUTO ? " (Auto: the code builds register addresses of " + seen + (seen.size() < 2 ? "; device family evidence" : "") + ")" : "") +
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
