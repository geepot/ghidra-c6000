/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package c6000;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Issue #71: every member of an execute packet reads its operands before any member writes (SPRUFE8B 3.5),
 * but p-code runs the members in order. Where a member reads a register an earlier member writes, the
 * earlier member's write is staged: its register keeps the old value and the result waits in a
 * C6000_NEW register until the last member that reads the old value has run (c6000.sinc StagePre,
 * StagePost and StageCommit, selected by context fields this analyzer sets). A read this cannot stage
 * stays for the same-packet hazard warning.
 */
public final class C6000PacketStagingAnalyzer extends AbstractAnalyzer {
	/** On an LDW: drop the two low address bits (LdwLow). The bit is c_branch_terminal, which a load has no other use for. */
	private static final String LDW_ALIGN = "c_branch_terminal";
	private static final String[] FIELDS = { "c_staged", "c_defer", "c_defer_pair", "c_defer_reg", "c_cm1", "c_cm1_reg", "c_cm2", "c_cm2_reg",
		"c_defer_ran", "c_defer_creg", "c_defer_z", "c_cm1_ran", "c_cm2_ran", "c_defer_slot", "c_cm1_slot", "c_cm2_slot", LDW_ALIGN };
	/** Every field that changes native lifting only: staging, latched branches with their landings, implied guards (C6000ImpliedGuardAnalyzer), predicate regions (C6000RegionAnalyzer), predicate drops (C6000PredicateDropAnalyzer), latch copies (C6000BranchPairAnalyzer) and software loops (C6000SoftwareLoops). */
	static final String[] LIFTING = { "c_staged", "c_defer", "c_defer_pair", "c_defer_reg", "c_cm1", "c_cm1_reg", "c_cm2", "c_cm2_reg",
		"c_defer_ran", "c_defer_creg", "c_defer_z", "c_cm1_ran", "c_cm2_ran", "c_defer_slot", "c_cm1_slot", "c_cm2_slot",
		"c_inert_wrap", "c_inert", "c_latch_t", "c_land1", "c_land1_ind", "c_land1_t", "c_land1_sure", "c_land1_disp",
		"c_land2", "c_land2_ind", "c_land2_t", "c_land2_sure", "c_land2_disp", "c_guard", "c_guard_reg", "c_guard_nz",
		"c_hoist", "c_hoist_n", "c_hoisted", "c_drop", "c_lcopy", "c_lcopy_t", "c_lcopy_neg",
		"c_spany", "c_sphead", "c_spkind", "c_spforce", "c_spmasked", "c_spbuf", "c_spmoved", "c_sphoist", "c_spback", "c_spback_disp",
		"c_spexit_disp", "c_spwreg", "c_spwz", "c_spsave", "c_spsreg" };

	public C6000PacketStagingAnalyzer() {
		super("C6000 Packet Staging",
			"Stages a packet member's write when a later member of its execute packet reads the old value, " +
				"so native lifting reads before it writes as the hardware does",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After the windows are final; before the same-packet hazard warning.
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after().after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_staged") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int staged = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			// An active reviewed schedule already reads each packet's operands before its writes.
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			try {
				staged += stage(program, function, monitor);
			}
			catch (MemoryAccessException e) {
				Msg.debug(this, "Skipped " + function.getName() + ": " + e.getMessage());
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (Exception e) {
				log.appendMsg(getName(), "left " + function.getName() + " unstaged: " + e.getMessage());
			}
		}
		if (staged > 0) Msg.info(this, getName() + "> staged " + staged + " write(s)");
		return true;
	}

	/** Clear the staging fields of a decode context: what the instruction is without staging. */
	static void unstage(Program program, ghidra.program.model.lang.ProcessorContextImpl context) {
		if (program.getRegister("c_staged") == null) return;
		for (String name : LIFTING)
			context.setRegisterValue(new ghidra.program.model.lang.RegisterValue(program.getRegister(name), BigInteger.ZERO));
	}

	/**
	 * The instruction without staging: what the hardware instruction reads, writes and does. Analyses
	 * that model the pipeline themselves ask this, not the staged listing.
	 */
	static Instruction hardware(Instruction ins) {
		// The analyses ask this for the same instruction objects many times between changes to the
		// program; each answer costs a context read from the database and often a decode. Kept with
		// the reads it made, so a delay-window proof's read set sees them on a hit (C6000ReadCache).
		return HARDWARE.get(ins.getProgram(), ins, ins, () -> hardwareNow(ins));
	}

	private static final C6000ReadCache<Instruction, Instruction> HARDWARE = new C6000ReadCache<>(true, 200_000);

	private static Instruction hardwareNow(Instruction ins) {
		Program program = ins.getProgram();
		Register[] fields = HARDWARE_FIELDS.computeIfAbsent(program.getLanguage(), C6000PacketStagingAnalyzer::hardwareFields);
		if (fields.length == 0) return ins;
		// One context read per instruction: reading each field on its own goes to the database again.
		var value = context(ins);
		if (value == null) return ins;
		boolean any = false;
		for (Register field : fields) {
			BigInteger set = value.getRegisterValue(field).getUnsignedValue();
			any |= set != null && set.signum() != 0;
		}
		if (!any) return ins;
		try {
			var context = new ghidra.program.model.lang.ProcessorContextImpl(program.getLanguage());
			context.setRegisterValue(value);
			unstage(program, context);
			var buffer = new ghidra.program.model.mem.DumbMemBufferImpl(program.getMemory(), ins.getAddress());
			var prototype = program.getLanguage().parse(buffer, context, ins.isInDelaySlot());
			return new ghidra.app.util.PseudoInstruction(program, ins.getAddress(), prototype, buffer, context);
		}
		catch (Exception e) {
			return ins;
		}
	}

	private static final Map<ghidra.program.model.lang.Language, Register[]> HARDWARE_FIELDS =
		new java.util.concurrent.ConcurrentHashMap<>();

	/** The context fields that make the listing's instruction differ from the hardware's; none without staging. */
	private static Register[] hardwareFields(ghidra.program.model.lang.Language language) {
		if (language.getRegister("c_staged") == null) return new Register[0];
		List<Register> fields = new ArrayList<>();
		for (String name : STAGED_OR_LATCHED) fields.add(language.getRegister(name));
		for (String name : new String[] { "c_guard", "c_hoist", "c_hoisted", "c_drop", "c_lcopy", "c_spany" }) fields.add(language.getRegister(name));
		return fields.toArray(Register[]::new);
	}

	/** The fields that mark an instruction staged or part of a latched branch. */
	private static final String[] STAGED_OR_LATCHED = { "c_staged", "c_cm1", "c_cm2", "c_inert_wrap", "c_inert", "c_land1", "c_land2" };

	/** Is this instruction staged, or a latched branch or its landing? Its p-code is then more than the hardware instruction's. */
	static boolean stagedOrLatched(Instruction ins) {
		Program program = ins.getProgram();
		if (program.getRegister("c_staged") == null) return false;
		var value = ins.getRegisterValue(program.getLanguage().getContextBaseRegister());
		if (value == null) return false;
		for (String name : STAGED_OR_LATCHED) {
			BigInteger set = value.getRegisterValue(program.getRegister(name)).getUnsignedValue();
			if (set != null && set.signum() != 0) return true;
		}
		return false;
	}

	/**
	 * The hardware instruction's flow, with the listing's override: a latched branch is still a
	 * branch, and the instruction it lands behind is not. A latched branch has no override of its own,
	 * which would change the landing it may carry for another branch: it is a call or a return as
	 * the landing that reads its latch says.
	 */
	public static synchronized ghidra.program.model.symbol.FlowType flow(Instruction ins) {
		// Like hardware(): the walker asks this for the same instruction many times between program
		// changes, and for an inert (latched) branch each answer scans a window of up to MAX_WINDOW
		// instructions (landingSite). Cache it with the same program-modification invalidation.
		Program owner = ins.getProgram();
		long stamp = owner.getModificationNumber();
		if (flowOf.get() != owner || flowStamp != stamp || flowCache.size() > 200_000) {
			// A new map: IdentityHashMap.clear() wipes its whole table, which keeps the size it grew to,
			// and the stamp changes after every write.
			if (!flowCache.isEmpty()) flowCache = new java.util.IdentityHashMap<>();
			flowOf = new java.lang.ref.WeakReference<>(owner);
			flowStamp = stamp;
		}
		ghidra.program.model.symbol.FlowType known = flowCache.get(ins);
		if (known == null) flowCache.put(ins, known = flowNow(ins));
		return known;
	}

	private static java.util.IdentityHashMap<Instruction, ghidra.program.model.symbol.FlowType> flowCache =
		new java.util.IdentityHashMap<>();
	private static java.lang.ref.WeakReference<Program> flowOf = new java.lang.ref.WeakReference<>(null);
	private static long flowStamp;

	/**
	 * Analysis is over: drop the instruction caches. They are static, and their keys are instructions,
	 * which reach their program; the weak program reference does not help while an entry holds one.
	 * Kept, they hold up to 200,000 instructions (about 741 B each once nothing else does) until the
	 * next call, and in the tool they keep a closed program's objects alive. New maps, because
	 * IdentityHashMap.clear() keeps its full-size table. Anything asked after this just refills them.
	 */
	@Override
	public void analysisEnded(Program program) {
		release();
	}

	static synchronized void release() {
		HARDWARE.release();
		CONTEXT.release();
		flowCache = new java.util.IdentityHashMap<>();
		flowOf = new java.lang.ref.WeakReference<>(null);
	}

	private static ghidra.program.model.symbol.FlowType flowNow(Instruction ins) {
		Instruction hardware = hardware(ins);
		if (hardware == ins) return ins.getFlowType();
		var override = ins.getFlowOverride();
		if (inert(ins)) {
			Instruction site = landingSite(ins);
			int kind = site == null ? 0 : landingKind(site, field(ins, "c_latch_t"));
			override = kind == 2 ? ghidra.program.model.listing.FlowOverride.CALL :
				kind == 3 ? ghidra.program.model.listing.FlowOverride.RETURN : ghidra.program.model.listing.FlowOverride.NONE;
		}
		return ghidra.program.model.listing.FlowOverride.getModifiedFlowType(hardware.getFlowType(), override);
	}

	/**
	 * The instruction the latched branch {@code branch} lands behind in address order: the first one
	 * from it on that carries a landing for its latch, which is not used again until then. Null if none.
	 */
	public static Instruction landingSite(Instruction branch) {
		int slot = field(branch, "c_latch_t");
		Instruction at = branch;
		// The rest of its execute packet and five more of up to eight instructions (SPRUFE8B 3.5; issue #122).
		for (int n = 0; n <= C6000CallAnalyzer.MAX_WINDOW && at != null; n++, at = at.getNext())
			if (landingKind(at, slot) != 0) return at;
		return null;
	}

	/** The kind of the landing {@code ins} carries for latch {@code slot}: 1 jump, 2 call, 3 return; 0 if none. */
	private static int landingKind(Instruction ins, int slot) {
		for (String name : new String[] { "c_land1", "c_land2" }) {
			int kind = field(ins, name);
			if (kind != 0 && field(ins, name + "_t") == slot) return kind;
		}
		return 0;
	}

	static int field(Instruction ins, String name) {
		BigInteger value = value(ins, ins.getProgram().getRegister(name), false);
		return value == null ? 0 : value.intValue();
	}

	/** True when {@code ins} is a latched branch: it records its predicate and target and transfers elsewhere. */
	public static boolean inert(Instruction ins) {
		BigInteger value = value(ins, ins.getProgram().getRegister("c_inert"), false);
		return value != null && value.signum() != 0;
	}

	/**
	 * {@code ins.getValue(field, signed)} for a context field, from one read of the instruction's whole context.
	 * The analyses read up to a dozen fields of the same instructions again and again between changes, each read a
	 * database lookup. Stored bits override the default ones in both reads, field by field, so the answer is the same.
	 * Another register is read as asked.
	 */
	static BigInteger value(Instruction ins, Register field, boolean signed) {
		if (field == null) return null;
		if (!field.isProcessorContext()) return ins.getValue(field, signed);
		RegisterValue all = context(ins);
		BigInteger value = null;
		if (all != null) {
			RegisterValue part = all.getRegisterValue(field);
			value = signed ? part.getSignedValue() : part.getUnsignedValue();
		}
		if (CONTEXT_CHECK) {
			BigInteger direct = C6000Recording.raw(ins).getValue(field, signed);
			if (!java.util.Objects.equals(direct, value) && contextMismatches++ < 50)
				Msg.warn(C6000PacketStagingAnalyzer.class, "C6000 ContextCheck> " + field.getName() + " at " +
					C6000Recording.raw(ins).getAddress() + ": " + direct + " read, " + value + " from the whole context");
			return direct;
		}
		return value;
	}

	/** The instruction's whole context, read once until the program changes (with its read, for a proof's recording). */
	static RegisterValue context(Instruction ins) {
		return CONTEXT.get(ins.getProgram(), ins, ins,
			() -> ins.getRegisterValue(ins.getProgram().getLanguage().getContextBaseRegister()));
	}

	private static final C6000ReadCache<Instruction, RegisterValue> CONTEXT = new C6000ReadCache<>(true, 200_000);
	/** -Dc6000.contextCheck=true: read each field directly too, log where the two differ, and use the direct one. */
	private static final boolean CONTEXT_CHECK = Boolean.getBoolean("c6000.contextCheck");
	private static int contextMismatches;

	/** True when a latched branch lands behind {@code ins}. */
	static boolean landing(Instruction ins) {
		for (String name : new String[] { "c_land1", "c_land2" }) {
			BigInteger value = value(ins, ins.getProgram().getRegister(name), false);
			if (value != null && value.signum() != 0) return true;
		}
		return false;
	}

	static PcodeOp[] hardwarePcode(Instruction ins) {
		return hardware(ins).getPcode();
	}

	/** True when {@code writer}'s write to {@code register} is staged. */
	static boolean staged(Program program, Instruction writer, Varnode register) {
		Register defer = program.getRegister("c_defer");
		if (defer == null) return false;
		BigInteger on = value(writer, defer, false);
		int[] index = index(program, register);
		// An unset field reads as null: register 0 (A0) is then what it selects.
		BigInteger held = value(writer, program.getRegister("c_defer_reg"), false);
		BigInteger pair = value(writer, program.getRegister("c_defer_pair"), false);
		if (on == null || on.intValue() != 1 || index == null) return false;
		int reg = held == null ? 0 : held.intValue();
		boolean both = pair != null && pair.intValue() == 1;
		for (int i : index) if (i != reg && !(both && i == (reg ^ 1))) return false;
		return true;
	}

	/**
	 * The staging indexes a write covers: one whole A or B register (0-31, 32-63), or both halves
	 * of a register pair, even half first; null for anything else.
	 */
	static int[] index(Program program, Varnode v) {
		if (v.getSize() == 8) {
			Register pair = program.getRegister(v.getAddress(), 8);
			if (pair == null) return null;
			int[] halves = new int[2];
			int n = 0;
			for (Register half : pair.getChildRegisters()) {
				Integer i = half.getMinimumByteSize() == 4 ? index(half) : null;
				if (i == null || n == 2) return null;
				halves[n++] = i;
			}
			if (n != 2 || (halves[0] ^ halves[1]) != 1) return null;
			return new int[] { Math.min(halves[0], halves[1]), Math.max(halves[0], halves[1]) };
		}
		Register r = v.getSize() == 4 ? program.getRegister(v.getAddress(), 4) : null;
		Integer i = r == null ? null : index(r);
		return i == null ? null : new int[] { i };
	}

	private static Integer index(Register r) {
		if (!r.getName().matches("[AB]([0-9]|[12][0-9]|3[01])")) return null;
		return (r.getName().charAt(0) == 'B' ? 32 : 0) + Integer.parseInt(r.getName().substring(1));
	}

	private static boolean transfer(Instruction ins) {
		var flow = C6000PacketStagingAnalyzer.flow(ins);
		return flow.isJump() || flow.isCall() || flow.isTerminal() || ins.getPrototype().hasDelaySlots();
	}

	/** A BDEC with a delay window, which its packet's other members run in. */
	private static boolean counts(Instruction ins) {
		return C6000CallAnalyzer.baseName(ins).startsWith("BDEC.") && ins.getPrototype().hasDelaySlots();
	}

	/** One staged write: the member that writes, its register, the member after which the result is committed, and where it waits (c_defer_slot).
	 *  {@code carriers}: writers on other ways to the committer, held for the same commit (C6000ResultsInFlight.carried).
	 *  {@code high}: where a pair's odd register is committed. */
	private record Stage(Instruction writer, int[] registers, Instruction committer, int slot, List<Instruction> carriers, Instruction high) {
		Stage(Instruction writer, int[] registers, Instruction committer, int slot, List<Instruction> carriers) {
			this(writer, registers, committer, slot, carriers, committer);
		}
	}

	/** Where the write {@code writer} holds for {@code register} is committed: the first instruction after it that carries the commit; null if none. */
	static Address committed(Program program, Instruction writer, Varnode register) {
		if (!staged(program, writer, register)) return null;
		int[] index = index(program, register);
		Instruction at = writer;
		for (int n = 0; n < 4 * C6000CallAnalyzer.MAX_WINDOW && at != null; n++, at = at.getNext())
			for (String slot : new String[] { "c_cm1", "c_cm2" })
				if (field(at, slot) == 1 && field(at, slot + "_reg") == index[0] && field(at, slot + "_slot") == field(writer, "c_defer_slot")) return at.getAddress();
		return null;
	}

	private static int stage(Program program, Function function, TaskMonitor monitor) throws Exception {
		// The old reads of each writer's register, grouped by writer: first those of its own execute
		// packet, as before; then the later ones of a result that lands cycles after (issue #152).
		Map<Address, Stage> byWriter = new LinkedHashMap<>();
		Map<Address, Integer> commits = new HashMap<>();
		for (boolean late : new boolean[] { false, true }) {
			Map<Address, List<C6000SamePacketHazardAnalyzer.OldRead>> reads = new LinkedHashMap<>();
			for (var read : late ? C6000SamePacketHazardAnalyzer.lateReads(program, function, monitor) :
					C6000SamePacketHazardAnalyzer.oldReads(program, function, monitor))
				// Held only as far as control cannot come in or leave before the commit; a later
				// reader then keeps its warning.
				if (read.straight()) reads.computeIfAbsent(read.writer().getAddress(), k -> new ArrayList<>()).add(read);
			for (var mine : reads.values()) {
				Instruction writer = mine.get(0).writer();
				int[] registers = index(program, mine.get(0).register());
				// One whole A or B register, or one pair, per writer; a transfer's own writes are not its peers' to read,
				// but for the counter of a BDEC.
				if (registers == null || transfer(writer) && !counts(writer) ||
					mine.stream().anyMatch(r -> !r.register().equals(mine.get(0).register()))) continue;
				Instruction last = mine.get(mine.size() - 1).reader();
				// In a software loop one of the two may run on the first pass only: the commit would then go without its write.
				if (field(writer, "c_spmasked") != field(last, "c_spmasked")) continue;
				Stage before = byWriter.get(writer.getAddress());
				// A write already held for its own packet is held on for the same register only.
				if (before != null && (!java.util.Arrays.equals(before.registers(), registers) ||
					last.getAddress().compareTo(before.committer().getAddress()) <= 0)) continue;
				// Two results at most are committed after one member; a pair takes both.
				if (commits.merge(last.getAddress(), registers.length, Integer::sum) > 2) {
					commits.merge(last.getAddress(), -registers.length, Integer::sum);
					continue;
				}
				List<Instruction> carriers = mine.stream().flatMap(r -> r.carriers().stream()).distinct().toList();
				if (before != null) commits.merge(before.committer().getAddress(), -registers.length, Integer::sum);
				byWriter.put(writer.getAddress(), new Stage(writer, registers, last, 0, carriers));
			}
		}
		// Several results in flight into one register: each held to its own landing, instead of what is held above.
		Map<Address, Map<Address, Integer>> carried = new HashMap<>();
		for (Stage stage : byWriter.values())
			carried.computeIfAbsent(stage.committer().getAddress(), k -> new HashMap<>()).put(stage.writer().getAddress(), stage.registers().length);
		for (var one : C6000LateQueue.plan(program, function, carried, monitor))
			byWriter.put(one.writer().getAddress(), new Stage(one.writer(), one.registers(), one.committers()[0], one.slot(), List.of(),
				one.committers()[one.committers().length - 1]));
		List<Stage> stages = new ArrayList<>(byWriter.values());
		// A writer held for another way's commit must have none of its own, and that commit no condition.
		stages.removeIf(s -> !s.carriers().isEmpty() && (runs(program, s) != null ||
			s.carriers().stream().anyMatch(c -> byWriter.containsKey(c.getAddress()))));
		Set<Address> align = unaligned(program, function);
		Map<Address, Map<String, Integer>> wanted = wanted(program, stages);
		for (Address at : align) wanted.computeIfAbsent(at, k -> new HashMap<>()).put(LDW_ALIGN, 1);
		apply(program, function, wanted, monitor);
		// Keep only what the p-code now does; anything else goes back and stays a warned hazard.
		List<Stage> held = new ArrayList<>();
		for (Stage stage : stages) if (holds(program, stage)) held.add(stage);
		if (held.size() != stages.size()) {
			wanted = wanted(program, held);
			for (Address at : align) wanted.computeIfAbsent(at, k -> new HashMap<>()).put(LDW_ALIGN, 1);
			apply(program, function, wanted, monitor);
		}
		return held.size();
	}

	/**
	 * The function's LDWs whose base register may hold, as the load runs, a constant that is no
	 * word address: one with a low bit set, or in the last word of the address space, as the -1
	 * cl6x's _args_main tests __c_args__ against. Followed to such a load, the decompiler makes a
	 * four-byte varnode there, past the end of the space, and gives up on the function; these loads
	 * drop the low bits of their address (LDW_ALIGN, c6000_sem_ldw).
	 * The constants are followed through the p-code the decompiler reads, from the entry along
	 * fall-throughs and p-code jumps: a register holds a few possible constants, or none known. A
	 * call keeps only the calling convention's unaffected registers; a load, or an op this does not
	 * evaluate, leaves no constant. Paths join by union, so a constant on any path counts. Only
	 * loads {@link #everyLoad} marks are marked, and all of them where the walk cannot follow: a
	 * load it never reaches (behind a jump through a register with no known target), or a long walk.
	 */
	private static Set<Address> unaligned(Program program, Function function) {
		Set<Address> rough = everyLoad(program, function);
		if (rough.isEmpty()) return rough;
		var listing = program.getListing();
		var body = function.getBody();
		var model = function.getCallingConvention() != null ? function.getCallingConvention() :
			program.getCompilerSpec().getDefaultCallingConvention();
		Set<Long> kept = new java.util.HashSet<>();
		if (model != null) for (Varnode v : model.getUnaffectedList()) if (v.isRegister()) kept.add(key(v));
		Map<Address, Map<Long, Set<Long>>> in = new HashMap<>();
		Instruction entry = listing.getInstructionAt(function.getEntryPoint());
		if (entry == null) return rough;
		in.put(entry.getMinAddress(), new HashMap<>());
		java.util.Deque<Address> work = new java.util.ArrayDeque<>(List.of(entry.getMinAddress()));
		// ponytail: a bound on the instructions walked; past it, the rough marks stand.
		for (int budget = 50_000; !work.isEmpty(); budget--) {
			if (budget == 0) return rough;
			Address at = work.pop();
			Instruction insn = listing.getInstructionAt(at);
			if (insn == null) continue;
			List<Map.Entry<Address, Map<Long, Set<Long>>>> exits = new ArrayList<>();
			run(insn, in.get(at), kept, exits);
			for (var exit : exits) {
				Address to = exit.getKey();
				if (!body.contains(to) || listing.getInstructionAt(to) == null) continue;
				Map<Long, Set<Long>> old = in.get(to);
				Map<Long, Set<Long>> joined = old == null ? exit.getValue() : join(old, exit.getValue());
				if (old == null || !joined.equals(old)) {
					in.put(to, joined);
					work.add(to);
				}
			}
		}
		Set<Address> marked = new java.util.TreeSet<>();
		for (Address at : rough) {
			Map<Long, Set<Long>> state = in.get(at);
			if (state == null) {
				marked.add(at);
				continue;
			}
			for (Object part : hardware(listing.getInstructionAt(at)).getOpObjects(0)) {
				if (!(part instanceof Register r)) continue;
				Set<Long> values = state.get(key(r.getAddress().getOffset(), r.getMinimumByteSize()));
				if (values != null && values.stream().anyMatch(C6000PacketStagingAnalyzer::noWord)) marked.add(at);
			}
		}
		return marked;
	}

	/** At most this many constants per register; past it, only "some constant that is no word address" is kept. */
	private static final int CONSTANTS = 8;
	/** Stands for a constant that is no word address among more than {@link #CONSTANTS}. */
	private static final long NO_WORD = Long.MIN_VALUE;

	private static boolean noWord(long value) {
		return value == NO_WORD || (value & 3) != 0 || (value & 0xffffffffL) >= 0xfffffffcL;
	}

	private static long key(Varnode v) {
		return key(v.getOffset(), v.getSize());
	}

	private static long key(long offset, int size) {
		return offset << 8 | size;
	}

	private static Map<Long, Set<Long>> join(Map<Long, Set<Long>> a, Map<Long, Set<Long>> b) {
		Map<Long, Set<Long>> joined = new HashMap<>(a);
		for (var e : b.entrySet()) joined.merge(e.getKey(), e.getValue(), C6000PacketStagingAnalyzer::union);
		return joined;
	}

	private static Set<Long> union(Set<Long> a, Set<Long> b) {
		Set<Long> u = new java.util.TreeSet<>(a);
		u.addAll(b);
		return capped(u);
	}

	private static Set<Long> capped(Set<Long> values) {
		if (values.size() <= CONSTANTS) return values;
		return values.stream().anyMatch(C6000PacketStagingAnalyzer::noWord) ? Set.of(NO_WORD) : null;
	}

	/**
	 * Run one instruction's p-code on {@code state} (registers and temporaries; its own jumps by
	 * op index) and add where it goes on, with the state there.
	 */
	private static void run(Instruction insn, Map<Long, Set<Long>> state, Set<Long> kept,
			List<Map.Entry<Address, Map<Long, Set<Long>>>> exits) {
		PcodeOp[] ops = insn.getPcode();
		List<Map<Long, Set<Long>>> at = new ArrayList<>();
		for (int i = 0; i <= ops.length; i++) at.add(null);
		at.set(0, new HashMap<>(state));
		for (int i = 0, guard = 0; i < ops.length && guard < 10_000; i++, guard++) {
			Map<Long, Set<Long>> now = at.get(i);
			if (now == null) continue;
			PcodeOp op = ops[i];
			int code = op.getOpcode();
			Map<Long, Set<Long>> next = new HashMap<>(now);
			boolean falls = true;
			switch (code) {
				case PcodeOp.BRANCH, PcodeOp.CBRANCH -> {
					Varnode target = op.getInput(0);
					if (target.isConstant()) {
						int to = i + (int) target.getOffset();
						if (to >= 0 && to <= ops.length) {
							var old = at.get(to);
							var joined = old == null ? next : join(old, next);
							if (old == null || !joined.equals(old)) {
								at.set(to, joined);
								// A jump back in the op list: run from there again.
								if (to <= i) i = to - 1;
							}
						}
					}
					else if (target.isAddress()) exits.add(Map.entry(target.getAddress(), next));
					falls = code == PcodeOp.CBRANCH;
				}
				case PcodeOp.BRANCHIND -> {
					// A return through B3, or a jump nothing resolved: the decompiler follows it
					// nowhere either. Code only it reaches keeps the rough marks.
					for (Address to : insn.getFlows()) exits.add(Map.entry(to, next));
					falls = false;
				}
				case PcodeOp.RETURN -> falls = false;
				case PcodeOp.CALL, PcodeOp.CALLIND -> next.keySet().removeIf(k -> k >= 0 && !kept.contains(k));
				default -> {
					Varnode out = op.getOutput();
					if (out != null) write(next, out, value(op, now));
				}
			}
			if (falls && i + 1 <= ops.length) {
				var old = at.get(i + 1);
				at.set(i + 1, old == null ? next : join(old, next));
			}
		}
		Map<Long, Set<Long>> end = at.get(ops.length);
		if (end != null && insn.getFallThrough() != null) {
			// Temporaries end with the instruction.
			end.keySet().removeIf(k -> k < 0);
			exits.add(Map.entry(insn.getFallThrough(), end));
		}
		for (var exit : exits) exit.getValue().keySet().removeIf(k -> k < 0);
	}

	/** Registers are keyed by offset and size; temporaries by a negative key, so they end with the instruction. */
	private static long slot(Varnode v) {
		return v.isRegister() ? key(v) : v.isUnique() ? -1 - key(v) : Long.MIN_VALUE;
	}

	private static void write(Map<Long, Set<Long>> state, Varnode out, Set<Long> values) {
		long k = slot(out);
		if (k == Long.MIN_VALUE) return;
		if (out.isRegister()) {
			// A write ends what is known of every register it overlaps (a pair and its halves).
			long lo = out.getOffset(), hi = lo + out.getSize();
			state.keySet().removeIf(o -> {
				if (o < 0) return false;
				long offset = o >>> 8, size = o & 0xff;
				return offset < hi && lo < offset + size;
			});
		}
		if (values == null) state.remove(k);
		else state.put(k, values);
	}

	private static Set<Long> read(Varnode v, Map<Long, Set<Long>> state) {
		if (v.isConstant()) return Set.of(v.getOffset());
		long k = slot(v);
		return k == Long.MIN_VALUE ? null : state.get(k);
	}

	/** What the op may write, as constants; null where nothing is known. */
	private static Set<Long> value(PcodeOp op, Map<Long, Set<Long>> state) {
		int code = op.getOpcode();
		int n = op.getNumInputs();
		List<Set<Long>> inputs = new ArrayList<>();
		for (int i = 0; i < n; i++) {
			Set<Long> v = read(op.getInput(i), state);
			if (v == null) return null;
			inputs.add(v);
		}
		boolean someNoWord = inputs.stream().anyMatch(v -> v.contains(NO_WORD));
		if (code == PcodeOp.COPY) return inputs.get(0);
		if (someNoWord) return Set.of(NO_WORD);
		int size = op.getOutput().getSize();
		long mask = size >= 8 ? -1L : (1L << (8 * size)) - 1;
		Set<Long> out = new java.util.TreeSet<>();
		if (n == 1) {
			for (long a : inputs.get(0)) {
				Long r = switch (code) {
					case PcodeOp.INT_ZEXT -> a;
					case PcodeOp.INT_SEXT -> {
						int from = op.getInput(0).getSize();
						long sign = 1L << (8 * from - 1);
						yield from >= 8 ? a : (a & ((sign << 1) - 1)) - ((a & sign) << 1);
					}
					case PcodeOp.INT_NEGATE -> ~a;
					case PcodeOp.INT_2COMP -> -a;
					default -> null;
				};
				if (r == null) return null;
				out.add(r & mask);
				if (out.size() > CONSTANTS) return capped(out);
			}
			return out;
		}
		if (n != 2) return null;
		for (long a : inputs.get(0)) for (long b : inputs.get(1)) {
			Long r = switch (code) {
				case PcodeOp.INT_ADD -> a + b;
				case PcodeOp.INT_SUB -> a - b;
				case PcodeOp.INT_AND -> a & b;
				case PcodeOp.INT_OR -> a | b;
				case PcodeOp.INT_XOR -> a ^ b;
				case PcodeOp.INT_MULT -> a * b;
				case PcodeOp.INT_LEFT -> b >= 64 ? 0L : a << b;
				case PcodeOp.INT_RIGHT -> b >= 64 ? 0L : a >>> b;
				case PcodeOp.INT_SRIGHT -> {
					int bits = 8 * op.getInput(0).getSize();
					long signed = bits >= 64 ? a : (a << (64 - bits)) >> (64 - bits);
					yield signed >> Math.min(b, 63);
				}
				case PcodeOp.SUBPIECE -> b >= 8 ? 0L : a >>> (8 * b);
				case PcodeOp.PIECE -> (a << (8 * op.getInput(1).getSize())) | b;
				default -> null;
			};
			if (r == null) return null;
			out.add(r & mask);
			if (out.size() > CONSTANTS) return capped(out);
		}
		return out;
	}

	/**
	 * Every LDW of the function through a register it gives a constant that is no word address
	 * anywhere (see {@link #unaligned}): what {@link #unaligned} marks where its walk cannot follow
	 * the constants. A constant is what MVK, or MVK/MVKL and MVKH on one register, write, and
	 * every copy of that register.
	 */
	private static Set<Address> everyLoad(Program program, Function function) {
		Set<Address> marked = new java.util.TreeSet<>();
		if (program.getRegister(LDW_ALIGN) == null) return marked;
		Map<Register, Long> low = new HashMap<>();
		Set<Register> odd = new java.util.HashSet<>();
		List<Instruction> loads = new ArrayList<>();
		List<Register[]> copies = new ArrayList<>();
		for (Instruction listed : program.getListing().getInstructions(function.getBody(), true)) {
			Instruction insn = hardware(listed);
			String name = C6000CallAnalyzer.baseName(insn);
			name = name.contains(".") ? name.substring(0, name.indexOf('.')) : name;
			if (C6000CallAnalyzer.baseName(insn).startsWith("LDW.")) loads.add(listed);
			for (PcodeOp op : insn.getPcode()) {
				if (op.getOpcode() != PcodeOp.COPY || !op.getInput(0).isRegister() || !op.getOutput().isRegister()) continue;
				Register from = program.getRegister(op.getInput(0)), to = program.getRegister(op.getOutput());
				if (from != null && to != null) copies.add(new Register[] { from, to });
			}
			Register dst = insn.getNumOperands() == 2 ? insn.getRegister(1) : null;
			ghidra.program.model.scalar.Scalar value = insn.getNumOperands() == 2 ? insn.getScalar(0) : null;
			if (dst == null || value == null) continue;
			Long constant = null;
			if (name.equals("MVK") || name.equals("MVKL")) {
				low.put(dst, value.getValue());
				constant = value.getValue();
			}
			else if (name.equals("MVKH") && low.containsKey(dst))
				constant = ((value.getUnsignedValue() & 0xffffL) << 16) | (low.get(dst) & 0xffffL);
			if (constant != null && ((constant & 3) != 0 || (constant & 0xffffffffL) >= 0xfffffffcL)) odd.add(dst);
		}
		if (odd.isEmpty()) return marked;
		// A copy of such a register holds the constant too (MV A5,A3).
		for (boolean grew = true; grew;) {
			grew = false;
			for (Register[] copy : copies) if (odd.contains(copy[0])) grew |= odd.add(copy[1]);
		}
		for (Instruction load : loads)
			for (Object part : hardware(load).getOpObjects(0))
				if (part instanceof Register r && odd.contains(r)) marked.add(load.getAddress());
		return marked;
	}

	private static Map<Address, Map<String, Integer>> wanted(Program program, List<Stage> stages) {
		Map<Address, Map<String, Integer>> wanted = new TreeMap<>();
		for (Stage stage : stages) {
			for (Instruction carrier : stage.carriers()) {
				var held = wanted.computeIfAbsent(carrier.getAddress(), k -> new HashMap<>());
				held.put("c_staged", 1);
				held.put("c_defer", 1);
				held.put("c_defer_reg", stage.registers()[0]);
				if (stage.registers().length == 2) held.put("c_defer_pair", 1);
			}
			var writer = wanted.computeIfAbsent(stage.writer().getAddress(), k -> new HashMap<>());
			// BDEC stages its counter itself, before its delay slots; anything else in the wrapper.
			if (!transfer(stage.writer())) writer.put("c_staged", 1);
			writer.put("c_defer", 1);
			writer.put("c_defer_reg", stage.registers()[0]);
			if (stage.registers().length == 2) writer.put("c_defer_pair", 1);
			if (stage.slot() != 0) writer.put("c_defer_slot", stage.slot());
			int[] runs = runs(program, stage);
			if (runs != null) {
				writer.put("c_defer_ran", 1);
				writer.put("c_defer_creg", runs[0]);
				writer.put("c_defer_z", runs[1]);
			}
			for (int register : stage.registers()) {
				Instruction where = register == stage.registers()[0] ? stage.committer() : stage.high();
				var committer = wanted.computeIfAbsent(where.getAddress(), k -> new HashMap<>());
				// A branch commits after its own reads, inside its delay table; anything else in the wrapper.
				if (!transfer(where)) committer.put("c_staged", 1);
				String slot = committer.containsKey("c_cm1") ? "c_cm2" : "c_cm1";
				committer.put(slot, 1);
				committer.put(slot + "_reg", register);
				if (runs != null) committer.put(slot + "_ran", 1);
				if (stage.slot() != 0) committer.put(slot + "_slot", stage.slot());
			}
		}
		return wanted;
	}

	/** The creg (SPRUFE8B Table 3-9) of each predicate register. */
	private static final Map<String, Integer> CREG = Map.of("B0", 1, "B1", 2, "B2", 3, "A1", 4, "A2", 5, "A0", 6);

	/**
	 * Where another member after the holder, up to the committer, writes the held register too, the
	 * {creg, z} of the holder's predicate; null where the commit may stay unconditional. On the hardware
	 * the two do not both write (complementary predicates, SPRUFE8B 3.6; or a late result that lands
	 * after the other write, 3.4), so the commit moves the result only where the holder ran: a holder
	 * that does not run must not write the old value back over the other member's result.
	 */
	private static int[] runs(Program program, Stage stage) {
		String predicate = C6000CallAnalyzer.predicate(hardware(stage.writer()));
		if (predicate == null) return null;
		Integer creg = CREG.get(predicate.replace("!", ""));
		if (creg == null) return null;
		// Another result of the run may be committed in between.
		if (stage.slot() != 0) return new int[] { creg, predicate.startsWith("!") ? 1 : 0 };
		Address end = stage.committer().getAddress();
		for (int index : stage.registers()) {
			Register held = program.getRegister((index >= 32 ? "B" : "A") + (index & 31));
			for (Instruction at = stage.writer().getNext(); at != null && at.getAddress().compareTo(end) <= 0; at = at.getNext())
				for (Object o : hardware(at).getResultObjects())
					if (o instanceof Register r && (r.equals(held) || held.equals(r.getBaseRegister()) || r.contains(held)))
						return new int[] { creg, predicate.startsWith("!") ? 1 : 0 };
		}
		return null;
	}

	/** Set the staging fields of every instruction in the function to {@code wanted}, zero elsewhere. */
	private static void apply(Program program, Function function, Map<Address, Map<String, Integer>> wanted,
			TaskMonitor monitor) throws Exception {
		Map<Address, Map<Address, Map<Register, BigInteger>>> units = new TreeMap<>();
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			monitor.checkCancelled();
			Map<Register, BigInteger> change = new HashMap<>();
			for (String name : FIELDS) {
				// A bit that means this on an LDW only (it is c_branch_terminal on a branch).
				if (name.equals(LDW_ALIGN) && !C6000CallAnalyzer.baseName(hardware(ins)).startsWith("LDW.")) continue;
				Register field = program.getRegister(name);
				BigInteger now = value(ins, field, false);
				int want = wanted.getOrDefault(ins.getAddress(), Map.of()).getOrDefault(name, 0);
				// The wrapper also carries a latched branch's landing behind a plain instruction.
				if (name.equals("c_staged") && landing(ins) && !inert(ins)) want = 1;
				if ((now == null ? 0 : now.intValue()) != want) change.put(field, BigInteger.valueOf(want));
			}
			if (change.isEmpty()) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			units.computeIfAbsent(owner.getAddress(), k -> new HashMap<>()).put(ins.getAddress(), change);
		}
		// Never polled past here: a unit is decoded whole or not at all.
		for (var unit : units.entrySet()) C6000DelaySlots.recontext(program, unit.getKey(), unit.getValue());
	}

	/** The writer's p-code holds its result, and the committer's p-code moves it into the register. */
	private static boolean holds(Program program, Stage stage) {
		Instruction writer = program.getListing().getInstructionAt(stage.writer().getAddress());
		if (writer == null) return false;
		for (Instruction carrier : stage.carriers())
			if (!holds(program, new Stage(carrier, stage.registers(), stage.committer(), stage.slot(), List.of()))) return false;
		for (int register : stage.registers()) {
			String name = (register >= 32 ? "B" : "A") + (register & 31);
			Register real = program.getRegister(name), held = program.getRegister(stage.slot() == 0 ? "C6000_NEW_" + name : ((register & 1) == 0 ? "C6000_HOLD" : "C6000_HOLDO") + stage.slot());
			Instruction committer = program.getListing().getInstructionAt((register == stage.registers()[0] ? stage.committer() : stage.high()).getAddress());
			if (real == null || held == null || committer == null) return false;
			boolean holds = false, commits = false;
			for (PcodeOp op : writer.getPcode()) holds |= writes(op, held);
			for (PcodeOp op : committer.getPcode())
				commits |= op.getOpcode() == PcodeOp.COPY && writes(op, real) && op.getInput(0).isRegister() &&
					op.getInput(0).getAddress().equals(held.getAddress());
			if (!holds || !commits) return false;
		}
		return true;
	}

	private static boolean writes(PcodeOp op, Register register) {
		Varnode out = op.getOutput();
		return out != null && out.isRegister() && out.getAddress().equals(register.getAddress()) && out.getSize() == register.getMinimumByteSize();
	}
}
