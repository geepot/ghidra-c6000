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

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * A function passed as a callback or stored in a pointer is only ever named by its address: code
 * loads the constant (MVKL/MVKH) and something else branches through it. Where an instruction of a
 * function refers to an address as a value, and that address is the start of code no function
 * owns and nothing falls into, this makes it a function. An address that is a return link or a
 * local label lies inside its function's body and is left alone, and so is data: an address with
 * no code yet must decode as a subroutine.
 */
public final class C6000CodePointerAnalyzer extends AbstractAnalyzer {
	public C6000CodePointerAnalyzer() {
		super("C6000 Code Pointers",
			"Creates a function where code takes the address of other code as a value, such as a callback",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After the bodies settle: a return link or a local label is then inside its function.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var analysis = AutoAnalysisManager.getAnalysisManager(program);
		var pseudo = new PseudoDisassembler(program);
		java.util.Set<Address> found = new java.util.HashSet<>();
		// The code that may name a callback: the new functions, and decoded code no function owns,
		// which nothing would read otherwise. A run of such code is read like a body of its own.
		java.util.List<java.util.List<Instruction>> code = new java.util.ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			java.util.List<Instruction> body = new java.util.ArrayList<>();
			for (Instruction insn : program.getListing().getInstructions(function.getBody(), true)) body.add(insn);
			code.add(body);
		}
		ghidra.program.model.address.AddressSet decoded = new ghidra.program.model.address.AddressSet();
		java.util.List<Instruction> run = null;
		Instruction last = null;
		for (Instruction insn : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			decoded.add(insn.getMinAddress(), insn.getMaxAddress());
			if (program.getFunctionManager().getFunctionContaining(insn.getMinAddress()) != null) { last = null; continue; }
			if (last == null || !last.getMaxAddress().next().equals(insn.getMinAddress())) code.add(run = new java.util.ArrayList<>());
			run.add(insn);
			last = insn;
		}
		for (java.util.List<Instruction> body : code) {
			for (Instruction insn : body) {
				monitor.checkCancelled();
				for (Reference ref : insn.getReferencesFrom()) {
					RefType type = ref.getReferenceType();
					// A value, not a transfer and not memory this instruction reads or writes.
					if (type != RefType.PARAM && type != RefType.DATA) continue;
					Address target = ref.getToAddress();
					// The index of a load or store, *+B14[target], which Scalar Operand References takes for an address.
					if (index(insn, ref.getOperandIndex(), target)) continue;
					// A transfer's own target is where it goes, not an address it holds; a call there is made by the
					// call recovery. A latched branch has no flow of its own, and its target operand is left as data.
					if (java.util.Arrays.asList(C6000PacketStagingAnalyzer.hardware(insn).getDefaultFlows()).contains(target)) continue;
					// B3 holds the return address (SPRAB89 3.3): an address put there is a return point, not a callee.
					if (java.util.Arrays.asList(C6000PacketStagingAnalyzer.hardware(insn).getResultObjects()).contains(program.getRegister("B3"))) continue;
					if (!target.isMemoryAddress() || !entry(program, pseudo, target)) continue;
					if (found.add(target)) make(program, analysis, target);
				}
			}
		}
		vectors(program, analysis, found, monitor);
		// Ghidra's constant tracking gives no reference for a constant whose halves are apart, or
		// have a call landing between them: join MVK/MVKL and MVKH on one register here.
		for (java.util.List<Instruction> body : code) {
			java.util.Map<Register, Long> low = new java.util.HashMap<>();
			boolean called = false;
			for (int index = 0; index < body.size(); index++) {
				Instruction listed = body.get(index);
				monitor.checkCancelled();
				// Another path may come in here with another half.
				for (Reference ref : listed.getReferenceIteratorTo()) if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) low.clear();
				Instruction insn = C6000PacketStagingAnalyzer.hardware(listed);
				String name = C6000CallAnalyzer.baseName(insn);
				name = name.contains(".") ? name.substring(0, name.indexOf('.')) : name;
				Register dst = insn.getNumOperands() == 2 ? insn.getRegister(1) : null;
				ghidra.program.model.scalar.Scalar value = insn.getNumOperands() == 2 ? insn.getScalar(0) : null;
				boolean plain = dst != null && value != null && !"B3".equals(dst.getName());
				if (plain && name.equals("MVKH") && low.containsKey(dst)) {
					Address target = listed.getMinAddress().getNewAddress(((value.getUnsignedValue() & 0xffffL) << 16) | (low.get(dst) & 0xffffL));
					if (program.getMemory().contains(target) && entry(program, pseudo, target) && found.add(target))
						make(program, analysis, target);
				}
				// Anything else that writes a register ends what its low half is known to be: the register,
				// or a pair holding it. The other register of its pair keeps its own.
				// A call's row also carries what the rest of its execute packet writes (packet staging); those
				// rows end or set a half themselves.
				java.util.Set<Object> later = new java.util.HashSet<>();
				for (int next = index; next + 1 < body.size() && parallelWithNext(program, body.get(next)); next++)
					later.addAll(java.util.Arrays.asList(C6000PacketStagingAnalyzer.hardware(body.get(next + 1)).getResultObjects()));
				for (Object result : insn.getResultObjects())
					if (result instanceof Register r && !later.contains(r)) low.keySet().removeIf(k -> k.equals(r) || k.contains(r) || r.contains(k));
				if (plain && (name.equals("MVK") || name.equals("MVKL"))) low.put(dst, value.getUnsignedValue());
				// A callee may change every register the ABI does not make it preserve (SPRAB89 3.2), but only
				// after the call's execute packet: an instruction in parallel with the call runs in its cycle,
				// before the callee does (SPRUFE8B 3.8), and may put together a half the callee is given.
				if (listed.getFlowType().isCall() && !C6000PacketStagingAnalyzer.inert(listed)) called = true;
				if (called && !parallelWithNext(program, listed)) {
					low.keySet().removeIf(k -> !preserved(k));
					called = false;
				}
			}
		}
		// A word of data that holds the address: a table of handlers, a pointer a structure keeps.
		// The same test decides: the start of code no function owns and nothing falls into.
		ghidra.program.model.mem.Memory memory = program.getMemory();
		ghidra.program.model.address.AddressSet data = memory.getLoadedAndInitializedAddressSet().subtract(decoded);
		ghidra.program.model.address.AddressSet heads = new ghidra.program.model.address.AddressSet();
		java.util.Set<Address> cases = switchHeads(program, analysis, pseudo, data, found, heads, monitor);
		for (ghidra.program.model.address.AddressRange range : data) {
			long first = (range.getMinAddress().getOffset() + 3) & ~3L;
			for (long at = first; at + 3 <= range.getMaxAddress().getOffset(); at += 4) {
				monitor.checkCancelled();
				// Packed bytes (an auto-init load image, C6000 Auto-Init Tables) hold no addresses to read.
				ghidra.program.model.listing.Data defined = program.getListing().getDefinedDataContaining(range.getMinAddress().getNewAddress(at));
				if (defined != null && defined.getDataType() instanceof ghidra.program.model.data.Array array &&
					array.getDataType() instanceof ghidra.program.model.data.ByteDataType) continue;
				Address target;
				try {
					target = range.getMinAddress().getNewAddress(memory.getInt(range.getMinAddress().getNewAddress(at)) & 0xffffffffL);
				}
				catch (ghidra.program.model.mem.MemoryAccessException e) {
					break;
				}
				// The words of a switch head decoded above are its instructions; the cases its table names are its code.
				if (heads.contains(range.getMinAddress().getNewAddress(at)) || cases.contains(target)) continue;
				if ((target.getOffset() & 3) != 0 || !memory.contains(target) || found.contains(target) || !entry(program, pseudo, target)) continue;
				found.add(target);
				make(program, analysis, target);
			}
		}
		if (!found.isEmpty()) Msg.info(this, getName() + "> " + found.size() + " function(s) from code pointers");
		return true;
	}

	/**
	 * A switch in a routine that nothing calls, jumps to or names, as dead code the linker kept: its
	 * table of case addresses is a run of words that name code, and nothing decoded the dispatch
	 * that loads the table's address (MVK/MVKH, LDW, B to the word: SPRAB89B 5.3.3 for the
	 * indirect branch). The words alone would make each case a function of its own, with the
	 * switch's registers as unknown inputs. Where the undecoded bytes just before a case hold that
	 * dispatch (C6000CallAnalyzer.Walker.switchHead), the routine is decoded from its entry and made
	 * a function instead, and the cases are left to C6000 Jump Tables, which gives them to it. Returns
	 * the cases; adds what was decoded to {@code heads}.
	 */
	private static java.util.Set<Address> switchHeads(Program program, AutoAnalysisManager analysis, PseudoDisassembler pseudo,
			ghidra.program.model.address.AddressSetView data, java.util.Set<Address> found,
			ghidra.program.model.address.AddressSet heads, TaskMonitor monitor) throws CancelledException {
		var memory = program.getMemory();
		var listing = program.getListing();
		// Runs of words that name code entry() takes.
		java.util.TreeMap<Address, Address> words = new java.util.TreeMap<>();
		for (ghidra.program.model.address.AddressRange range : data) {
			long first = (range.getMinAddress().getOffset() + 3) & ~3L;
			for (long at = first; at + 3 <= range.getMaxAddress().getOffset(); at += 4) {
				monitor.checkCancelled();
				Address word = range.getMinAddress().getNewAddress(at);
				ghidra.program.model.listing.Data defined = listing.getDefinedDataContaining(word);
				if (defined != null && defined.getDataType() instanceof ghidra.program.model.data.Array array &&
					array.getDataType() instanceof ghidra.program.model.data.ByteDataType) continue;
				Address target;
				try {
					target = word.getNewAddress(memory.getInt(word) & 0xffffffffL);
				}
				catch (ghidra.program.model.mem.MemoryAccessException e) {
					break;
				}
				// A case may start on a halfword, in a fetch packet of 16-bit instructions (SPRUFE8B 3.10).
				if ((target.getOffset() & 1) != 0 || !memory.contains(target) || found.contains(target)) continue;
				MemoryBlock block = memory.getBlock(target);
				// Not decoded, or decoded where no function owns it (Ghidra's Create Address Tables decodes what a table names).
				Instruction there = listing.getInstructionContaining(target);
				if (block == null || !block.isExecute() || there != null && (!there.getMinAddress().equals(target) ||
					program.getFunctionManager().getFunctionContaining(target) != null)) continue;
				words.put(word, target);
			}
		}
		java.util.Set<Address> cases = new java.util.HashSet<>();
		var walker = new C6000CallAnalyzer.Walker(program);
		java.util.Set<Address> tried = new java.util.HashSet<>();
		for (var run = words.firstEntry(); run != null; ) {
			// One run of consecutive words; any of them may be where a table starts.
			java.util.List<Address> table = new java.util.ArrayList<>();
			Address at = run.getKey();
			while (words.containsKey(at)) {
				table.add(at);
				at = at.add(4);
			}
			run = words.ceilingEntry(at);
			if (table.size() < 2) continue;
			java.util.Set<Address> bases = new java.util.HashSet<>(table);
			java.util.TreeSet<Address> targets = new java.util.TreeSet<>();
			for (Address word : table) targets.add(words.get(word));
			for (Address target : targets) {
				monitor.checkCancelled();
				if (cases.contains(target)) continue;
				// The undecoded bytes just before the case, up to code, data or a word of a table.
				Address start = target;
				MemoryBlock block = memory.getBlock(target);
				while (target.subtract(start) < 0x1000) {
					Address prev = start.subtract(2);
					if (!block.contains(prev) || listing.getInstructionContaining(prev) != null ||
						listing.getDefinedDataContaining(prev) != null || words.containsKey(prev.getNewAddress(prev.getOffset() & ~3L))) break;
					start = prev;
				}
				if (start.equals(target) || !tried.add(start)) continue;
				Address[] head = walker.switchHead(start, target, bases);
				if (head == null) continue;
				var disassemble = new ghidra.app.cmd.disassemble.DisassembleCommand(head[0], null, true);
				disassemble.applyTo(program, monitor);
				if (disassemble.getDisassembledAddressSet() == null || !disassemble.getDisassembledAddressSet().contains(head[0])) continue;
				heads.add(disassemble.getDisassembledAddressSet());
				// The cases: the table's words from its start on, while they name code just past the dispatch.
				for (Address word = head[1]; words.containsKey(word); word = word.add(4)) {
					Address cased = words.get(word);
					if (cased.compareTo(head[0]) < 0 || cased.subtract(head[0]) >= 0x1000) break;
					cases.add(cased);
				}
				if (found.add(head[0])) make(program, analysis, head[0]);
				Msg.info(C6000CodePointerAnalyzer.class, "C6000 Code Pointers> switch head " + head[0] + " for the table at " + head[1]);
			}
		}
		return cases;
	}

	/** A function at {@code target}, whose code is decoded first: one made over undecoded bytes has no body. */
	private static final String[] VECTORS = { "RESET", "NMI", "RESERVED2", "RESERVED3", "INT4", "INT5", "INT6", "INT7", "INT8",
		"INT9", "INT10", "INT11", "INT12", "INT13", "INT14", "INT15" };

	/**
	 * The interrupt service table: sixteen fetch packets, one per interrupt, from the address in
	 * ISTP (SPRUFE8B 5.1.2, Interrupt Service Table; 2.8.8, ISTP). Code that copies PCE1, the
	 * address of its own fetch packet, into ISTP says that its packet is the table's first: start-up
	 * code in the reset vector does (MVC PCE1,r ; MVC r,ISTP). Each of the sixteen packets from there
	 * is then an entry the processor branches to, whatever else names it.
	 */
	private static void vectors(Program program, AutoAnalysisManager analysis, java.util.Set<Address> found, TaskMonitor monitor)
			throws CancelledException {
		var listing = program.getListing();
		Register istp = program.getRegister("ISTP"), pce1 = program.getRegister("PCE1");
		if (istp == null || pce1 == null) return;
		for (Instruction listed : listing.getInstructions(true)) {
			monitor.checkCancelled();
			Instruction insn = C6000PacketStagingAnalyzer.hardware(listed);
			if (!C6000CallAnalyzer.baseName(insn).startsWith("MVC") || insn.getNumOperands() != 2 || !istp.equals(insn.getRegister(1))) continue;
			Register carried = insn.getRegister(0);
			// The write of that register just before, with nothing between that could change it.
			Instruction writer = listing.getInstructionBefore(listed.getMinAddress());
			for (int back = 0; back < 4 && writer != null && carried != null; back++, writer = listing.getInstructionBefore(writer.getMinAddress())) {
				Instruction hard = C6000PacketStagingAnalyzer.hardware(writer);
				if (java.util.Arrays.asList(hard.getResultObjects()).contains(carried)) {
					if (!C6000CallAnalyzer.baseName(hard).startsWith("MVC") || !pce1.equals(hard.getRegister(0))) break;
					Address table = writer.getMinAddress().getNewAddress(writer.getMinAddress().getOffset() & ~31L);
					for (int k = 0; k < VECTORS.length; k++) {
						Address vector = table.add(32L * k);
						var block = program.getMemory().getBlock(vector);
						if (block == null || !block.isInitialized() || listing.getDefinedDataContaining(vector) != null) continue;
						try {
							program.getSymbolTable().addExternalEntryPoint(vector);
							if (program.getSymbolTable().getPrimarySymbol(vector) == null || program.getSymbolTable().getPrimarySymbol(vector).getSource() == SourceType.DEFAULT)
								program.getSymbolTable().createLabel(vector, "vector_" + VECTORS[k], SourceType.ANALYSIS);
						}
						catch (Exception e) {
							continue;
						}
						if (program.getFunctionManager().getFunctionAt(vector) == null && found.add(vector)) make(program, analysis, vector);
					}
					break;
				}
			}
		}
	}

	private static void make(Program program, AutoAnalysisManager analysis, Address target) {
		if (program.getListing().getInstructionAt(target) == null) analysis.disassemble(target);
		analysis.createFunction(target, false);
	}

	/** Whether the next instruction is in {@code insn}'s execute packet; not where its packet cannot be read. */
	private static boolean parallelWithNext(Program program, Instruction insn) {
		try {
			return C6000ExecutionPackets.parallelWithNext(program, insn);
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return false;
		}
	}

	/** A10-A15 and B10-B15 survive a call (SPRAB89 3.2). */
	private static boolean preserved(Register register) {
		String name = register.getName();
		return name.matches("[AB]1[0-5]");
	}

	private static boolean index(Instruction insn, int operand, Address target) {
		String name = C6000CallAnalyzer.baseName(insn);
		if (operand < 0 || !name.startsWith("LD") && !name.startsWith("ST")) return false;
		for (Object part : insn.getOpObjects(operand))
			if (part instanceof Scalar s && s.getUnsignedValue() == target.getOffset()) return true;
		return false;
	}

	/** True when {@code at} starts code that no function owns and nothing falls into. */
	private static boolean entry(Program program, PseudoDisassembler pseudo, Address at) {
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block == null || !block.isInitialized() || !block.isExecute() || (at.getOffset() & 1) != 0) return false;
		var listing = program.getListing();
		if (program.getFunctionManager().getFunctionContaining(at) != null) return false;
		if (listing.getDefinedDataContaining(at) != null) return false;
		Instruction here = listing.getInstructionContaining(at);
		// Undecoded: it must decode as a subroutine, and the undecoded code before it must not run on into it.
		if (here == null) {
			var walker = new C6000CallAnalyzer.Walker(program);
			return (pseudo.isValidSubroutine(at, true) || walker.routine(at)) && !walker.fallenInto(at);
		}
		if (!here.getMinAddress().equals(at) || here.isInDelaySlot()) return false;
		// A function does not start inside an execute packet, and nothing reads its code as data.
		Instruction before = listing.getInstructionBefore(at);
		try {
			// (A fetch-packet header before it is no member of a packet, whatever its low bit is.)
			if (before != null && before.getMaxAddress().next().equals(at) && !C6000CallAnalyzer.baseName(before).startsWith("CPKT") &&
				C6000ExecutionPackets.parallelWithNext(program, before)) return false;
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return false;
		}
		for (Reference ref : program.getReferenceManager().getReferencesTo(at))
			if (ref.getReferenceType().isRead() || ref.getReferenceType().isWrite()) return false;
		// Code of a function that jumps or falls in makes it part of that function; padding that no
		// function owns, decoded on the way past a return's delay slots, does not.
		var functions = program.getFunctionManager();
		// So does a switch's: a case its jump table names is the switch's code, also where no function
		// owns the switch any more (code a settled return landing gave up, C6000NestedLiftAnalyzer.settle).
		for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
			if (!ref.getReferenceType().isJump()) continue;
			if (functions.getFunctionContaining(ref.getFromAddress()) != null) return false;
			Instruction from = listing.getInstructionAt(ref.getFromAddress());
			if (from != null && from.getFlowType().isComputed() && from.getFlows().length > 1) return false;
		}
		Instruction prior = listing.getInstructionBefore(at);
		if (prior == null || !at.equals(prior.getFallThrough())) return true;
		if (functions.getFunctionContaining(prior.getMinAddress()) == null) {
			// Decoded code no function owns yet: back to where that code starts, it must not run on
			// into here, as a callback found later does into its own middle (issue #164).
			java.util.LinkedList<Instruction> path = new java.util.LinkedList<>(java.util.List.of(here));
			// A fetch packet's header decoded on the way issues nothing (SPRUFE8B 3.10): it is left
			// out of the path, or the cycle count gives it one and a window seems to end a cycle late.
			Address first = here.getMinAddress();
			// ponytail: a bound on the look back; past it the code is taken for padding, as before.
			for (Instruction back = prior; path.size() < 256; back = listing.getInstructionBefore(back.getMinAddress())) {
				if (back == null || !back.getMaxAddress().next().equals(first) ||
					functions.getFunctionContaining(back.getMinAddress()) != null)
					return !new C6000CallAnalyzer.Walker(program).runsOn(path);
				first = back.getMinAddress();
				if (!C6000CallAnalyzer.baseName(back).equals("CPKT")) path.addFirst(back);
			}
			return true;
		}
		// The last delay slot of a jump, return or tail call that always goes: its fall-through is
		// where the listing goes on, not where the program does (SPRUFE8B 4.2.6). A call that
		// returns comes back past its window, so code there is its function's.
		Instruction owner = C6000DelaySlots.unitOwner(program, prior);
		if (owner == null || owner == prior || owner.getMinAddress().equals(prior.getMinAddress())) return false;
		var flow = C6000PacketStagingAnalyzer.flow(owner);
		return (flow.isJump() || flow.isTerminal()) && !flow.isConditional() && (!flow.isCall() || flow.isTerminal());
	}
}
