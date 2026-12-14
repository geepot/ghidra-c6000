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

import java.util.ArrayList;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.Namespace;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Decoded code that no function owns is never decompiled and never checked by the analyzers that
 * walk functions. Where nothing in the program calls it, jumps to it or names its address, nothing
 * says where a function starts in it either, so none is made: each run of such code gets a note at
 * its first instruction that is not padding, and making a function there is left to the user.
 */
public final class C6000UnownedCodeAnalyzer extends AbstractAnalyzer {
	public static final String CATEGORY = "C6000 Unowned Code";

	public C6000UnownedCodeAnalyzer() {
		super("C6000 Unowned Code", "Gives functions the code they run on into, and notes decoded code that belongs to no function",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After C6000 Code Pointers has made the functions something names.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	private static boolean guessed(Function function) {
		for (var tag : function.getTags()) if (tag.getName().equals(C6000UnreferencedCodeAnalyzer.TAG)) return true;
		return false;
	}

	private static final java.util.Map<Program, java.util.Set<Address>> TRIED =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
	private static final java.util.Map<Program, java.util.Set<Address>> GIVEN_BACK =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/** The code the refit below has given each function, by entry: given once, not again once taken away. */
	private static final java.util.Map<Program, java.util.Map<Address, ghidra.program.model.address.AddressSet>> REFITTED =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/**
	 * The stored switch tables of functions given back below, for the function that holds each
	 * branch once one does (C6000 Jump Tables may no longer read the table off the code by then).
	 */
	private static final java.util.Map<Program, List<JumpTable>> UNHOMED =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	@Override
	public void analysisEnded(Program program) {
		GIVEN_BACK.remove(program);
		UNHOMED.remove(program);
		TRIED.remove(program);
		REFITTED.remove(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var bookmarks = program.getBookmarkManager();
		var functions = program.getFunctionManager();
		bookmarks.removeBookmarks(BookmarkType.INFO, CATEGORY, monitor);
		// A function made at a switch's case: a word of the jump table named it before the switch
		// was recovered (C6000 Code Pointers reads words of data). Nothing calls it, and a branch
		// through a register with several targets, in another function, jumps to it: it is that
		// function's code, which the bodies below take back.
		int cases = 0;
		List<ghidra.program.model.listing.Function> made0 = new ArrayList<>();
		for (ghidra.program.model.listing.Function function : functions.getFunctions(true)) made0.add(function);
		for (ghidra.program.model.listing.Function function : made0) {
			monitor.checkCancelled();
			// (Not one a person or a symbol table named. Ghidra gives its own switch labels
			// USER_DEFINED too (JumpTable.writeOverride: case_N), and a case function takes the
			// case's label as its name: such a name is Ghidra's, not a person's, and does not keep
			// the function. A name a person gave does: a hand-reviewed program holds functions
			// that only a branch through a register goes to.)
			var source = function.getSymbol().getSource();
			if (function.isThunk() || source == ghidra.program.model.symbol.SourceType.IMPORTED ||
				source == ghidra.program.model.symbol.SourceType.USER_DEFINED && !function.getName().matches("case_[0-9a-fA-F]+") ||
				program.getSymbolTable().isExternalEntryPoint(function.getEntryPoint())) continue;
			boolean called = false, switched = false, returned = false;
			List<Instruction> tails = new ArrayList<>();
			for (var ref : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
				// An instruction a call lands behind (ADDKPC, which names the link it writes) falls
				// through to the call's return point, and Ghidra types its address operand as the
				// call's target: that address is where the caller goes on, not a callee.
				Instruction from = ref.getReferenceType().isCall() && ref.getOperandIndex() >= 0 ?
					program.getListing().getInstructionAt(ref.getFromAddress()) : null;
				if (from != null && function.getEntryPoint().equals(from.getFallThrough()) && functions.getFunctionContaining(from.getMinAddress()) != null) {
					returned = true;
					continue;
				}
				// A jump that Shared Return Calls made a tail call because a function stood here is
				// still a jump: it says no more than the function it was made for.
				Instruction caller = ref.getReferenceType().isCall() ? program.getListing().getInstructionAt(ref.getFromAddress()) : null;
				if (caller != null && caller.getFlowOverride() == ghidra.program.model.listing.FlowOverride.CALL_RETURN) {
					tails.add(caller);
					continue;
				}
				called |= ref.getReferenceType().isCall();
				Instruction jump = ref.getReferenceType().isJump() ? program.getListing().getInstructionAt(ref.getFromAddress()) : null;
				var owner = jump == null ? null : functions.getFunctionContaining(jump.getMinAddress());
				switched |= owner != null && !owner.equals(function) && jump.getFlowType().isComputed() && jump.getFlows().length > 1;
				// A function that was only guessed (C6000 Unreferenced Functions), and that another
				// function turns out to jump to: the guess was made before that function was decoded.
				switched |= owner != null && !owner.equals(function) && guessed(function);
			}
			if (called || !switched && !returned) continue;
			// Once: where it comes back, another analyzer insists (Ghidra's Shared Return Calls makes
			// a function of a jump target that lies past another function), and the two would take
			// turns for ever.
			if (!GIVEN_BACK.computeIfAbsent(program, p -> new java.util.HashSet<>()).add(function.getEntryPoint())) continue;
			// Removing a function removes its namespace, and with it the switch tables stored there.
			UNHOMED.computeIfAbsent(program, p -> new ArrayList<>()).addAll(storedSwitches(program, function));
			functions.removeFunction(function.getEntryPoint());
			for (Instruction tail : tails) tail.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);
			cases++;
		}
		if (cases > 0) Msg.info(this, getName() + "> " + cases + " function(s) at a switch's case or a call's return point given back");
		// Code no function owns that a branch through a register with one known target goes to (a
		// trampoline's far jump) is a function it tail-calls: it is what the bodies below do not
		// take in.
		int made = 0;
		for (Instruction insn : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			Address at = insn.getMinAddress();
			if (insn.isInDelaySlot() || functions.getFunctionContaining(at) != null) continue;
			boolean far = false;
			for (var ref : program.getReferenceManager().getReferencesTo(at)) {
				if (!ref.getReferenceType().isJump()) continue;
				Instruction jump = program.getListing().getInstructionAt(ref.getFromAddress());
				var owner = functions.getFunctionContaining(ref.getFromAddress());
				if (jump == null || owner == null) continue;
				far |= jump.getFlowType().isComputed() && jump.getFlows().length == 1;
			}
			// Not code that two functions jump to: where a switch's cases are functions for a while
			// (Ghidra 12.1.4 makes them so), that is one function's own code, and making it a
			// function too sets off Shared Return Calls on every jump to it.
			if (!far) continue;
			// Not inside an execute packet.
			Instruction before = program.getListing().getInstructionBefore(at);
			try {
				if (before != null && before.getMaxAddress().next().equals(at) && !C6000CallAnalyzer.baseName(before).startsWith("CPKT") &&
					C6000ExecutionPackets.parallelWithNext(program, before)) continue;
			}
			catch (ghidra.program.model.mem.MemoryAccessException e) {
				continue;
			}
			// Once per address: where no function can be made, asking again each time the analyzer
			// runs would never end.
			if (!TRIED.computeIfAbsent(program, p -> new java.util.HashSet<>()).add(at)) continue;
			if (new ghidra.app.cmd.function.CreateFunctionCmd(at).applyTo(program, monitor)) made++;
		}
		if (made > 0) Msg.info(this, getName() + "> " + made + " function(s) that a far jump goes to");
		// A body is fitted to the windows its code had when it was made: give each function the
		// code it runs on into (C6000NestedLiftAnalyzer.reach), so that listings, references and the
		// analyses that walk bodies see what the decompiler follows anyway. Here, after C6000 Code
		// Pointers: code a pointer names is a function of its own, whatever falls into it.
		for (ghidra.program.model.listing.Function function : functions.getFunctions(true)) {
			monitor.checkCancelled();
			if (function.isThunk() || function.isExternal()) continue;
			// What the function runs from its entry, p-code branches too: a branch latched behind
			// another lands where only its p-code says (the landing instruction has no reference for
			// it). A name says what a function is called, not what its body holds; only the binary's
			// own symbol table (IMPORTED) can say more, so a function it made keeps its body and only
			// gains. USER_DEFINED is no such sign: Ghidra gives its own switch labels that source
			// (JumpTable.writeOverride), and scripts' labels have it too.
			// (A function a person named keeps its body as well, and only gains: someone may have
			// set that body, and re-analysing a hand-reviewed program must not take code out of
			// its functions.)
			var reached = C6000NestedLiftAnalyzer.fromEntry(program, function);
			var named = function.getSymbol().getSource();
			if (named == ghidra.program.model.symbol.SourceType.IMPORTED || named == ghidra.program.model.symbol.SourceType.USER_DEFINED)
				reached = new ghidra.program.model.address.AddressSet(C6000NestedLiftAnalyzer.reach(program, function)).union(reached);
			if (reached.equals(function.getBody())) continue;
			// Once: code given here that another analyzer took away again stays away. Ghidra's
			// Shared Return Calls makes a function of a jump target past a body's end, which cuts
			// that code out; given back on every pass, the two would take turns for ever.
			var given = REFITTED.computeIfAbsent(program, p -> new java.util.HashMap<>())
				.computeIfAbsent(function.getEntryPoint(), e -> new ghidra.program.model.address.AddressSet());
			var body = new ghidra.program.model.address.AddressSet(reached).subtract(given.subtract(function.getBody()));
			if (body.equals(function.getBody()) || !body.contains(function.getEntryPoint())) continue;
			var before = function.getBody();
			try {
				function.setBody(body);
				given.add(body.subtract(before));
			}
			catch (ghidra.program.database.function.OverlappingFunctionException e) {
				// Another function took some of it meanwhile: leave the body as it is.
			}
		}
		rehome(program);
		List<Run> runs = runs(program, monitor);
		for (Run run : runs) note(program, run.start(), run.count(), run.bytes(), run.into());
		if (!runs.isEmpty()) Msg.info(this, getName() + "> " + runs.size() + " run(s) of code in no function");
		return true;
	}

	/** Every switch table stored in {@code function}'s override namespace (HighFunction). */
	static List<JumpTable> storedSwitches(Program program, Function function) {
		List<JumpTable> tables = new ArrayList<>();
		var symtab = program.getSymbolTable();
		Namespace space = HighFunction.findOverrideSpace(function);
		if (space == null) return tables;
		for (var it = symtab.getChildren(space.getSymbol()); it.hasNext();) {
			var child = it.next();
			if (!(child.getObject() instanceof Namespace jmp) || !child.getName().startsWith("jmp_")) continue;
			JumpTable table = JumpTable.readOverride(jmp, symtab);
			if (table != null) tables.add(table);
		}
		return tables;
	}

	/**
	 * Writes each table a given-back function stored to the function now holding its branch, unless
	 * that one has a table for it already. One whose branch no function holds yet waits for a later pass.
	 */
	private static void rehome(Program program) {
		List<JumpTable> waiting = UNHOMED.get(program);
		if (waiting == null) return;
		var symtab = program.getSymbolTable();
		for (var it = waiting.iterator(); it.hasNext();) {
			JumpTable table = it.next();
			Address branch = table.getSwitchAddress();
			Function owner = program.getFunctionManager().getFunctionContaining(branch);
			if (owner == null) continue;
			it.remove();
			Namespace space = HighFunction.findOverrideSpace(owner);
			if (space != null && symtab.getNamespace("jmp_" + branch, space) != null) continue;
			try {
				table.writeOverride(owner);
			}
			catch (ghidra.util.exception.InvalidInputException e) {
				Msg.warn(C6000UnownedCodeAnalyzer.class, "switch at " + branch + " not kept: " + e.getMessage());
			}
		}
	}

	/** A run of decoded code no function owns: its first real instruction, its size, and the function that falls into it, if one does. */
	record Run(Address start, int count, long bytes, Function into) {}

	/** Every run of decoded code that belongs to no function, in address order. */
	static List<Run> runs(Program program, TaskMonitor monitor) throws CancelledException {
		var functions = program.getFunctionManager();
		List<Run> runs = new ArrayList<>();
		Address start = null;
		Function into = null;
		Instruction last = null;
		boolean inRun = false;
		int count = 0;
		long bytes = 0;
		for (Instruction insn : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			boolean owned = functions.getFunctionContaining(insn.getMinAddress()) != null;
			boolean follows = last != null && last.getMaxAddress().next().equals(insn.getMinAddress());
			if (inRun && (owned || !follows)) {
				if (start != null) runs.add(new Run(start, count, bytes, into));
				inRun = false;
			}
			if (!owned) {
				if (!inRun) {
					inRun = true;
					start = null;
					count = 0;
					bytes = 0;
					// Who falls into it, if anyone.
					// Not out of the last delay slot of a branch that always goes: the listing gives
					// that slot a fall-through, the program does not (SPRUFE8B 4.2.6).
					into = follows && last.getFallThrough() != null && !C6000NestedLiftAnalyzer.leftBehind(program.getListing(), last) ?
						functions.getFunctionContaining(last.getMinAddress()) : null;
				}
				// Padding and fetch-packet headers before the first real instruction are not counted.
				String name = C6000CallAnalyzer.baseName(insn);
				if (start == null && !name.startsWith("NOP") && !name.startsWith("CPKT")) start = insn.getMinAddress();
				if (start != null) {
					count++;
					bytes += insn.getLength();
				}
			}
			last = insn;
		}
		if (inRun && start != null) runs.add(new Run(start, count, bytes, into));
		return runs;
	}

	private static void note(Program program, Address at, int count, long bytes, Function into) {
		program.getBookmarkManager().setBookmark(at, BookmarkType.INFO, CATEGORY,
			count + " instruction(s), " + bytes + " bytes of decoded code from here on belong to no function" +
			(into != null ? ": code of " + into.getName() + " falls into it, though its body ends before" :
				": nothing in the program calls, jumps to or names this address") +
			". It is not decompiled or checked until a function is made");
	}
}
