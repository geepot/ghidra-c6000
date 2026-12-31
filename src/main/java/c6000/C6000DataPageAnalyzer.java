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
import java.util.List;
import java.util.TreeSet;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Gives B14, the data page pointer, the value the start-up code loads into it, at every function
 * but the one that loads it. B14 points to the program's data segment and is preserved by every
 * call (SPRAB89 3.2, Table 4; SPRU187 7.3, 7.4: near data is addressed as an offset from DP), so
 * in a program with one data page each function is entered with the value the start-up code set.
 * The decompiler reads it at a function's entry, and a B14-relative access becomes the global
 * it addresses instead of an offset from an unknown {@code unaff_B14}.
 * <p>
 * A program may also run with several data pages and change DP at run time (SPRU187U 7.1.7,
 * position-independent data; the DSBT model, SPRAB89 6.7), so the value is taken only when all
 * of it holds: B14 is loaded with a constant (MVK or MVKL, then MVKH), every such load gives the
 * same value, and every other write of B14 is one of
 * <ul>
 * <li>a load from a constant address whose word is that value and that no instruction stores to
 * (an interrupt dispatcher's copy of DP), or
 * <li>a load from the stack after a store of B14 to the stack in the same code (its restore), or
 * <li>any write in a function that stores B14 to memory, loads it back and calls nothing: it
 * borrows B14 as a spare register and returns the page, and no function is entered meanwhile.
 * </ul>
 * Anything else, a register move included, and nothing is given. Where the loads give several
 * values (several images in one program, each with its own page), each block of memory is taken
 * by itself, if the same holds of it and code enters it from outside only at a function that
 * loads B14 itself. A store through a computed
 * pointer to that word is not seen.
 * <p>
 * Code is found in stages: the start-up code may be disassembled long after the first functions
 * (reached through a pointer in data, say). So this runs on new instructions, and decides again,
 * for the whole program, whenever they write B14: a value it gave before is taken back first.
 */
public final class C6000DataPageAnalyzer extends AbstractAnalyzer {
	static final String CATEGORY = "C6000 Data Page";

	public C6000DataPageAnalyzer() {
		super(CATEGORY, "Gives B14, the data page pointer, the constant the start-up code loads into it, at every other function (SPRAB89 3.2)",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setDefaultEnablement(true);
		// After C6000 Auto-Init Tables, which writes the initial values of variables a dispatcher may
		// load DP from.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("B14") != null;
	}

	/** What one stretch of code says of B14: the one value it loads with its loads, or why none. */
	private static final String SEVERAL = " different values";

	private record Page(Long value, List<Instruction> loads, Instruction at, String why) {}

	private Page page(Program program, AddressSetView scope, TaskMonitor monitor) throws CancelledException {
		Register b14 = program.getRegister("B14");
		TreeSet<Long> values = new TreeSet<>();
		List<Instruction> loads = new ArrayList<>();
		List<Instruction> copies = new ArrayList<>();
		List<Instruction> spare = new ArrayList<>();
		for (Instruction insn : program.getListing().getInstructions(scope, true)) {
			monitor.checkCancelled();
			if (!C6000LowHalfReferenceAnalyzer.writes(insn, b14)) continue;
			String op = C6000LowHalfReferenceAnalyzer.op(insn);
			boolean predicated = insn.getMnemonicString().contains("[");
			if ((op.equals("MVK") || op.equals("MVKL")) && !predicated && b14.equals(insn.getRegister(1)) && insn.getScalar(0) != null) {
				Long value;
				try {
					value = C6000LowHalfReferenceAnalyzer.completed(program, insn, b14, insn.getScalar(0).getSignedValue() & 0xffffffffL);
				}
				catch (MemoryAccessException | IllegalArgumentException e) {
					value = null;
				}
				if (value == null) return new Page(null, loads, insn, "B14 is loaded with a value that is not a constant");
				values.add(value);
				loads.add(insn);
			}
			// the MVKH that completes a load; a load from memory is checked once the value is known
			else if (op.equals("LDW") && !predicated) copies.add(insn);
			// Any other write: B14 used as a spare register, which a function may do if it puts
			// the page pointer back (SPRAB89 3.2: the callee preserves it). Checked below.
			else if (!op.equals("MVKH")) spare.add(insn);
		}
		// A function that keeps B14 on the stack, writes it, loads it back and calls nothing: no
		// other function is entered while B14 holds something else, and it returns the page.
		java.util.Map<Function, Boolean> borrowers = new java.util.HashMap<>();
		for (Instruction insn : spare) {
			monitor.checkCancelled();
			Function function = program.getFunctionManager().getFunctionContaining(insn.getAddress());
			if (function == null || !borrowers.computeIfAbsent(function, f -> borrows(program, f, b14)))
				return new Page(null, loads, insn, "B14 is written by " + C6000LowHalfReferenceAnalyzer.op(insn));
		}
		copies.removeIf(copy -> Boolean.TRUE.equals(borrowers.get(program.getFunctionManager().getFunctionContaining(copy.getAddress()))));
		if (values.size() > 1) return new Page(null, loads, loads.get(0), "B14 is loaded with " + values.size() + SEVERAL);
		if (values.isEmpty()) return new Page(null, loads, null, null);
		long value = values.first();
		for (Instruction copy : copies) {
			monitor.checkCancelled();
			if (!restoresSaved(program, copy, b14) && !copiesValue(program, copy, value))
				return new Page(null, loads, copy, "B14 is loaded from memory that may not hold 0x" + Long.toHexString(value));
		}
		return new Page(value, loads, null, null);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		// Only a write of B14 can change what is known of the page.
		Register b14 = program.getRegister("B14");
		boolean writes = false;
		for (Instruction insn : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (C6000LowHalfReferenceAnalyzer.writes(insn, b14)) {
				writes = true;
				break;
			}
		}
		if (!writes) return true;
		takeBack(program);
		AddressSet code = new AddressSet();
		for (MemoryBlock block : program.getMemory().getBlocks())
			if (block.isInitialized() && block.isExecute()) code.add(block.getStart(), block.getEnd());
		Page whole = page(program, code, monitor);
		if (whole.value() != null) return give(program, code, whole, log);
		if (whole.why() == null) return true;
		if (!whole.why().endsWith(SEVERAL)) return giveUp(log, whole.at(), whole.why());
		// Several values are several images, each with a data page of its own: each block of
		// memory by itself, with the value its own code loads, where the same holds of it and code
		// comes into it from outside only at a function that loads B14 itself. A call from another
		// image into the middle of this one would bring that image's page, and a block that loads
		// none is given none. (One value in a program of several blocks is one page for all of
		// it: a boot stage loads it and runs the rest.)
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			monitor.checkCancelled();
			if (!block.isInitialized() || !block.isExecute()) continue;
			AddressSet own = new AddressSet(block.getStart(), block.getEnd());
			Page page = page(program, own, monitor);
			if (page.value() == null) {
				if (page.why() != null) giveUp(log, page.at(), page.why());
				continue;
			}
			java.util.Set<Function> loaders = new java.util.HashSet<>();
			for (Instruction load : page.loads()) {
				Function loader = program.getFunctionManager().getFunctionContaining(load.getAddress());
				if (loader != null) loaders.add(loader);
			}
			Instruction foreign = null;
			var targets = program.getReferenceManager().getReferenceDestinationIterator(own, true);
			while (targets.hasNext() && foreign == null) {
				monitor.checkCancelled();
				Address to = targets.next();
				for (var ref : program.getReferenceManager().getReferencesTo(to)) {
					if (!ref.getReferenceType().isFlow() || own.contains(ref.getFromAddress())) continue;
					Function entered = program.getFunctionManager().getFunctionAt(to);
					if (entered == null || !loaders.contains(entered)) foreign = program.getListing().getInstructionContaining(ref.getFromAddress());
				}
			}
			if (foreign != null) {
				giveUp(log, foreign, "code outside " + block.getName() + " comes into it past the function that loads its B14");
				continue;
			}
			give(program, own, page, log);
		}
		return true;
	}

	/** Sets the page's value over {@code where}, but for the functions that load it. */
	private boolean give(Program program, AddressSet where, Page page, MessageLog log) {
		Register b14 = program.getRegister("B14");
		long value = page.value();
		AddressSet code = new AddressSet(where);
		for (Instruction load : page.loads()) {
			Function loader = program.getFunctionManager().getFunctionContaining(load.getAddress());
			if (loader != null) code.delete(loader.getBody());
			program.getBookmarkManager().setBookmark(load.getAddress(), BookmarkType.ANALYSIS, CATEGORY,
				"B14 (DP) = 0x" + Long.toHexString(value) + " at the entry of every other function (SPRAB89 3.2)");
		}
		var context = program.getProgramContext();
		try {
			for (AddressRange range : code) context.setValue(b14, range.getMinAddress(), range.getMaxAddress(), BigInteger.valueOf(value));
		}
		catch (Exception e) {
			log.appendMsg(getName(), "could not set B14: " + e.getMessage());
		}
		return true;
	}

	/** Removes the value an earlier decision gave, and its bookmarks: where B14 still holds it. */
	private static void takeBack(Program program) {
		Register b14 = program.getRegister("B14");
		var bookmarks = program.getBookmarkManager();
		var context = program.getProgramContext();
		List<ghidra.program.model.listing.Bookmark> old = new ArrayList<>();
		bookmarks.getBookmarksIterator(BookmarkType.ANALYSIS).forEachRemaining(b -> {
			if (CATEGORY.equals(b.getCategory()) && b.getComment().startsWith("B14 (DP) = 0x")) old.add(b);
		});
		for (var b : old) {
			String hex = b.getComment().substring("B14 (DP) = 0x".length()).split(" ")[0];
			BigInteger value = new BigInteger(hex, 16);
			List<AddressRange> given = new ArrayList<>();
			for (AddressRange range : context.getRegisterValueAddressRanges(b14)) {
				BigInteger v = context.getValue(b14, range.getMinAddress(), false);
				if (value.equals(v)) given.add(range);
			}
			for (AddressRange range : given) {
				try {
					context.remove(range.getMinAddress(), range.getMaxAddress(), b14);
				}
				catch (Exception e) {
					// a context that cannot change keeps its value
				}
			}
			bookmarks.removeBookmark(b);
		}
	}

	private boolean giveUp(MessageLog log, Instruction at, String why) {
		log.appendMsg(getName(), "B14 left unknown: " + why + " at " + at.getAddress());
		ghidra.util.Msg.info(this, "B14 left unknown: " + why + " at " + at.getAddress());
		return true;
	}

	/**
	 * A load from the stack after a store of B14 to the stack in the same contiguous code (at most
	 * 256 instructions back): the restore of a saved B14. Function bodies are not used: they may
	 * still grow while this runs.
	 */
	private static boolean restoresSaved(Program program, Instruction load, Register b14) {
		Register sp = program.getRegister("B15");
		if (!sp.equals(base(load))) return false;
		var listing = program.getListing();
		Instruction at = load;
		for (int k = 0; k < 256; k++) {
			Instruction before = listing.getInstructionBefore(at.getAddress());
			if (before == null || !before.getMaxAddress().next().equals(at.getAddress())) return false;
			at = before;
			String op = C6000LowHalfReferenceAnalyzer.op(at);
			if ((op.equals("STW") || op.equals("STDW")) && sp.equals(base(at)) && reads(at, b14)) return true;
		}
		return false;
	}

	/** The function stores B14 to memory, loads it back, and has no call: it borrows B14 and returns it. */
	private static boolean borrows(Program program, Function function, Register b14) {
		boolean saved = false, restored = false;
		for (Instruction insn : program.getListing().getInstructions(function.getBody(), true)) {
			if (insn.getFlowType().isCall()) return false;
			for (var ref : insn.getReferencesFrom()) if (ref.getReferenceType().isCall()) return false;
			String op = C6000LowHalfReferenceAnalyzer.op(insn);
			boolean predicated = insn.getMnemonicString().contains("[");
			if ((op.equals("STW") || op.equals("STDW")) && !predicated && reads(insn, b14)) saved = true;
			// (after the store, in address order: the function's own copy is what it loads back)
			if ((op.equals("LDW") || op.equals("LDDW")) && !predicated && saved && C6000LowHalfReferenceAnalyzer.writes(insn, b14)) restored = true;
		}
		return saved && restored;
	}

	/** A load from a constant address that holds value and that no instruction stores to. */
	private static boolean copiesValue(Program program, Instruction load, long value) {
		Long address = constantAddress(program, load);
		if (address == null) return false;
		var at = load.getAddress().getNewAddress(address);
		try {
			if ((program.getMemory().getInt(at) & 0xffffffffL) != value) return false;
		}
		catch (MemoryAccessException e) {
			return false;
		}
		for (var reference : program.getReferenceManager().getReferencesTo(at))
			if (reference.getReferenceType().isWrite()) return false;
		return true;
	}

	/**
	 * The address an LDW reads when its base register holds a constant: an unpredicated MVK or MVKL
	 * (sign-extended, SPRUFE8B MVK) and, optionally, an unpredicated MVKH (high half) load it before
	 * the LDW, in the same straight run of code: nothing else writes the base in between, no branch
	 * lands in it, and the LDW is not in the MVKH's execute packet. Both are single-cycle (SPRUFE8B
	 * 4.2.1), so the base holds the value from the next packet on. Else null.
	 */
	private static Long constantAddress(Program program, Instruction load) {
		Register base = base(load);
		Object[] operand = load.getOpObjects(0);
		if (base == null || operand.length > 2) return null;
		long offset = 0;
		if (operand.length == 2) {
			if (!(operand[1] instanceof ghidra.program.model.scalar.Scalar scalar)) return null;
			// *+R[k] counts words, *+R(k) bytes (SPRUFE8B 3.8.3)
			offset = scalar.getSignedValue() * (load.getDefaultOperandRepresentation(0).contains("[") ? 4 : 1);
		}
		String text = load.getDefaultOperandRepresentation(0).replace(" ", "");
		// only *R, *+R[k] and *+R(k): no modification of the base
		if (!text.startsWith("*+") && !text.equals("*" + base.getName())) return null;
		var listing = program.getListing();
		Instruction high = null;
		Instruction at = load;
		for (int k = 0; k < 32; k++) {
			Instruction before = listing.getInstructionBefore(at.getAddress());
			// a straight run: contiguous, and no branch lands in it
			if (before == null || !before.getMaxAddress().next().equals(at.getAddress()) || landed(program, at)) return null;
			at = before;
			if (!C6000LowHalfReferenceAnalyzer.writes(at, base)) continue;
			String op = C6000LowHalfReferenceAnalyzer.op(at);
			boolean plain = !at.getMnemonicString().contains("[") && at.getScalar(0) != null && base.equals(at.getRegister(1));
			if (op.equals("MVKH") && plain && high == null) {
				high = at;
				continue;
			}
			if (!(op.equals("MVK") || op.equals("MVKL")) || !plain) return null;
			long value = at.getScalar(0).getSignedValue() & 0xffffL;
			value = (value ^ 0x8000L) - 0x8000L;
			// each write lands before the next reads: MVK, MVKH and the load in three packets
			Instruction last = high == null ? at : high;
			if (samePacket(program, last, load) || high != null && samePacket(program, at, high)) return null;
			if (high != null) value = (high.getScalar(0).getUnsignedValue() & 0xffffL) << 16 | (value & 0xffffL);
			return (value + offset) & 0xffffffffL;
		}
		return null;
	}

	/** Whether later follows first in first's execute packet; true where the packet is unreadable. */
	private static boolean samePacket(Program program, Instruction first, Instruction later) {
		var listing = program.getListing();
		try {
			for (Instruction i = first; i != null && C6000ExecutionPackets.parallelWithNext(program, i); i = listing.getInstructionAfter(i.getAddress()))
				if (later.equals(listing.getInstructionAfter(i.getAddress()))) return true;
			return false;
		}
		catch (MemoryAccessException e) {
			return true;
		}
	}

	private static boolean landed(Program program, Instruction i) {
		for (var r : program.getReferenceManager().getReferencesTo(i.getAddress()))
			if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough()) return true;
		return false;
	}

	private static Register base(Instruction memory) {
		for (int k = 0; k < memory.getNumOperands(); k++) {
			if (!memory.getDefaultOperandRepresentation(k).contains("*")) continue;
			for (Object o : memory.getOpObjects(k)) if (o instanceof Register r) return r;
		}
		return null;
	}

	private static boolean reads(Instruction i, Register r) {
		for (Object o : C6000PacketStagingAnalyzer.hardware(i).getInputObjects())
			if (o instanceof Register w && (w.equals(r) || w.contains(r))) return true;
		return false;
	}
}
