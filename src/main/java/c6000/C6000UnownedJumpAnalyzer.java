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

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.FollowFlow;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Code that one function jumps to and no function owns joins that function. It is left over when
 * a function that had run on over it is fixed up after the one that needs it, and when Ghidra makes
 * or fixes up a function whose body overlaps an earlier one: it takes from the earlier one every
 * address from the new entry to the new body's end, pieces the new body does not hold among them
 * (CreateFunctionCmd.subtractBodyFromExisting). Nothing is taken from another function; code that
 * several functions jump to, that is called or named, that saves its link, or that falls into another
 * function is left as it is, and so are the targets of computed jumps.
 */
public final class C6000UnownedJumpAnalyzer extends AbstractAnalyzer {
	private static final FlowType[] CALLS = { RefType.COMPUTED_CALL, RefType.CONDITIONAL_CALL,
		RefType.UNCONDITIONAL_CALL, RefType.INDIRECTION };

	public C6000UnownedJumpAnalyzer() {
		super("C6000 Unowned Jump Targets",
			"Adds code that one function jumps to and no function owns to that function's body",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After C6000 Code Pointers has made the functions something names, before the notes on what is left.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var functions = program.getFunctionManager();
		int given = 0;
		long bytes = 0;
		// What is given may jump on to more; each pass gives at least one address, and none is taken.
		for (boolean again = true; again;) {
			again = false;
			for (Function function : functions.getFunctions(true)) {
				monitor.checkCancelled();
				if (function.isThunk()) continue;
				AddressSet seeds = new AddressSet();
				for (Address from : program.getReferenceManager().getReferenceSourceIterator(function.getBody(), true))
					for (Reference ref : program.getReferenceManager().getReferencesFrom(from))
						if (ref.getReferenceType().isJump() && !ref.getReferenceType().isComputed() && mine(program, function, ref.getToAddress()))
							seeds.add(ref.getToAddress());
				if (seeds.isEmpty()) continue;
				AddressSet more = new AddressSet();
				for (var range : seeds)
					for (Address seed = range.getMinAddress(); seed.compareTo(range.getMaxAddress()) <= 0; seed = seed.next()) {
						AddressSetView region = region(program, function, seed, monitor);
						if (region != null) more.add(region);
					}
				if (more.isEmpty()) continue;
				try {
					function.setBody(new AddressSet(function.getBody()).union(more));
				}
				catch (ghidra.program.database.function.OverlappingFunctionException e) {
					continue;
				}
				given++;
				bytes += more.getNumAddresses();
				again = true;
			}
		}
		if (given > 0) Msg.info(this, getName() + "> " + bytes + " bytes to " + given + " bodies");
		return true;
	}

	/** The unowned code the flow from {@code seed} runs, or null where it is another routine's or falls into one. */
	private static AddressSetView region(Program program, Function function, Address seed, TaskMonitor monitor) {
		var functions = program.getFunctionManager();
		// A routine of its own saves the link it was called with (SPRAB89A 3.2).
		Instruction insn = program.getListing().getInstructionAt(seed);
		for (int i = 0; i < 8 && insn != null; i++) {
			if (C6000CallAnalyzer.baseName(insn).startsWith("ST") && java.util.Arrays.asList(insn.getInputObjects()).contains(program.getRegister("B3"))) return null;
			insn = insn.getFallThrough() == null ? null : program.getListing().getInstructionAt(insn.getFallThrough());
		}
		AddressSet region = new AddressSet(new FollowFlow(program, seed, CALLS, false, false, true).getFlowAddressSet(monitor));
		java.util.List<Function> others = new java.util.ArrayList<>();
		functions.getFunctionsOverlapping(region).forEachRemaining(others::add);
		for (Function other : others) region = region.subtract(other.getBody());
		for (Instruction in : program.getListing().getInstructions(region, true)) {
			// Code that is named or called from outside may be a routine of its own.
			for (Reference ref : program.getReferenceManager().getReferencesTo(in.getMinAddress()))
				if ((ref.getReferenceType().isCall() || !ref.getReferenceType().isFlow()) && !region.contains(ref.getFromAddress()) &&
					!function.getBody().contains(ref.getFromAddress())) return null;
			Address next = in.getFallThrough();
			if (next != null && program.getListing().getInstructionAt(next) == null || next != null && functions.getFunctionAt(next) != null) return null;
		}
		return region;
	}

	/** Decoded code of no function that only {@code function} jumps to, and that nothing calls. */
	private static boolean mine(Program program, Function function, Address at) {
		var functions = program.getFunctionManager();
		Instruction here = program.getListing().getInstructionAt(at);
		if (here == null || here.isInDelaySlot() || functions.getFunctionContaining(at) != null) return false;
		for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
			if (ref.getReferenceType().isCall()) return false;
			if (!ref.getReferenceType().isFlow()) continue;
			Function from = functions.getFunctionContaining(ref.getFromAddress());
			if (from != null && !from.equals(function)) return false;
		}
		return true;
	}
}
