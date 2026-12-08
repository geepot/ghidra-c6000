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

import ghidra.app.cmd.function.CreateFunctionCmd;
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
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Makes a function at the start of each run of decoded code that no function owns and nothing
 * falls into, after decoding what follows the end of decoded code where that passes for a
 * subroutine. This is a guess, and off by default: nothing in the program calls, jumps to or names
 * such code, which is true of a routine reached only through a pointer the image does not hold as
 * a word, and also of dead code and of a piece of another function that no known flow reaches.
 * Against a hand-reviewed program of one firmware it made 100 functions, 93 of which the review
 * has. Each function made is tagged {@link #TAG} and bookmarked, so the guesses can be
 * listed and undone.
 */
public class C6000UnreferencedCodeAnalyzer extends AbstractAnalyzer {
	static final String CATEGORY = "C6000 Unreferenced Function", TAG = "C6000_UNREFERENCED";

	public C6000UnreferencedCodeAnalyzer() {
		super("C6000 Unreferenced Functions",
			"Guesses a function at the start of decoded code that nothing calls, jumps to or names (off by default; tagged " + TAG + ")",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(false);
		// After C6000 Unowned Code has given each function the code it runs: a guess made before
		// that lands in code a function owns, and Ghidra's Shared Return Calls then takes the
		// function's own jump over it for a tail call, for ever. Unowned Code runs again on what
		// is made here and notes what is left.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	/** The end of a return: BNOP B3,5 and its like, which have no delay-slot instruction, or the last delay slot of one that has. */
	private static boolean returns(Instruction insn) {
		while (insn != null && insn.isInDelaySlot()) insn = insn.getPrevious();
		if (insn == null) return false;
		var flow = insn.getFlowType();
		return flow.isTerminal() && !flow.isCall() && !flow.isConditional();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		// Whether such code is decoded at all is an accident of how the routine before it ends: the
		// listing runs on out of the last delay slot of B B3 ; NOP 5, and stops behind BNOP B3,5,
		// which has no slot. Decode what follows the end of decoded code where it passes for a
		// subroutine and nothing refers to it (data behind code is read by something). Only behind a
		// return: against the review, 33 of 34 such places started a function, and none of the 109
		// behind a tail call or a jump did (that is the function's own code, reached some other way).
		var pseudo = new ghidra.app.util.PseudoDisassembler(program);
		java.util.List<Address> open = new java.util.ArrayList<>();
		Instruction last = null;
		for (Instruction insn : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			if (last != null && !last.getMaxAddress().next().equals(insn.getMinAddress()) && returns(last)) open.add(last.getMaxAddress().next());
			last = insn;
		}
		if (last != null && returns(last)) open.add(last.getMaxAddress().next());
		for (Address end : open) {
			monitor.checkCancelled();
			// Past the padding between routines: words of zero that decode as NOP, and a fetch packet
			// header, which belongs to the packet before it and issues nothing (SPRUFE8B 3.10.1).
			// A routine starts no earlier than the first word that is neither.
			Address at = end;
			try {
				for (int n = 0; n < 16 && (at.getOffset() & 3) == 0 && !program.getReferenceManager().hasReferencesTo(at) &&
						program.getListing().getInstructionContaining(at) == null; n++) {
					int word = program.getMemory().getInt(at);
					boolean header = (at.getOffset() & 31) == 28 && (word >>> 28) == 0xe;
					if (!header) {
						if (word != 0) break;
						var nop = pseudo.disassemble(at);
						if (nop == null || nop.getLength() != 4 || !nop.getMnemonicString().startsWith("NOP")) break;
					}
					at = at.add(4);
				}
			}
			catch (Exception e) {
				continue;
			}
			var block = program.getMemory().getBlock(at);
			if (block == null || !block.isInitialized() || !block.isExecute() || (at.getOffset() & 1) != 0) continue;
			var unit = program.getListing().getCodeUnitAt(at);
			if (!(unit instanceof ghidra.program.model.listing.Data data) || data.isDefined() ||
				program.getReferenceManager().hasReferencesTo(at) ||
				!pseudo.isValidSubroutine(at, true) && !new C6000CallAnalyzer.Walker(program).routine(at)) continue;
			new ghidra.app.cmd.disassemble.DisassembleCommand(at, null, true).applyTo(program, monitor);
		}
		int made = 0;
		// One at a time, lowest address first, looking again after each: a function made takes in
		// the code it jumps to, and the runs behind its early returns are then its own, not more
		// functions.
		java.util.Set<Address> tried = new java.util.HashSet<>();
		while (true) {
			monitor.checkCancelled();
			C6000UnownedCodeAnalyzer.Run run = null;
			for (C6000UnownedCodeAnalyzer.Run next : C6000UnownedCodeAnalyzer.runs(program, monitor))
				if (!tried.contains(next.start())) { run = next; break; }
			if (run == null) break;
			Address at = run.start();
			tried.add(at);
			Instruction first = program.getListing().getInstructionAt(at);
			// Not where a function runs on into the code, and not inside a delay window or an execute packet.
			if (run.into() != null || first == null || first.isInDelaySlot()) continue;
			// Not what a function jumps to: that is the function's own code, which its body has not reached.
			boolean jumped = false;
			for (var ref : program.getReferenceManager().getReferencesTo(at)) jumped |= ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough();
			if (jumped) continue;
			Instruction before = program.getListing().getInstructionBefore(at);
			try {
				if (before != null && before.getMaxAddress().next().equals(at) && !C6000CallAnalyzer.baseName(before).startsWith("CPKT") &&
					C6000ExecutionPackets.parallelWithNext(program, before)) continue;
			}
			catch (ghidra.program.model.mem.MemoryAccessException e) {
				continue;
			}
			if (!new CreateFunctionCmd(at).applyTo(program, monitor)) continue;
			Function function = program.getFunctionManager().getFunctionAt(at);
			if (function == null) continue;
			function.addTag(TAG);
			program.getBookmarkManager().setBookmark(at, BookmarkType.INFO, CATEGORY,
				"A function guessed here: " + run.count() + " instruction(s) of decoded code that nothing in the program calls, jumps to or names. " +
				"Remove it if this is dead code or a piece of another function");
			made++;
		}
		if (made > 0) Msg.info(this, getName() + "> " + made + " function(s) guessed in unreferenced code");
		return true;
	}
}
