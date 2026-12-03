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
 * falls into. This is a guess, and off by default: nothing in the program calls, jumps to or names
 * such code, which is true of a routine reached only through a pointer the image does not hold as
 * a word, and also of dead code and of a piece of another function that no known flow reaches.
 * Against a hand-reviewed program of one firmware, 42 of 51 such runs started a function the
 * review has. Each function made is tagged {@link #TAG} and bookmarked, so the guesses can be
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

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int made = 0;
		for (C6000UnownedCodeAnalyzer.Run run : C6000UnownedCodeAnalyzer.runs(program, monitor)) {
			monitor.checkCancelled();
			Address at = run.start();
			Instruction first = program.getListing().getInstructionAt(at);
			// Not where a function runs on into the code, and not inside a delay window or an execute packet.
			if (run.into() != null || first == null || first.isInDelaySlot()) continue;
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
