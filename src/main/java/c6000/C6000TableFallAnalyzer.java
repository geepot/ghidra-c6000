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

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Code that Create Address Tables made a table of before the code was decoded. That step reads
 * undecoded words, and two code words whose values fall in memory pass for a table; when the flow
 * gets there, the decoder finds the table in the way and stops, and the rest of the routine is
 * lost. A table is code where the instruction before it falls into it and the decoder failed there
 * on the table (at its start, or earlier in its fetch packet, where an execute packet runs into
 * it): data is never run into, and nothing else names the table. The table is cleared, the code
 * decoded, and the function's body made again.
 */
public class C6000TableFallAnalyzer extends AbstractAnalyzer {
	private static final String TABLE = "Address Table";
	private static final java.util.regex.Pattern CONFLICT = java.util.regex.Pattern.compile("conflicting data at ([0-9A-Fa-fx:]+)");
	private static final java.util.regex.Pattern COUNT = java.util.regex.Pattern.compile("\\[(\\d+)\\]");

	public C6000TableFallAnalyzer() {
		super("C6000 Code in Address Tables",
			"Decodes an address table that the code before it falls into as code",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setDefaultEnablement(true);
		setPriority(AnalysisPriority.CODE_ANALYSIS.after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var bookmarks = program.getBookmarkManager();
		var listing = program.getListing();
		// Where decoding failed, and the table it failed on: the same address, or later in the same
		// fetch packet, where the execute packet decoded from there runs into the table.
		List<Address[]> found = new ArrayList<>();
		var errors = bookmarks.getBookmarksIterator(BookmarkType.ERROR);
		while (errors.hasNext()) {
			monitor.checkCancelled();
			Bookmark error = errors.next();
			var conflict = CONFLICT.matcher(error.getComment());
			if (!conflict.find()) continue;
			Address at = error.getAddress();
			Address start = program.getAddressFactory().getAddress(conflict.group(1));
			if (start == null || start.compareTo(at) < 0 || (start.getOffset() & ~31L) != (at.getOffset() & ~31L)) continue;
			Data table = listing.getDataAt(start);
			if (table == null || !table.isPointer() || bookmarks.getBookmark(start, BookmarkType.ANALYSIS, TABLE) == null) continue;
			Instruction before = listing.getInstructionBefore(at);
			if (before == null || !at.equals(before.getFallThrough())) continue;
			found.add(new Address[] { at, start });
		}
		int fixed = 0;
		for (Address[] pair : found) {
			monitor.checkCancelled();
			Address at = pair[0], start = pair[1];
			Bookmark made = bookmarks.getBookmark(start, BookmarkType.ANALYSIS, TABLE);
			if (made == null) continue;
			var count = COUNT.matcher(made.getComment());
			int entries = count.find() ? Integer.parseInt(count.group(1)) : 1;
			Address end = start;
			boolean named = false;
			for (int i = 0; i < entries; i++) {
				Data entry = listing.getDataAt(start.add(4L * i));
				if (entry == null || !entry.isPointer()) break;
				end = entry.getMaxAddress();
				// Another way to the table: code that loads from it, or a pointer to it.
				for (var ref : program.getReferenceManager().getReferencesTo(entry.getMinAddress()))
					named |= !ref.getReferenceType().isFlow();
			}
			if (named) continue;
			Function function = program.getFunctionManager().getFunctionContaining(listing.getInstructionBefore(at).getMinAddress());
			listing.clearCodeUnits(start, end, false);
			bookmarks.removeBookmark(made);
			for (Address errorAt : new Address[] { at, start })
				for (Bookmark error : bookmarks.getBookmarks(errorAt, BookmarkType.ERROR)) bookmarks.removeBookmark(error);
			new DisassembleCommand(new AddressSet(at), null, true).applyTo(program, monitor);
			if (function != null) CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
			fixed++;
		}
		if (fixed > 0) Msg.info(this, getName() + "> " + fixed + " address table(s) decoded as code");
		return true;
	}
}
