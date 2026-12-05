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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Applies the TI EABI auto-initialisation tables of a raw image (SPRAB89A, "Initialization of
 * variables at load time and run time"; SPRU186, "Automatic initialization of variables"): at
 * start-up the run-time library walks {@code __TI_cinit_table}, a list of (load address, run
 * address) pairs, and gives each record to the handler its first load byte indexes in
 * {@code __TI_handler_table}: run-length or LZSS decompression, a plain copy, or zero fill. Until
 * that has run, the initial values of the program's variables, the pointers among them, exist
 * only in that packed form, where nothing can read them.
 * <p>
 * Nothing in a raw image names the tables, so they are found by what they must be, and taken only
 * when all of it holds: a run of pairs whose load addresses lie before it and start with a small
 * index; a table of code addresses before it that the indexes fit; and, for each index, exactly
 * one of the formats under which every record with that index decodes and ends where the next
 * load image, or a table, begins (within the padding that aligns it).
 */
public class C6000AutoInitAnalyzer extends AbstractAnalyzer {
	static final String CATEGORY = "C6000 Auto-Init";
	private static final String BASE = "__TI_CINIT_Base", CINIT = "cinit";
	// ponytail: the fewest records taken for a COFF table, and the largest one variable.
	private static final int COFF_RECORDS = 4, COFF_SIZE = 1 << 18;
	// ponytail: bounds on what is taken for a table and for one variable section.
	private static final int MAX_HANDLERS = 8, MAX_RECORDS = 4096, MAX_OUTPUT = 16 << 20;
	private static final String[] FORMATS = { "rle24", "rle", "lzss", "none", "zero_init" };
	private static final String[] NAMES = { "__TI_decompress_rle24", "__TI_decompress_rle", "__TI_decompress_lzss",
		"__TI_decompress_none", "__TI_zero_init" };

	public C6000AutoInitAnalyzer() {
		super("C6000 Auto-Init Tables", "Applies the TI EABI copy tables (.cinit) of a raw image to the variables they initialise",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		// Once the code has been found, and just before C6000 Code Pointers reads the words of data:
		// applied before disassembly, the new bytes set Ghidra's address-table search going over
		// code that is still undefined, and it makes pointers of instructions.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	/** A record's decoded bytes and where its load image ends; null when the format does not fit. */
	record Decoded(byte[] bytes, int end) {}

	/** One block's bytes, with word reads in the program's byte order. */
	private record Image(byte[] bytes, long base, boolean big) {
		boolean holds(long address, int length) {
			return address >= base && address + length <= base + bytes.length;
		}

		long word(long address) {
			int i = (int) (address - base);
			long a = bytes[i] & 0xff, b = bytes[i + 1] & 0xff, c = bytes[i + 2] & 0xff, d = bytes[i + 3] & 0xff;
			return big ? a << 24 | b << 16 | c << 8 | d : d << 24 | c << 16 | b << 8 | a;
		}
	}

	private record Table(long handlers, int handlerCount, long records, int recordCount, Map<Integer, Integer> formats) {}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		if (!program.getSymbolTable().getGlobalSymbols(BASE).isEmpty() || !program.getSymbolTable().getGlobalSymbols(CINIT).isEmpty()) return true;
		Memory memory = program.getMemory();
		for (MemoryBlock block : memory.getBlocks()) {
			monitor.checkCancelled();
			// ponytail: one block read whole; a table in a larger block is not looked for.
			if (!block.isInitialized() || block.getSize() > (64L << 20) || block.getSize() < 16) continue;
			byte[] bytes = new byte[(int) block.getSize()];
			try {
				block.getBytes(block.getStart(), bytes);
			}
			catch (Exception e) {
				continue;
			}
			Image image = new Image(bytes, block.getStart().getOffset(), memory.isBigEndian());
			Table table = find(program, image, monitor);
			List<long[]> coff = table != null ? null : coff(image, monitor);
			if (table == null && coff == null) continue;
			try {
				if (table != null) apply(program, block.getStart(), image, table, log);
				else applyCoff(program, block.getStart(), image, coff);
			}
			catch (Exception e) {
				log.appendMsg(getName(), "found the tables at " + Long.toHexString(table != null ? table.records() : coff.get(0)[0]) +
					" but could not apply them: " + e.getMessage());
			}
			return true;
		}
		return true;
	}

	private static boolean loadLike(Image image, long at) {
		if (!image.holds(at, 8)) return false;
		long load = image.word(at), run = image.word(at + 4);
		// ponytail: a section of variables is taken to start on a word boundary, as cl6x lays them.
		return run != 0 && (run & 3) == 0 && load < at && image.holds(load, 2) &&
			(image.bytes()[(int) (load - image.base())] & 0xff) < MAX_HANDLERS;
	}

	/** The first run of pairs in the block that is a copy table by every test, with its handler table and formats. */
	private Table find(Program program, Image image, TaskMonitor monitor) throws CancelledException {
		long first = (image.base() + 3) & ~3L, end = image.base() + image.bytes().length;
		for (long at = first; at + 8 <= end; at += 4) {
			monitor.checkCancelled();
			// Every place a pair could start: the words before the table may look like pairs too
			// (the handler table's do, in big endian), and a table's own tail is found after it.
			if (!loadLike(image, at)) continue;
			int count = 0;
			long lowest = at;
			int highest = 0;
			while (count < MAX_RECORDS && loadLike(image, at + 8L * count)) {
				long load = image.word(at + 8L * count);
				lowest = Math.min(lowest, load);
				highest = Math.max(highest, image.bytes()[(int) (load - image.base())] & 0xff);
				count++;
			}
			// The handler table: code addresses, somewhere between the first load image and the pairs.
			for (long h = (lowest + 3) & ~3L; h + 4 <= at; h += 4) {
				if (!code(program, image, h, lowest, at) || (h - 4 >= first && code(program, image, h - 4, lowest, at))) continue;
				int handlers = 0;
				while (handlers < MAX_HANDLERS && h + 4L * handlers + 4 <= at && code(program, image, h + 4L * handlers, lowest, at)) handlers++;
				if (handlers <= highest) continue;
				Map<Integer, Integer> formats = formats(image, at, count, h, handlers);
				if (formats == null) continue;
				// Each handler is code: the words of some other table of addresses are not.
				boolean routines = true;
				var pseudo = new ghidra.app.util.PseudoDisassembler(program);
				for (int k = 0; k < handlers && routines; k++) {
					Address handler = program.getAddressFactory().getDefaultAddressSpace().getAddress(image.word(h + 4L * k));
					routines = program.getListing().getInstructionAt(handler) != null ||
						program.getListing().getCodeUnitContaining(handler) instanceof ghidra.program.model.listing.Data data && !data.isDefined() &&
							pseudo.isValidSubroutine(handler, true);
				}
				if (routines) return new Table(h, handlers, at, count, formats);
			}
		}
		return null;
	}

	/** The word at {@code at} is the address of code: in executable memory, even, and not in the tables' own section. */
	private static boolean code(Program program, Image image, long at, long sectionStart, long sectionEnd) {
		if (!image.holds(at, 4)) return false;
		long target = image.word(at);
		if ((target & 1) != 0 || target >= sectionStart && target < sectionEnd) return false;
		Address address = program.getAddressFactory().getDefaultAddressSpace().getAddress(target);
		MemoryBlock block = program.getMemory().getBlock(address);
		return block != null && block.isInitialized() && block.isExecute();
	}

	/**
	 * The one format per handler index under which each of its records decodes and ends where the
	 * next thing begins: another load image, the handler table or the copy table, less than a
	 * word-pair of padding on. Null when an index has none, or two that give different bytes.
	 */
	private static Map<Integer, Integer> formats(Image image, long records, int count, long handlers, int handlerCount) {
		TreeSet<Long> bounds = new TreeSet<>(List.of(handlers, records));
		Map<Integer, List<Long>> byIndex = new LinkedHashMap<>();
		for (int k = 0; k < count; k++) {
			long load = image.word(records + 8L * k);
			// A load image inside a table is none.
			if (load >= handlers && load < handlers + 4L * handlerCount) return null;
			bounds.add(load);
			byIndex.computeIfAbsent(image.bytes()[(int) (load - image.base())] & 0xff, i -> new ArrayList<>()).add(load);
		}
		Map<Integer, Integer> formats = new LinkedHashMap<>();
		for (var entry : byIndex.entrySet()) {
			Integer chosen = null;
			List<byte[]> chosenBytes = null;
			for (int format = 0; format < FORMATS.length; format++) {
				List<byte[]> outputs = new ArrayList<>();
				for (long load : entry.getValue()) {
					Long bound = bounds.higher(load);
					Decoded decoded = bound == null ? null : decode(image, load, format);
					if (decoded == null || decoded.bytes().length == 0) { outputs = null; break; }
					long finish = image.base() + decoded.end();
					if (finish > bound || bound - finish >= 8) { outputs = null; break; }
					outputs.add(decoded.bytes());
				}
				if (outputs == null) continue;
				if (chosen == null) { chosen = format; chosenBytes = outputs; continue; }
				// Two formats that fit: the same bytes either way (a run-length stream with no long run), or no telling.
				for (int k = 0; k < outputs.size(); k++) if (!java.util.Arrays.equals(outputs.get(k), chosenBytes.get(k))) return null;
			}
			if (chosen == null) return null;
			formats.put(entry.getKey(), chosen);
		}
		// The variables lie outside the section that initialises them, and apart from each other.
		long sectionStart = bounds.first(), sectionEnd = records + 8L * count;
		List<long[]> runs = new ArrayList<>();
		for (int k = 0; k < count; k++) {
			long load = image.word(records + 8L * k), run = image.word(records + 8L * k + 4);
			Decoded decoded = decode(image, load, formats.get(image.bytes()[(int) (load - image.base())] & 0xff));
			long[] range = { run, run + decoded.bytes().length };
			if (range[1] > 0x100000000L || range[0] < sectionEnd && range[1] > sectionStart) return null;
			for (long[] other : runs) if (range[0] < other[1] && other[0] < range[1]) return null;
			runs.add(range);
		}
		return formats;
	}

	/** Bytes written so far, which an LZSS copy reads back. */
	private static final class Output {
		byte[] bytes = new byte[256];
		int size;

		boolean put(int value) {
			if (size == MAX_OUTPUT) return false;
			if (size == bytes.length) bytes = java.util.Arrays.copyOf(bytes, size * 2);
			bytes[size++] = (byte) value;
			return true;
		}
	}

	/** Decode the load image at {@code load}, whose first byte is its handler index, as {@code format}. */
	static Decoded decode(Image image, long load, int format) {
		byte[] in = image.bytes();
		int i = (int) (load - image.base()) + 1;
		Output out = new Output();
		try {
			switch (format) {
				case 0, 1 -> {
					// Run-length: a delimiter byte; any other byte stands for itself; the delimiter is
					// followed by a length: 1 to 3 delimiters, 4 to 255 of the next byte, or 0 and a
					// 16-bit length (24-bit in rle24 when its high byte is 0), 0 ending the data.
					int delimiter = in[i++] & 0xff;
					while (true) {
						int value = in[i++] & 0xff;
						if (value != delimiter) {
							if (!out.put(value)) return null;
							continue;
						}
						int length = in[i++] & 0xff;
						if (length == 0) {
							length = (in[i++] & 0xff) << 8;
							length |= in[i++] & 0xff;
							if (length == 0) break;
							if (format == 0 && length <= 0xff) {
								length = length << 8 | in[i++] & 0xff;
								length = length << 8 | in[i++] & 0xff;
							}
							value = in[i++] & 0xff;
						}
						else if (length < 4) value = delimiter;
						else value = in[i++] & 0xff;
						for (int k = 0; k < length; k++) if (!out.put(value)) return null;
					}
				}
				case 2 -> {
					// LZSS: a flag byte for eight items, low bit first; 1 is a literal byte, 0 two
					// bytes: a 12-bit distance back and a length of 3 to 17, 18 adding a further
					// one- or two-byte count; distance 4095 ends the data.
					done: while (true) {
						int flags = in[i++] & 0xff;
						for (int bit = 0; bit < 8; bit++, flags >>= 1) {
							if ((flags & 1) != 0) {
								if (!out.put(in[i++])) return null;
								continue;
							}
							int offset = in[i++] & 0xff, length = in[i++] & 0xff;
							offset = offset << 4 | length >> 4;
							length = (length & 0xf) + 3;
							if (length == 18) {
								int more = in[i++] & 0xff;
								if ((more & 0x80) != 0) more = more & 0x7f | (in[i++] & 0xff) << 7;
								length += more;
							}
							if (offset == 4095) break done;
							int from = out.size - offset - 1;
							if (from < 0) return null;
							// The copy may run into what it writes.
							for (int k = 0; k < length; k++) if (!out.put(out.bytes[from + k])) return null;
						}
					}
				}
				default -> {
					// A size in the word three bytes on from the index byte; then, for a copy, the bytes.
					int at = (int) (load - image.base()) + 4;
					if (at + 4 > in.length) return null;
					long size = image.word(image.base() + at);
					if (size <= 0 || size > MAX_OUTPUT) return null;
					i = at + 4;
					if (format == 3) {
						if (i + size > in.length) return null;
						for (int k = 0; k < size; k++) out.put(in[i++]);
					}
					else for (int k = 0; k < size; k++) out.put(0);
				}
			}
		}
		catch (ArrayIndexOutOfBoundsException e) {
			return null;
		}
		return new Decoded(java.util.Arrays.copyOf(out.bytes, out.size), i);
	}

	/**
	 * The COFF form of the tables (SPRU186, "Initialization tables"; the cinit section of a
	 * COFF-ABI program): records of a size in bytes, the variable's address and that many bytes of
	 * its initial value, each record starting on an eight-byte boundary, the list ended by a
	 * record of size zero. Taken where at least {@value #COFF_RECORDS} records chain exactly to
	 * that end, the padding between them is zero, and the variables lie apart from each other and
	 * from the list. Each entry is { record address, size, variable address }; null when there
	 * is none.
	 */
	private static List<long[]> coff(Image image, TaskMonitor monitor) throws CancelledException {
		long end = image.base() + image.bytes().length;
		for (long start = (image.base() + 7) & ~7L; start + 12 <= end; start += 8) {
			monitor.checkCancelled();
			List<long[]> records = new ArrayList<>();
			long at = start;
			boolean ended = false;
			while (at + 4 <= end && records.size() <= MAX_RECORDS) {
				long size = image.word(at);
				if (size == 0) { ended = true; break; }
				if (at + 8 > end || size > COFF_SIZE) break;
				long address = image.word(at + 4), next = (at + 8 + size + 7) & ~7L;
				if (address < 0x1000 || address + size > 0x100000000L || next > end) break;
				boolean padded = true;
				for (long pad = at + 8 + size; pad < next && padded; pad++) padded = image.bytes()[(int) (pad - image.base())] == 0;
				if (!padded) break;
				records.add(new long[] { at, size, address });
				at = next;
			}
			if (!ended || records.size() < COFF_RECORDS) continue;
			boolean apart = true;
			for (int i = 0; i < records.size() && apart; i++) {
				long[] a = records.get(i);
				apart = !(a[2] < at + 4 && start < a[2] + a[1]);
				for (int j = 0; j < i && apart; j++) apart = !(a[2] < records.get(j)[2] + records.get(j)[1] && records.get(j)[2] < a[2] + a[1]);
			}
			if (apart) return records;
		}
		return null;
	}

	private void applyCoff(Program program, Address blockStart, Image image, List<long[]> records) throws Exception {
		Memory memory = program.getMemory();
		var space = blockStart.getAddressSpace();
		long[] last = records.get(records.size() - 1);
		Address first = space.getAddress(records.get(0)[0]), end = space.getAddress(((last[0] + 8 + last[1] + 7) & ~7L) + 3);
		// The list is data. Code decoded in it before (behind a return, say) is no code, unless a
		// function that starts elsewhere runs into it: then the list is left alone.
		var listing = program.getListing();
		var functions = program.getFunctionManager();
		var range = new ghidra.program.model.address.AddressSet(first, end);
		for (var insn : listing.getInstructions(range, true)) {
			Function owner = functions.getFunctionContaining(insn.getMinAddress());
			if (owner != null && !range.contains(owner.getEntryPoint()))
				throw new IllegalStateException("code of " + owner.getName() + " at " + insn.getMinAddress() + " lies in the list");
		}
		for (var inside = functions.getFunctions(range, true); inside.hasNext();) functions.removeFunction(inside.next().getEntryPoint());
		listing.clearCodeUnits(first, end, false);
		int applied = 0, kept = 0;
		long bytes = 0;
		for (long[] record : records) {
			Address at = space.getAddress(record[0]), to = space.getAddress(record[2]);
			DataUtilities.createData(program, at, ghidra.program.model.data.DWordDataType.dataType, -1, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
			pointer(program, at.add(4));
			// The values are plain bytes where they lie, so the words among them stay readable there too.
			byte[] value = java.util.Arrays.copyOfRange(image.bytes(), (int) (record[0] + 8 - image.base()), (int) (record[0] + 8 + record[1] - image.base()));
			if (write(program, memory, to, value, "COFF")) {
				applied++;
				bytes += value.length;
			}
			else kept++;
		}
		// Labelled last: the label says the list is done, and a list that failed is looked for again.
		program.getSymbolTable().createLabel(first, CINIT, SourceType.ANALYSIS);
		program.getBookmarkManager().setBookmark(space.getAddress(records.get(0)[0]), BookmarkType.INFO, CATEGORY,
			"TI auto-initialisation (COFF cinit): " + records.size() + " record(s), " + applied + " applied (" + bytes + " bytes of initial values)" +
			(kept > 0 ? ", " + kept + " left as they were: their run addresses hold other bytes already" : ""));
		Msg.info(this, getName() + "> applied " + applied + " of " + records.size() + " COFF record(s) from " + space.getAddress(records.get(0)[0]));
	}

	private void apply(Program program, Address blockStart, Image image, Table table, MessageLog log) throws Exception {
		Memory memory = program.getMemory();
		var space = blockStart.getAddressSpace();
		var symbols = program.getSymbolTable();
		Address handlers = space.getAddress(table.handlers()), records = space.getAddress(table.records());
		symbols.createLabel(handlers, "__TI_Handler_Table_Base", SourceType.ANALYSIS);
		symbols.createLabel(records, BASE, SourceType.ANALYSIS);
		symbols.createLabel(records.add(8L * table.recordCount()), "__TI_CINIT_Limit", SourceType.ANALYSIS);
		for (int k = 0; k < table.handlerCount(); k++) pointer(program, handlers.add(4L * k));
		for (int k = 0; k < 2 * table.recordCount(); k++) pointer(program, records.add(4L * k));
		for (var entry : table.formats().entrySet()) {
			Address handler = space.getAddress(image.word(table.handlers() + 4L * entry.getKey()));
			if (symbols.getPrimarySymbol(handler) == null || symbols.getPrimarySymbol(handler).getSource() == SourceType.DEFAULT)
				symbols.createLabel(handler, NAMES[entry.getValue()], SourceType.ANALYSIS);
		}
		// The start-up code calls every handler through the table: each is a function.
		var analysis = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
		for (int k = 0; k < table.handlerCount() && analysis != null; k++) {
			Address handler = space.getAddress(image.word(table.handlers() + 4L * k));
			if (program.getListing().getInstructionAt(handler) == null) analysis.disassemble(handler);
			analysis.createFunction(handler, false);
		}
		int applied = 0, kept = 0;
		long bytes = 0;
		for (int k = 0; k < table.recordCount(); k++) {
			long load = image.word(table.records() + 8L * k), run = image.word(table.records() + 8L * k + 4);
			int format = table.formats().get(image.bytes()[(int) (load - image.base())] & 0xff);
			Decoded decoded = decode(image, load, format);
			Address from = space.getAddress(load), to = space.getAddress(run);
			// The packed bytes are data: nothing is to decode them as code, or read addresses out of them.
			int length = decoded.end() - (int) (load - image.base());
			DataUtilities.createData(program, from, new ArrayDataType(ByteDataType.dataType, length, 1), -1,
				DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
			symbols.createLabel(from, "cinit_load_" + to, SourceType.ANALYSIS);
			if (write(program, memory, to, decoded.bytes(), FORMATS[format])) {
				applied++;
				bytes += decoded.bytes().length;
			}
			else kept++;
		}
		program.getBookmarkManager().setBookmark(records, BookmarkType.INFO, CATEGORY,
			"TI auto-initialisation: " + table.recordCount() + " record(s), " + applied + " applied (" + bytes + " bytes of initial values)" +
			(kept > 0 ? ", " + kept + " left as they were: their run addresses hold other bytes already" : "") +
			"; handler table at " + handlers);
		Msg.info(this, getName() + "> applied " + applied + " of " + table.recordCount() + " record(s) from " + records);
	}

	private static void pointer(Program program, Address at) throws Exception {
		DataUtilities.createData(program, at, PointerDataType.dataType, -1, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
	}

	/**
	 * Give the variables at {@code to} their initial bytes: into memory that is not there yet or not
	 * initialised, and over zeros. Memory that already holds other bytes is left: the image was
	 * taken with its variables in use.
	 */
	private boolean write(Program program, Memory memory, Address to, byte[] bytes, String format) throws Exception {
		Address last = to.add(bytes.length - 1);
		AddressSet range = new AddressSet(to, last);
		AddressSet present = memory.intersect(range);
		if (present.isEmpty()) {
			MemoryBlock block = memory.createInitializedBlock("cinit_" + to, to, bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
			block.setRead(true);
			block.setWrite(true);
			block.setComment("Variables the TI auto-initialisation tables initialise (" + format + ")");
		}
		else if (!present.equals(range)) return false;
		else {
			// Memory that is there but not initialised: only the variable's own bytes become so, in
			// a block of their own; the rest of the block stays as it is.
			MemoryBlock held = memory.getBlock(to);
			if (held != null && !held.isInitialized()) {
				if (!held.contains(last)) return false;
				if (to.compareTo(held.getStart()) > 0) memory.split(held, to);
				held = memory.getBlock(to);
				if (last.compareTo(held.getEnd()) < 0) memory.split(held, last.next());
				held = memory.getBlock(to);
				memory.convertToInitialized(held, (byte) 0);
				held.setName("cinit_" + to);
			}
			byte[] now = new byte[bytes.length];
			memory.getBytes(to, now);
			if (java.util.Arrays.equals(now, bytes)) return true;
			for (byte b : now) if (b != 0) return false;
		}
		memory.setBytes(to, bytes);
		return true;
	}
}
