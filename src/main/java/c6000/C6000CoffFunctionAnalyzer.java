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

import java.io.IOException;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.coff.CoffException;
import ghidra.app.util.bin.format.coff.CoffFileHeader;
import ghidra.app.util.bin.format.coff.CoffMachineType;
import ghidra.app.util.bin.format.coff.CoffSectionHeader;
import ghidra.app.util.bin.format.coff.CoffSymbol;
import ghidra.app.util.bin.format.coff.CoffSymbolStorageClass;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.CoffLoader;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Starts a function at each external symbol in an executable TI COFF section.
 *
 * <p>TI tools give code symbols a plain integer type, so Ghidra's COFF loader leaves them
 * as labels. Its entry-point pass then drops most of them, including the program entry,
 * because a call's delay slots are not modelled until this module's call recovery runs.
 * Compiler and assembler labels have class C_LABEL and are left alone.
 */
public class C6000CoffFunctionAnalyzer extends AbstractAnalyzer {
	/** Names TI's linker gives the bounds of .text. They share an address with a real function or follow the last one. */
	private static final Set<String> TEXT_BOUNDS = Set.of(".text", "___text__", "etext", "___etext__");

	public C6000CoffFunctionAnalyzer() {
		super("C6000 COFF Functions",
			"Creates functions at external code symbols of TI COFF files",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		// Ghidra disassembles these one-byte placeholders, and refits their bodies, at
		// BLOCK_ANALYSIS. The compact packet context is primed first.
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) &&
			CoffLoader.COFF_NAME.equals(program.getExecutableFormat());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		for (FileBytes bytes : program.getMemory().getAllFileBytes()) {
			try (ByteProvider provider = new FileBytesProvider(bytes)) {
				CoffFileHeader header = new CoffFileHeader(provider);
				if (header.getMachine() != CoffMachineType.IMAGE_FILE_MACHINE_TI_TMS320C6000) continue;
				header.parse(monitor);
				for (CoffSymbol symbol : header.getSymbols()) {
					monitor.checkCancelled();
					createFunction(program, set, header, symbol);
				}
			}
			catch (CoffException | IOException | InvalidInputException e) {
				log.appendException(e);
			}
		}
		return true;
	}

	private static void createFunction(Program program, AddressSetView set, CoffFileHeader header,
			CoffSymbol symbol) throws InvalidInputException {
		int section = symbol.getSectionNumber();
		if (symbol.getStorageClass() != CoffSymbolStorageClass.C_EXT || TEXT_BOUNDS.contains(symbol.getName()) || section < 1 ||
			section > header.getSections().size() ||
			!header.getSections().get(section - 1).isExecutable()) {
			return;
		}
		Address entry = CoffSectionHeader.getAddress(program.getLanguage(), symbol.getValue(),
			header.getSections().get(section - 1));
		MemoryBlock block = program.getMemory().getBlock(entry);
		// The loader's own symbol must still be there: the program may have been rebased.
		Symbol label = program.getSymbolTable().getGlobalSymbol(symbol.getName(), entry);
		if (!set.contains(entry) || label == null || block == null || !block.isExecute() ||
			!block.isInitialized() || entry.getOffset() % 4 != 0 ||
			program.getListing().getDefinedDataAt(entry) != null ||
			program.getFunctionManager().getFunctionContaining(entry) != null) {
			return;
		}
		try {
			program.getFunctionManager()
					.createFunction(symbol.getName(), entry, new AddressSet(entry), SourceType.IMPORTED);
		}
		catch (OverlappingFunctionException e) {
			// Another function already owns this code.
		}
	}
}
