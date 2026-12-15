// SPDX-License-Identifier: Apache-2.0
package c6000;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Takes back a pointer Ghidra's Data Reference analysis makes in code into a device map's register
 * block, where no register is. Data Reference takes the address of code it cannot decode yet for a
 * pointer where the word there, read as an address, is in memory. With {@link
 * C6000DeviceMapAnalyzer}'s blocks in place an instruction word can read as an address in one: MVK
 * 40h,A3 is 0180 2028h, in the megamodule. A register's address is a register's name; a value at no
 * register in a register block is no pointer the code is shown to keep, and in executable memory it
 * is more likely the code's first word. Such a pointer goes, so C6000 Code Pointers, which runs
 * after this, can make the code there a function as it does without the block.
 *
 * Only a pointer analysis made (its own name and its reference DEFAULT), in an executable block,
 * into a register block the device map made (the megamodule, or a peripheral's, volatile), at an
 * address no register name labels. A pointer to a named register stays, and so does one into the
 * device map's memories, where any address may hold a variable.
 */
public final class C6000DeviceMapPointerAnalyzer extends AbstractAnalyzer {
	static final String NAME = "C6000 Device Map Pointers";

	public C6000DeviceMapPointerAnalyzer() {
		super(NAME, "Removes pointers in code into a device map's register blocks where no register is",
			AnalyzerType.DATA_ANALYZER);
		setDefaultEnablement(true);
		// After Data Reference makes the pointer, before C6000 Code Pointers looks at the code there.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var listing = program.getListing();
		int removed = 0;
		for (Data data : listing.getDefinedData(set, true)) {
			monitor.checkCancelled();
			if (!spurious(program, data)) continue;
			listing.clearCodeUnits(data.getMinAddress(), data.getMaxAddress(), false);
			removed++;
		}
		if (removed > 0) log.appendMsg(getName(), removed + " pointer(s) into register blocks at no register removed");
		return true;
	}

	/** A pointer as the class comment describes. */
	static boolean spurious(Program program, Data data) {
		if (!data.isPointer() || !(data.getValue() instanceof Address value)) return false;
		MemoryBlock here = program.getMemory().getBlock(data.getMinAddress());
		if (here == null || !here.isExecute()) return false;
		// Made by analysis: the default name and a reference no one gave.
		Symbol own = program.getSymbolTable().getPrimarySymbol(data.getMinAddress());
		if (own != null && own.getSource() != SourceType.DEFAULT) return false;
		for (var ref : data.getReferencesFrom())
			if (ref.getSource() != SourceType.DEFAULT) return false;
		if (!registerBlock(program, value)) return false;
		Symbol at = program.getSymbolTable().getPrimarySymbol(value);
		return at == null || at.getSource() == SourceType.DEFAULT;
	}

	/** In the megamodule, or a peripheral's register block, as the device map made it. */
	private static boolean registerBlock(Program program, Address value) {
		MemoryBlock block = program.getMemory().getBlock(value);
		if (block == null || !block.isVolatile() || block.isInitialized()) return false;
		long v = value.getOffset();
		if (block.getName().equals(C6000DeviceMapAnalyzer.BLOCK))
			return v >= C6000DeviceMapAnalyzer.START && v < C6000DeviceMapAnalyzer.START + C6000DeviceMapAnalyzer.SIZE;
		for (C6000DeviceMaps.Block b : C6000DeviceMaps.BLOCKS)
			if (b.kind() == C6000DeviceMaps.Kind.REG && b.name().equals(block.getName()) && v >= b.start() && v <= b.end()) return true;
		return false;
	}
}
