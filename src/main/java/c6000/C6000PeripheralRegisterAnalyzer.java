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
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.AddressLabelInfo;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the volatile, named registers of a processor variant (the DM642 peripherals, for
 * one) as data of their own width.
 * <p>
 * A language's default symbols only label an address. The decompiler names a memory location
 * after its symbol when the listing has data there, so without this a store to a register
 * shows as {@code Ram01800000 = ...} instead of {@code EMIFA_GBLCTL = ...} unless some other
 * analysis happened to create a reference to it. Registers the user has already typed are left
 * as they are.
 */
public class C6000PeripheralRegisterAnalyzer extends AbstractAnalyzer {
	public C6000PeripheralRegisterAnalyzer() {
		super("C6000 Peripheral Registers",
			"Defines the named peripheral registers of the processor variant as data so that the listing and the decompiler show them by name",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		// Ahead of everything that reads or writes through these addresses
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getLanguage().getDefaultSymbols()
				.stream().anyMatch(C6000PeripheralRegisterAnalyzer::isRegister);
	}

	/** The registers live in uninitialized blocks, so the address set Ghidra passes in is not used. */
	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		int defined = 0;
		for (AddressLabelInfo info : program.getLanguage().getDefaultSymbols()) {
			monitor.checkCancelled();
			if (!isRegister(info)) continue;
			Address at = info.getAddress();
			DataType type = typeOfWidth(info.getByteSize());
			if (type == null || !program.getMemory().contains(at) ||
				program.getListing().getDefinedDataAt(at) != null) continue;
			try {
				DataUtilities.createData(program, at, type, type.getLength(),
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				defined++;
			}
			catch (Exception e) {
				// Something typed it, or code is there: the user's or an earlier analysis's call
				log.appendMsg(getName(), "left " + info.getLabel() + " at " + at + " as it is: " +
					e.getMessage());
			}
		}
		if (defined > 0) Msg.info(this, getName() + "> defined " + defined + " register(s)");
		return defined > 0;
	}

	private static boolean isRegister(AddressLabelInfo info) {
		return Boolean.TRUE.equals(info.isVolatile()) && typeOfWidth(info.getByteSize()) != null;
	}

	private static DataType typeOfWidth(int bytes) {
		return switch (bytes) {
			case 1 -> ByteDataType.dataType;
			case 2 -> WordDataType.dataType;
			case 4 -> DWordDataType.dataType;
			case 8 -> QWordDataType.dataType;
			default -> null;
		};
	}
}
