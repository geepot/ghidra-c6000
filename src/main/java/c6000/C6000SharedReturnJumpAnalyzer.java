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

import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * The instruction trigger of {@link C6000SharedReturnAnalyzer}, as Ghidra's SharedReturnJumpAnalyzer is of
 * its SharedReturnAnalyzer (12.2; same name, so the options show once): when code is added, the functions
 * its jumps go to are looked at again. The pspec's enableSharedReturnAnalysis turns both of Ghidra's off.
 * Adapted from Ghidra's SharedReturnJumpAnalyzer (Apache License 2.0).
 */
public final class C6000SharedReturnJumpAnalyzer extends C6000SharedReturnAnalyzer {
	public C6000SharedReturnJumpAnalyzer() {
		super(AnalyzerType.INSTRUCTION_ANALYZER);
		setSupportsOneTimeAnalysis(false);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var refs = program.getReferenceManager();
		var functions = program.getFunctionManager();
		AddressSet sharedReturnSet = new AddressSet();
		for (var it = refs.getReferenceSourceIterator(set, true); it.hasNext();) {
			monitor.checkCancelled();
			Address addr = it.next();
			Instruction instr = program.getListing().getInstructionAt(addr);
			if (instr == null || !instr.getFlowType().isJump()) continue;
			for (Reference ref : refs.getFlowReferencesFrom(addr))
				if (ref.getReferenceType().isJump() && functions.getFunctionAt(ref.getToAddress()) != null)
					sharedReturnSet.add(ref.getToAddress());
		}
		return super.added(program, sharedReturnSet, monitor, log);
	}
}
