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

import java.util.HashSet;
import java.util.Set;

import ghidra.app.cmd.analysis.SharedReturnAnalysisCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra's Shared Return Calls for C6000, with one change: a branch with several computed targets (a
 * switch's branch through a register) is no jump to one target.
 * <p>
 * Ghidra's own analyzer (12.2, SharedReturnAnalysisCmd) scans the jumps between functions, and for an
 * instruction with several flow references it keeps the first and leaves the loop, so a switch's branch
 * reads as an unconditional jump to one of its cases. A case past the next function then becomes a
 * function: the creation first cuts the case out of the switch's function, and where the new function
 * cannot be made either, the cut stays (CreateFunctionCmd does not restore the bodies on that path). This
 * scan skips a branch with more than one computed target and reads any other source as Ghidra does (its
 * first flow reference): a C6000 branch with one target also carries a fall-through reference to its delay
 * slots, so counting all flows would skip every tail-jump. The pspec turns Ghidra's analyzer off for C6000 (enableSharedReturnAnalysis), and this one takes its
 * place, with the same options, priority and trigger.
 * <p>
 * The scan below is adapted from Ghidra's SharedReturnAnalysisCmd (Apache License 2.0); the handling of
 * jumps to existing functions is Ghidra's own command, run without its scan.
 */
public class C6000SharedReturnAnalyzer extends AbstractAnalyzer {
	static final String NAME = "C6000 Shared Return Calls";
	private static final String OPTION_CONTIGUOUS = "Assume Contiguous Functions Only";
	private static final String OPTION_CONDITIONAL = "Allow Conditional Jumps";

	private boolean assumeContiguousFunctions = true;
	private boolean considerConditionalBranches = false;

	public C6000SharedReturnAnalyzer() {
		this(AnalyzerType.FUNCTION_ANALYZER);
	}

	/** As Ghidra's pair (SharedReturnAnalyzer, SharedReturnJumpAnalyzer): one name, a function and an instruction trigger. */
	protected C6000SharedReturnAnalyzer(AnalyzerType type) {
		super(NAME, "Converts branches to calls, followed by an immediate return, when the destination is a " +
			"function; a switch's branch through a register, with several targets, is not one", type);
		setDefaultEnablement(true);
		// Where Ghidra's Shared Return Calls runs (SharedReturnAnalyzer, SharedReturnJumpAnalyzer).
		setPriority(AnalysisPriority.CODE_ANALYSIS.before().before());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPTION_CONTIGUOUS, assumeContiguousFunctions, null,
			"Signals to assume all function bodies are contiguous and all jumps across other functions " +
				"should be treated as a call-return.");
		options.registerOption(OPTION_CONDITIONAL, considerConditionalBranches, null,
			"Signals to allow conditional jumps to be consider for shared return jumps to other functions.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		assumeContiguousFunctions = options.getBoolean(OPTION_CONTIGUOUS, assumeContiguousFunctions);
		considerConditionalBranches = options.getBoolean(OPTION_CONDITIONAL, considerConditionalBranches);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		// Jumps to the destination functions in the set: Ghidra's own handling, which asks for a single flow.
		new SharedReturnAnalysisCmd(set, false, considerConditionalBranches).applyTo(program, monitor);
		if (assumeContiguousFunctions) scanJumps(program, set, monitor);
		return true;
	}

	/** Ghidra's scan for jumps over another function (SharedReturnAnalysisCmd.applyTo), without a switch's branches. */
	private void scanJumps(Program program, AddressSetView set, TaskMonitor monitor) throws CancelledException {
		var symbolTable = program.getSymbolTable();
		// Program.COLD_ENTRY_MAP_NAME, by its value: the constant is Ghidra 12.2 and later, and 12.1.4 has no
		// cold-entry map, so there the lookup gives null and the cold test below is skipped.
		var coldMap = program.getAddressSetPropertyMap("ColdEntries");
		Set<Address> conditionalJumpTargets = new HashSet<>();
		Set<Address> onlyUnconditionalJumpTargets = new HashSet<>();
		AddressSet jumpScanSet = new AddressSet();
		SymbolIterator fnSymbols = symbolTable.getSymbols(set, SymbolType.FUNCTION, true);
		while (fnSymbols.hasNext()) {
			monitor.checkCancelled();
			Symbol s = fnSymbols.next();
			checkAboveFunction(s, jumpScanSet);
			checkBelowFunction(s, jumpScanSet);
		}
		Address functionAfterSrc = null;
		Address functionBeforeSrc = null;
		ReferenceManager refMgr = program.getReferenceManager();
		var refSrcIter = refMgr.getReferenceSourceIterator(jumpScanSet, true);
		while (refSrcIter.hasNext()) {
			monitor.checkCancelled();
			Address srcAddr = refSrcIter.next();
			// As Ghidra: the first flow reference. The one change: a branch with several computed targets (a
			// switch's branch through a register) is skipped, where Ghidra keeps the first of them. A branch
			// with one target and a fall-through reference (a C6000 branch's delay slots, or a call's return)
			// is read as before.
			RefType flow = null;
			Address destAddr = null;
			int computed = 0;
			for (Reference ref : refMgr.getReferencesFrom(srcAddr)) {
				RefType refType = ref.getReferenceType();
				if (!refType.isFlow()) continue;
				if (refType.isJump() && refType.isComputed()) computed++;
				if (flow != null) continue;
				flow = refType;
				destAddr = ref.getToAddress();
			}
			if (destAddr == null || flow == null || computed > 1 || !flow.isJump() || !flow.isUnConditional()) continue;
			if (srcAddr.getAddressSpace() != destAddr.getAddressSpace()) continue;
			if (coldMap != null && coldMap.contains(destAddr)) continue;
			if (!considerConditionalBranches) {
				if (conditionalJumpTargets.contains(destAddr)) continue;
				if (!onlyUnconditionalJumpTargets.contains(destAddr)) {
					boolean conditionalRef = false;
					for (var it = refMgr.getReferencesTo(destAddr); it.hasNext();) {
						RefType refType = it.next().getReferenceType();
						if (refType.isFlow() && refType.isConditional()) {
							conditionalRef = true;
							break;
						}
					}
					if (conditionalRef) {
						conditionalJumpTargets.add(destAddr);
						continue;
					}
					onlyUnconditionalJumpTargets.add(destAddr);
				}
			}
			if (functionAfterSrc != null && functionAfterSrc.getAddressSpace() != srcAddr.getAddressSpace()) functionAfterSrc = null;
			if (functionBeforeSrc != null && functionBeforeSrc.getAddressSpace() != srcAddr.getAddressSpace()) functionBeforeSrc = null;
			if (srcAddr.compareTo(destAddr) < 0) {
				if (functionAfterSrc == Address.NO_ADDRESS) continue;
				if (functionAfterSrc == null || functionAfterSrc.compareTo(srcAddr) <= 0) {
					Function nextFunction = getFunctionAfter(program, srcAddr);
					if (nextFunction == null) {
						functionAfterSrc = Address.NO_ADDRESS;
						continue;
					}
					functionAfterSrc = nextFunction.getEntryPoint();
				}
				if (destAddr.compareTo(functionAfterSrc) >= 0) createFunction(program, destAddr, monitor);
			}
			else {
				if (functionAfterSrc == null) {
					Function nextFunction = getFunctionAfter(program, srcAddr);
					functionAfterSrc = nextFunction != null ? nextFunction.getEntryPoint() : Address.NO_ADDRESS;
				}
				if (functionBeforeSrc == Address.NO_ADDRESS) {
					if (functionAfterSrc == Address.NO_ADDRESS) continue;
					if (srcAddr.compareTo(functionAfterSrc) < 0) continue;
					functionBeforeSrc = null;
					Function nextFunction = getFunctionAfter(program, srcAddr);
					functionAfterSrc = nextFunction != null ? nextFunction.getEntryPoint() : Address.NO_ADDRESS;
				}
				if (functionBeforeSrc == null || (functionAfterSrc != Address.NO_ADDRESS && srcAddr.compareTo(functionAfterSrc) >= 0)) {
					Function prevFunction = getFunctionBefore(program, srcAddr);
					if (prevFunction == null) {
						functionBeforeSrc = Address.NO_ADDRESS;
						continue;
					}
					functionBeforeSrc = prevFunction.getEntryPoint();
				}
				if (destAddr.compareTo(functionBeforeSrc) < 0) createFunction(program, destAddr, monitor);
			}
		}
	}

	private void createFunction(Program program, Address entry, TaskMonitor monitor) {
		if (program.getFunctionManager().getFunctionAt(entry) != null) {
			// Ghidra's handling of the jumps to an existing function.
			new SharedReturnAnalysisCmd(new AddressSet(entry), false, considerConditionalBranches).applyTo(program, monitor);
			return;
		}
		// There could be a fall-through into it, even later in analysis: no function.
		if (couldFallInto(program, entry)) return;
		AutoAnalysisManager.getAnalysisManager(program).createFunction(entry, false);
	}

	private static boolean couldFallInto(Program program, Address location) {
		Instruction instr = program.getListing().getInstructionAt(location);
		if (instr == null) return true;
		Address fallFrom = instr.getFallFrom();
		if (fallFrom != null) {
			Instruction fallInstr = program.getListing().getInstructionContaining(fallFrom);
			if (fallInstr != null && location.equals(fallInstr.getFallThrough())) return true;
		}
		// A single instruction that is terminal: a fall-through may come later.
		return instr.getFlowType() == RefType.TERMINATOR;
	}

	private static void checkAboveFunction(Symbol functionSymbol, AddressSet jumpScanSet) {
		Program program = functionSymbol.getProgram();
		Address fnAddr = functionSymbol.getAddress();
		Function prevFunction = getFunctionBefore(program, fnAddr);
		jumpScanSet.addRange(prevFunction != null ? prevFunction.getEntryPoint() : fnAddr.getAddressSpace().getMinAddress(), fnAddr);
	}

	private static void checkBelowFunction(Symbol functionSymbol, AddressSet jumpScanSet) {
		Function function = (Function) functionSymbol.getObject();
		AddressSetView body = function.getBody();
		if (body.getNumAddressRanges() > 1) jumpScanSet.add(body);
		Program program = functionSymbol.getProgram();
		Address fnAddr = functionSymbol.getAddress();
		Function nextFunction = getFunctionAfter(program, fnAddr);
		jumpScanSet.addRange(fnAddr, nextFunction != null ? nextFunction.getEntryPoint().subtract(1) : fnAddr.getAddressSpace().getMaxAddress());
		if (body.getNumAddressRanges() <= 1) jumpScanSet.delete(body);
	}

	private static Function getFunctionBefore(Program program, Address addr) {
		AddressSpace space = addr.getAddressSpace();
		if (addr.equals(space.getMinAddress())) return null;
		try {
			FunctionIterator it = program.getListing().getFunctions(new AddressSet(space.getMinAddress(), addr.subtractNoWrap(1)), false);
			return it.hasNext() ? it.next() : null;
		}
		catch (AddressOverflowException e) {
			return null;
		}
	}

	private static Function getFunctionAfter(Program program, Address addr) {
		AddressSpace space = addr.getAddressSpace();
		if (addr.equals(space.getMaxAddress())) return null;
		try {
			FunctionIterator it = program.getListing().getFunctions(new AddressSet(addr.addNoWrap(1), space.getMaxAddress()), true);
			return it.hasNext() ? it.next() : null;
		}
		catch (AddressOverflowException e) {
			return null;
		}
	}
}
