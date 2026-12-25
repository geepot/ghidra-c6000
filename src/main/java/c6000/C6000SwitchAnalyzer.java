// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.DecompilerSwitchAnalysisCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.SimpleBlockModel;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.util.ContextEvaluatorAdapter;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.Msg;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra's Decompiler Switch Analysis, with the same result every time.
 * <p>
 * Ghidra's decompiles the functions with an unresolved computed jump on several threads, and each thread puts its result
 * (references, labels, disassembled cases, the function's body) into the program as soon as it has it. So a function is
 * decompiled before or after another one's cases are there, and two threads may disassemble at once, where one then leaves
 * out a case (DecompilerSwitchAnalysisCmd catches the ContextChangeException). What follows from it differs from run to
 * run, up to code that is never decoded.
 * <p>
 * Here the two are apart: every function is decompiled, on as many threads as Max Threads allows, while nothing changes
 * the program; then the results go in on one thread, in address order, by Ghidra's own DecompilerSwitchAnalysisCmd. The
 * locations are chosen as Ghidra chooses them. The processor specification leaves Ghidra's analyzer off for these
 * languages, in favour of this one (Analyzers.Decompiler Switch Analysis).
 * <p>
 * The choice of locations (added, locations, oneTarget) is adapted from Ghidra's DecompilerSwitchAnalyzer (Apache License 2.0).
 */
public class C6000SwitchAnalyzer extends AbstractAnalyzer {
	private static final String NAME = "C6000 Switch Analysis";
	private static final String TIMEOUT = "Analysis Decompiler Timeout (sec)";
	/** A function that takes too long among others is decompiled again alone, with this many times the limit. */
	private static final int ALONE = 5;

	private int timeout = 60;

	public C6000SwitchAnalyzer() {
		super(NAME, "Finds the cases of switches with the decompiler, as Decompiler Switch Analysis does, but puts them in in one " +
			"order, so that the result does not depend on the number of threads or the load of the machine. It takes that analyzer's place.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		// Ghidra's.
		setPriority(AnalysisPriority.CODE_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public void registerOptions(ghidra.framework.options.Options options, Program program) {
		options.registerOption(TIMEOUT, timeout, null, "Set timeout in seconds for analyzer decompiler calls.");
	}

	@Override
	public void optionsChanged(ghidra.framework.options.Options options, Program program) {
		timeout = options.getInt(TIMEOUT, timeout);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) throws CancelledException {
		Map<Address, Function> defined = new TreeMap<>(), undefined = new TreeMap<>();
		boolean endsInThunk = false;
		for (Address at : locations(program, set, monitor)) {
			Function function = program.getFunctionManager().getFunctionContaining(at);
			if (oneTarget(program, at, monitor)) {
				// No switch. Its function may turn out a thunk, one that does not return as well.
				if (function == null) continue;
				CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
				endsInThunk |= function.isThunk() && function.hasNoReturn();
				continue;
			}
			if (function == null) function = UndefinedFunction.findFunctionUsingSimpleBlockModel(program, at, monitor);
			if (function == null) continue;
			if (function.isThunk()) endsInThunk |= function.hasNoReturn();
			else (function instanceof UndefinedFunction ? undefined : defined).putIfAbsent(function.getEntryPoint(), function);
		}
		if (endsInThunk) {
			// The code behind calls of it is to be put right before anything is decompiled; the thunks themselves are left out then.
			AddressSet rest = new AddressSet();
			for (Function function : defined.values()) rest.add(function.getBody());
			for (Function function : undefined.values()) rest.add(function.getBody());
			if (rest.isEmpty()) return true;
			var again = new C6000SwitchAnalyzer();
			again.timeout = timeout;
			AutoAnalysisManager.getAnalysisManager(program).scheduleOneTimeAnalysis(again, rest);
			return true;
		}
		recover(program, defined, monitor);
		recover(program, undefined, monitor);
		return true;
	}

	/** The computed jumps in {@code set} that nothing has given a target yet. */
	private static List<Address> locations(Program program, AddressSetView set, TaskMonitor monitor) throws CancelledException {
		List<Address> found = new ArrayList<>();
		for (Instruction instruction : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			var flow = instruction.getFlowType();
			if (!flow.isJump() || !flow.isComputed()) continue;
			boolean resolved = false;
			for (Reference reference : instruction.getReferencesFrom()) resolved |= reference.getReferenceType().isComputed();
			if (!resolved) found.add(instruction.getMinAddress());
		}
		return found;
	}

	/** Whether the jump's basic block alone gives its one target, as Ghidra's analyzer asks before it decompiles: then it is no switch. */
	private static boolean oneTarget(Program program, Address at, TaskMonitor monitor) throws CancelledException {
		var block = new SimpleBlockModel(program).getFirstCodeBlockContaining(at, monitor);
		if (block == null) return false;
		int[] targets = new int[1];
		new SymbolicPropogator(program, false).flowConstants(block.getFirstStartAddress(), block, new ContextEvaluatorAdapter() {
			@Override
			public boolean evaluateReference(VarnodeContext context, Instruction instruction, int pcodeop, Address address, int size,
					DataType type, RefType refType) {
				if (refType.isComputed() && refType.isFlow() && program.getMemory().contains(address)) targets[0]++;
				return false;
			}

			@Override
			public boolean evaluateContextBefore(VarnodeContext context, Instruction instruction) {
				for (PcodeOp op : instruction.getPcode()) if (op.getOpcode() == PcodeOp.CBRANCH) return true;
				return false;
			}

			@Override
			public boolean followFalseConditionalBranches() {
				return false;
			}
		}, false, monitor);
		return targets[0] == 1;
	}

	/** Decompiles {@code functions}, all of them on the program as it is, and then puts their switches in, in address order. */
	private void recover(Program program, Map<Address, Function> functions, TaskMonitor monitor) throws CancelledException {
		if (functions.isEmpty()) return;
		var configurer = new SwitchAnalysisDecompileConfigurer(program);
		Map<Address, DecompileResults> results = new TreeMap<>();
		var callback = new DecompilerCallback<DecompileResults>(program, configurer) {
			@Override
			public DecompileResults process(DecompileResults result, TaskMonitor m) {
				return result;
			}
		};
		callback.setTimeout(timeout);
		try {
			for (DecompileResults result : ParallelDecompiler.decompileFunctions(callback, functions.values(), monitor))
				if (result != null) results.put(result.getFunction().getEntryPoint(), result);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			monitor.checkCancelled();
			Msg.error(this, NAME + "> the decompiler failed", e);
		}
		finally {
			callback.dispose();
		}
		monitor.checkCancelled();
		alone(program, functions, results, configurer, monitor);
		for (DecompileResults result : results.values()) {
			monitor.checkCancelled();
			new DecompilerSwitchAnalysisCmd(result).applyTo(program, monitor);
		}
	}

	/**
	 * Decompiles what did not come in time, or not at all, again, one at a time: whether a function is done within the limit
	 * depends on what else the machine does, and must not decide its switches without a word.
	 */
	private void alone(Program program, Map<Address, Function> functions, Map<Address, DecompileResults> results,
			SwitchAnalysisDecompileConfigurer configurer, TaskMonitor monitor) throws CancelledException {
		List<Function> late = new ArrayList<>();
		for (var entry : functions.entrySet()) {
			DecompileResults result = results.get(entry.getKey());
			if (result == null || result.isTimedOut()) late.add(entry.getValue());
		}
		if (late.isEmpty()) return;
		var decompiler = new DecompInterface();
		try {
			configurer.configure(decompiler);
			decompiler.openProgram(program);
			for (Function function : late) {
				monitor.checkCancelled();
				var result = decompiler.decompileFunction(function, timeout * ALONE, monitor);
				monitor.checkCancelled();
				if (result != null && !result.isTimedOut()) results.put(function.getEntryPoint(), result);
				else Msg.warn(this, NAME + "> " + function.getEntryPoint() + " is not decompiled within " + timeout * ALONE +
					" s, so its switches are not looked for. On a faster or less busy machine they may be; raise \"" + TIMEOUT + "\"");
			}
		}
		finally {
			decompiler.dispose();
		}
	}
}
