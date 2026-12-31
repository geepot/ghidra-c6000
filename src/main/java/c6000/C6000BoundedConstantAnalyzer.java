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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

import generic.concurrent.ConcurrentQ;
import generic.concurrent.ConcurrentQBuilder;
import generic.concurrent.GThreadPool;
import generic.concurrent.QCallback;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Limit each symbolic-propagation walk while retaining Ghidra's reference recovery, and give the same
 * result with any number of threads.
 * <p>
 * The generic analyzer can clone a rapidly growing saved-flow state across C6000 firmware loops and
 * exhaust even a large Java heap: each walk is bounded to {@link #MAX_WINDOW_BYTES}.
 * <p>
 * Ghidra runs the walks from the function starts on several threads (Max Threads), and what one walk
 * finds can depend on another's timing: two walks over shared code (function bodies that overlap) read
 * and add the references of the same instructions; a start another walk has already reached is skipped;
 * and each walk creates data at the addresses it references and disassembles the flows it finds, where the
 * first to get there decides the data's size. So the same program gave a few different operand references
 * from run to run. Here:
 * <ul>
 * <li>Walks whose windows (the function body, bounded as below) share an address never run at the same
 * time: they go to successive batches, in address order. Walks in one batch touch disjoint code.</li>
 * <li>A start reached by a walk of an earlier batch is skipped, as Ghidra skips one already analyzed.</li>
 * <li>A walk decides each reference as Ghidra's evaluator does, but the data it would create at a
 * referenced address, and the disassembly at a flow target, are recorded and done after its batch, in
 * address order of the walks.</li>
 * <li>A reference to an address outside memory, which Ghidra makes only where some reference already
 * goes there, counts only those that went there when the batch began. A walk that left one out for that
 * reason walks again after the batch once a reference goes there, as a walk after the others would have
 * kept it; such retries run as batches too, until none is left.</li>
 * </ul>
 * Batches run one after the other; each batch's walks run on as many threads as Max Threads allows.
 * <p>
 * Min absolute reference defaults to the distance from the ends of the address space to the nearest memory
 * block (at least Ghidra's 4). The walk follows each unknown predicate on its own, so one of its paths can run
 * an MVK and skip the MVKH that completes it (SPRUFE8B MVK, MVKH): the low half alone is below 0x10000 or at
 * 0xffff8000 and up. Where no block lies that close to an end, such a target is never memory and is refused.
 */
public class C6000BoundedConstantAnalyzer extends ConstantPropagationAnalyzer {
	private static final long MAX_WINDOW_BYTES = 512;

	/** Per walk start: the evaluator calls whose side effects wait for the end of its batch. */
	private final Map<Address, List<Deferred>> deferred = new ConcurrentHashMap<>();
	/** While the batches run; any other walk (the single-threaded rest, another caller) applies its own at once. */
	private volatile boolean batching;
	/** The addresses outside memory that had references when the running batch began. */
	private volatile Set<Address> referencedOutside = Set.of();
	/** Per walk start: the addresses outside memory whose reference it left out for want of one there. */
	private final Map<Address, Set<Address>> dropped = new ConcurrentHashMap<>();
	/** Rounds of walks taken again after a batch: each needs a reference that the round before made. */
	private static final int MAX_RETRY_ROUNDS = 8;

	/** An evaluateReference call whose data creation or disassembly is done later. */
	private record Deferred(Instruction instruction, int pcodeop, Address target, int size, DataType type, RefType refType) {}

	public C6000BoundedConstantAnalyzer() {
		super("C6000");
	}

	/** Min absolute reference was set in the options: it stands. Otherwise each run takes it from the memory then. */
	private boolean minAbsoluteByHand;

	@Override
	public void registerOptions(Options options, Program program) {
		// The default shown; options are registered before the loader makes the blocks, so added() takes it again.
		minStoreLoadRefAddress = minAbsoluteReference(program);
		super.registerOptions(options, program);
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		super.optionsChanged(options, program);
		minAbsoluteByHand = !options.isDefaultValue(MIN_KNOWN_REFADDRESS_OPTION_NAME);
	}

	/** The distance from the default space's ends to its nearest memory block, at least Ghidra's default 4. */
	static long minAbsoluteReference(Program program) {
		var space = program.getAddressFactory().getDefaultAddressSpace();
		long low = -1, high = -1;
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.getStart().getAddressSpace().equals(space)) continue;
			long start = block.getStart().getAddressableWordOffset(), end = block.getEnd().getAddressableWordOffset();
			if (low < 0 || Long.compareUnsigned(start, low) < 0) low = start;
			if (high < 0 || Long.compareUnsigned(end, high) > 0) high = end;
		}
		if (low < 0) return MIN_KNOWN_REFADDRESS_OPTION_DEFAULT_VALUE;
		long top = space.getMaxAddress().getAddressableWordOffset() - high;
		return Math.max(MIN_KNOWN_REFADDRESS_OPTION_DEFAULT_VALUE, Math.min(low, top));
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		if (!minAbsoluteByHand) minStoreLoadRefAddress = minAbsoluteReference(program);
		AddressSet unanalyzed = new AddressSet(set);
		removeUninitializedBlocks(program, unanalyzed);
		try {
			Set<Address> found = new HashSet<>();
			findLocationsRemoveFunctionBodies(program, unanalyzed, found, monitor);
			if (!found.isEmpty()) {
				monitor.initialize(found.size());
				monitor.setMessage(getName());
				batching = true;
				try {
					unanalyzed.delete(runBatches(program, new TreeSet<>(found), monitor));
				}
				finally {
					batching = false;
					deferred.clear();
					dropped.clear();
				}
			}
			// The rest single threaded, as Ghidra does.
			if (!unanalyzed.isEmpty()) analyzeSet(program, unanalyzed, monitor);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			Msg.error(this, "caught exception", e);
		}
		return true;
	}

	/** The addresses a walk from {@code start} may visit: its function's body from its entry, bounded. */
	private static AddressSetView window(Program program, Address start) {
		Address flowStart = start;
		AddressSetView flowSet = null;
		Function f = program.getFunctionManager().getFunctionContaining(start);
		if (f != null) {
			flowStart = f.getEntryPoint();
			if (f.getBody().getNumAddresses() > 1) flowSet = f.getBody();
		}
		if (flowSet == null) return new AddressSet();
		Address end = flowStart.getNewAddress(Math.min(flowStart.getAddressSpace().getMaxAddress().getOffset(),
			flowStart.getOffset() + MAX_WINDOW_BYTES - 1));
		return new AddressSet(flowStart, end).intersect(flowSet);
	}

	/** Runs the walks in batches of disjoint windows, in address order, and returns what they visited. */
	private AddressSetView runBatches(Program program, TreeSet<Address> starts, TaskMonitor monitor) throws Exception {
		// A walk goes to the batch after the last one holding an earlier walk it shares an address with.
		List<Address> order = new ArrayList<>(starts);
		List<AddressSetView> windows = new ArrayList<>();
		for (Address start : order) windows.add(window(program, start));
		TreeMap<Integer, List<Address>> batches = new TreeMap<>();
		List<AddressSet> batchArea = new ArrayList<>();
		for (int i = 0; i < order.size(); i++) {
			monitor.checkCancelled();
			int batch = 0;
			for (int b = batchArea.size() - 1; b >= 0; b--)
				if (batchArea.get(b).intersects(windows.get(i))) { batch = b + 1; break; }
			if (batch == batchArea.size()) batchArea.add(new AddressSet());
			batchArea.get(batch).add(windows.get(i));
			batches.computeIfAbsent(batch, k -> new ArrayList<>()).add(order.get(i));
		}
		AddressSet analyzed = new AddressSet();
		GThreadPool pool = AutoAnalysisManager.getSharedAnalsysThreadPool();
		int threads = maxThreadCount > pool.getMaxThreadCount() || maxThreadCount < 1 ? 1 : maxThreadCount;
		for (List<Address> batch : batches.values()) {
			monitor.checkCancelled();
			referencedOutside = referencedOutside(program);
			List<Address> run = new ArrayList<>();
			for (Address start : batch) {
				if (analyzed.contains(start)) monitor.incrementProgress(1);
				else run.add(start);
			}
			Map<Address, AddressSetView> results = new ConcurrentHashMap<>();
			QCallback<Address, AddressSetView> callback = (start, m) -> {
				try {
					AddressSetView result = analyzeLocation(program, start, null, m);
					results.put(start, result);
					m.incrementProgress(1);
					return result;
				}
				catch (CancelledException e) {
					return null;
				}
			};
			// Ghidra walks one after another, and a walk takes a reference outside memory where an earlier walk
			// made one. Here a walk sees only the batch's start, so a walk that left out such a reference
			// walks again once the batch has made one there: chosen from the state after the batch, never
			// from the order the threads ran in. Its windows stay disjoint, so a retry round is a batch too.
			for (int round = 0; !run.isEmpty(); round++) {
				ConcurrentQ<Address, AddressSetView> queue = new ConcurrentQBuilder<Address, AddressSetView>()
					.setThreadPool(pool).setMaxInProgress(threads).setMonitor(monitor).build(callback);
				queue.add(run);
				queue.waitUntilDone();
				for (Address start : run) {
					AddressSetView result = results.get(start);
					if (result != null) analyzed.add(result);
					// The data and disassembly the walk asked for, in address order of the walks.
					apply(deferred.remove(start), monitor);
				}
				referencedOutside = referencedOutside(program);
				List<Address> again = new ArrayList<>();
				for (Address start : run) {
					Set<Address> left = dropped.remove(start);
					if (left == null || round >= MAX_RETRY_ROUNDS) continue;
					for (Address target : left) if (referencedOutside.contains(target)) { again.add(start); break; }
				}
				run = again;
			}
		}
		dropped.clear();
		return analyzed;
	}

	/** Every address outside the program's memory that a reference goes to, now. */
	private static Set<Address> referencedOutside(Program program) {
		Set<Address> out = new HashSet<>();
		var memory = program.getMemory();
		for (var space : program.getAddressFactory().getAddressSpaces()) {
			if (!space.isLoadedMemorySpace()) continue;
			AddressSet outside = new AddressSet(space.getMinAddress(), space.getMaxAddress()).subtract(memory);
			for (var it = program.getReferenceManager().getReferenceDestinationIterator(outside, true); it.hasNext();) out.add(it.next());
		}
		return out;
	}

	@Override
	public AddressSetView analyzeLocation(Program program, Address start, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		monitor.checkCancelled();
		if (program.getListing().getInstructionAt(start) == null) return new AddressSet();
		Address flowStart = start;
		AddressSetView flowSet = set;
		Function f = program.getFunctionManager().getFunctionContaining(start);
		if (f != null) {
			if (f.getBody().getNumAddresses() > 1) flowSet = f.getBody();
			flowStart = f.getEntryPoint();
		}
		// As Ghidra's analyzeLocation, with a propagator that, while the batches run, takes a reference to
		// an address outside memory only where one went there when the batch began: Ghidra's takes it
		// where any reference already goes there (SymbolicPropogator.makeReference), which another walk of
		// the same batch may just have made.
		List<ghidra.program.model.address.AddressSpace> loadedSpaces = new ArrayList<>();
		for (var space : program.getAddressFactory().getAddressSpaces()) if (space.isLoadedMemorySpace()) loadedSpaces.add(space);
		SymbolicPropogator propagator = new SymbolicPropogator(program, false) {
			@Override
			public Address makeReference(VarnodeContext context, Instruction instruction, int opIndex, long knownSpaceID,
					long wordOffset, int size, DataType dataType, RefType refType, int pcodeop, boolean knownReference,
					boolean preExisting, TaskMonitor m) {
				if (batching) {
					try {
						if (knownSpaceID != -1 && !knownReference && !refType.isFlow()) {
							var space = program.getAddressFactory().getAddressSpace((int) knownSpaceID);
							if (space != null && space.isLoadedMemorySpace()) {
								Address target = instruction.getMinAddress().getAddressSpace().getOverlayAddress(space.getAddress(wordOffset, true));
								if (!program.getMemory().contains(target) && !referencedOutside.contains(target)) return drop(start, target);
							}
						}
						// A speculative reference (its space unknown) to an address outside memory: with one
						// loaded space Ghidra takes that space (getReferenceSpaceID), and then keeps the reference
						// only where a reference already goes (makeReference): the snapshot's question. Not the
						// primary symbol: an address any reference goes to has a dynamic one, which another walk
						// of the batch may just have made, and a symbol alone never kept such a reference.
						if (knownSpaceID == -1 && loadedSpaces.size() == 1) {
							Address target = loadedSpaces.get(0).getAddress(wordOffset, true);
							if (!program.getMemory().contains(target) && !referencedOutside.contains(target)) return drop(start, target);
						}
					}
					catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
						// as Ghidra
					}
				}
				return super.makeReference(context, instruction, opIndex, knownSpaceID, wordOffset, size, dataType, refType,
					pcodeop, knownReference, preExisting, m);
			}
		};
		propagator.setParamRefCheck(checkParamRefsOption);
		propagator.setParamPointerRefCheck(checkPointerParamRefsOption);
		propagator.setReturnRefCheck(checkParamRefsOption);
		propagator.setStoredRefCheck(checkStoredRefsOption);
		return flowConstants(program, flowStart, flowSet, propagator, monitor);
	}

	/** Leaves a reference to {@code target} out of the walk from {@code start}, and notes it for a retry after the batch. */
	private Address drop(Address start, Address target) {
		dropped.computeIfAbsent(start, k -> ConcurrentHashMap.newKeySet()).add(target);
		return null;
	}

	/** Does the recorded calls' data creation and disassembly, with Ghidra's own evaluator. */
	private void apply(List<Deferred> calls, TaskMonitor monitor) {
		if (calls == null) return;
		ConstantPropagationContextEvaluator ghidra = evaluator(monitor);
		for (Deferred d : calls)
			ghidra.evaluateReference(null, d.instruction(), d.pcodeop(), d.target(), d.size(), d.type(), d.refType());
	}

	private ConstantPropagationContextEvaluator evaluator(TaskMonitor monitor) {
		return new ConstantPropagationContextEvaluator(monitor)
			.setTrustWritableMemory(trustWriteMemOption)
			.setMinSpeculativeOffset(minSpeculativeRefAddress)
			.setMaxSpeculativeOffset(maxSpeculativeRefAddress)
			.setMinStoreLoadOffset(minStoreLoadRefAddress)
			.setCreateComplexDataFromPointers(createComplexDataFromPointers);
	}

	@Override
	public AddressSetView flowConstants(Program program, Address start, AddressSetView flowSet,
			SymbolicPropogator propagator, TaskMonitor monitor) throws CancelledException {
		long end = Math.min(start.getAddressSpace().getMaxAddress().getOffset(),
			start.getOffset() + MAX_WINDOW_BYTES - 1);
		// A start in no function has no flow set: as before, its walk is restricted to nothing.
		AddressSet bounded = new AddressSet(flowSet).intersectRange(start, start.getNewAddress(end));
		C6000CallAnalyzer.Walker walker = new C6000CallAnalyzer.Walker(program);
		List<Deferred> later = batching ? deferred.computeIfAbsent(start, k -> new ArrayList<>()) : new ArrayList<>();
		long minStoreLoad = minStoreLoadRefAddress;
		ConstantPropagationContextEvaluator evaluator =
			new ConstantPropagationContextEvaluator(monitor) {
				@Override
				public Address evaluateConstant(VarnodeContext context, Instruction instruction,
						int pcodeop, Address constant, int size, DataType type, RefType referenceType) {
					// Ghidra tries the offset of an access from an unknown register as an address. An
					// offset from DP (B14, SPRUFE8B 3.9.3) is not one, even where code is loaded there.
					if ((referenceType.isRead() || referenceType.isWrite()) &&
						dpOffset(context, instruction, constant.getOffset())) return null;
					return super.evaluateConstant(context, instruction, pcodeop, constant, size, type, referenceType);
				}

				@Override
				public boolean evaluateReference(VarnodeContext context, Instruction instruction,
						int pcodeop, Address target, int size, DataType type, RefType referenceType) {
					// Where the look-back proves what the branch's register holds at E1, only that address
					// is its target: a write in its own execute packet, or one a known predicate skips,
					// has not happened yet (SPRUFE8B 3.5, Table 4-11). Register branches ignore low
					// target bits by the target's fetch-packet form, so only a word-aligned value is exact.
					// A latched branch transfers behind another instruction: only the target that branch
					// provably read as it issued is one, never a value its register holds in between.
					if (referenceType.isComputed() && referenceType.isFlow() && C6000PacketStagingAnalyzer.landing(instruction)) {
						var proven = walker.landingTargets(instruction);
						if (proven == null || !proven.contains(target.getOffset()) || (target.getOffset() & 3) != 0) return false;
						return accept(instruction, pcodeop, target, size, type, referenceType);
					}
					Long exact = referenceType.isComputed() && referenceType.isFlow()
						? walker.issueTarget(instruction) : null;
					if (exact != null && (exact & 3) != 0) exact = null;
					if (exact != null && target.getOffset() != exact) return false;
					// A register call's target is the call analyzer's E1 proof, which adds its reference.
					if (exact == null && referenceType.isComputed() && referenceType.isCall() &&
						instruction.getRegister(0) != null) return false;
					return accept(instruction, pcodeop, target, size, type, referenceType);
				}

				/**
				 * Ghidra's ConstantPropagationContextEvaluator.evaluateReference (12.2) decision, without its
				 * side effects: the data it creates at a referenced address and the disassembly at a flow
				 * target are recorded for the end of the batch.
				 */
				private boolean accept(Instruction instruction, int pcodeop, Address target, int size, DataType type, RefType referenceType) {
					if (referenceType.isCall() && !referenceType.isComputed() && pcodeop == PcodeOp.UNIMPLEMENTED) return true;
					var space = target.getAddressSpace();
					if (space.isExternalSpace()) return true;
					long maxOffset = space.getMaxAddress().getAddressableWordOffset();
					long offset = target.getAddressableWordOffset();
					if (pcodeop != PcodeOp.COPY && ((offset >= 0 && offset < minStoreLoad) || (Math.abs(maxOffset - offset) < minStoreLoad))) {
						if (target.isConstantAddress()) return false;
						if (instruction.getPcode().length > 1) return false;
					}
					if (referenceType.isData() || referenceType.isFlow()) later.add(new Deferred(instruction, pcodeop, target, size, type, referenceType));
					return true;
				}
			};
		evaluator.setTrustWritableMemory(trustWriteMemOption)
			.setMinSpeculativeOffset(minSpeculativeRefAddress)
			.setMaxSpeculativeOffset(maxSpeculativeRefAddress)
			.setMinStoreLoadOffset(minStoreLoadRefAddress)
			.setCreateComplexDataFromPointers(createComplexDataFromPointers);
		AddressSetView visited = propagator.flowConstants(start, bounded, evaluator, true, monitor);
		if (!batching) apply(later, monitor);
		return visited;
	}

	/** True when {@code instruction}, or its delay slots, access memory {@code offset} bytes from a DP whose value is unknown. */
	private static boolean dpOffset(VarnodeContext context, Instruction instruction, long offset) {
		for (PcodeOp op : instruction.getPcode(true)) {
			if (op.getOpcode() != PcodeOp.LOAD && op.getOpcode() != PcodeOp.STORE) continue;
			Varnode at = context.getValue(op.getInput(1), true, null);
			if (at != null && at.getOffset() == offset && context.isSymbolicSpace(at.getSpace()) &&
				at.getAddress().getAddressSpace().getName().equals("B14")) return true;
		}
		return false;
	}
}
