// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/switch-order.py image: the same analysis gives the same program with 1, 2 and 16 decompiler threads.
// The switches of f (1000) and g share a case. f is long, so with threads of its own g is decompiled first; the shared
// case must be labelled by f's switch, at the lower address and put in first, every time. For each count the program is
// analyzed again from its bytes, and its instructions with their context and flows, function bodies and signatures,
// references, labels and bookmarks are compared. Run as preScript with "prepare", then as postScript.

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import generic.concurrent.GThreadPool;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;

public class C6000SwitchOrderTest extends GhidraScript {
	private static final long F = 0x1000L, G = 0x27bcL, SHARED = 0x27f8L;

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			entries(currentProgram);
			return;
		}
		var pool = GThreadPool.getSharedThreadPool("Parallel Decompiler");
		int before = pool.getMaxThreadCount();
		StringBuilder bad = new StringBuilder();
		List<String> first = null;
		try {
			for (int threads : new int[] { 1, 2, 16, 16, 1 }) {
				pool.setMaxThreadCount(threads);
				List<String> state = analyze(bad, threads);
				if (first == null) first = state;
				Set<String> now = new HashSet<>(state), was = new HashSet<>(first);
				now.removeAll(first);
				state.forEach(was::remove);
				if (!state.equals(first)) bad.append(" with ").append(threads).append(" thread(s) it differs from one: ").append(was.stream().sorted().limit(3).toList())
					.append(" / ").append(now.stream().sorted().limit(3).toList()).append(';');
			}
		}
		finally {
			pool.setMaxThreadCount(before);
		}
		if (bad.length() > 0) throw new AssertionError("switch-order:" + bad);
		println("C6000_SWITCH_ORDER_OK");
	}

	private void entries(Program program) {
		for (long at : new long[] { F, G }) program.getSymbolTable().addExternalEntryPoint(at(program, at));
	}

	private static Address at(Program program, long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	/** The image of currentProgram, analyzed from its bytes. */
	private List<String> analyze(StringBuilder bad, int threads) throws Exception {
		var language = currentProgram.getLanguage();
		var block = currentProgram.getMemory().getBlock(toAddr(F));
		byte[] bytes = new byte[(int) block.getSize()];
		block.getBytes(block.getStart(), bytes);
		ProgramDB program = new ProgramDB("switch-order", language, language.getCompilerSpecByID(currentProgram.getCompilerSpec().getCompilerSpecID()), this);
		int tx = program.startTransaction("analysis");
		try {
			program.getMemory().createInitializedBlock("ram", at(program, block.getStart().getOffset()), new java.io.ByteArrayInputStream(bytes),
				bytes.length, monitor, false).setExecute(true);
			entries(program);
			var manager = AutoAnalysisManager.getAnalysisManager(program);
			manager.initializeOptions();
			manager.reAnalyzeAll(null);
			manager.startAnalysis(monitor, false);
			var label = program.getSymbolTable().getPrimarySymbol(at(program, SHARED));
			if (label == null || !label.getParentNamespace().getName().equals("switchD_" + dispatch(program)))
				bad.append(" with ").append(threads).append(" thread(s) the shared case is ").append(label == null ? null : label.getName(true)).append(';');
			return state(program);
		}
		finally {
			program.endTransaction(tx, true);
			program.release(this);
		}
	}

	/** f's register jump. */
	private static Address dispatch(Program program) {
		for (Instruction i : program.getListing().getInstructions(at(program, F), true)) if (i.getFlowType().isComputed()) return i.getAddress();
		return null;
	}

	private static List<String> state(Program program) {
		List<String> out = new ArrayList<>();
		var context = program.getProgramContext().getBaseContextRegister();
		for (Instruction i : program.getListing().getInstructions(true)) {
			out.add("I " + i.getAddress() + " " + i + " " + i.getFlowType() + " " + i.getFallThrough() + " " + i.getFlowOverride() + " " + i.isInDelaySlot() + " " +
				program.getProgramContext().getRegisterValue(context, i.getAddress()));
			for (var r : i.getReferencesFrom()) out.add("R " + r.getFromAddress() + " " + r.getToAddress() + " " + r.getReferenceType() + " " + r.getOperandIndex() + " " + r.getSource() + " " + r.isPrimary());
		}
		for (var d : program.getListing().getDefinedData(true)) out.add("D " + d.getAddress() + " " + d.getDataType().getName());
		for (var f : program.getFunctionManager().getFunctions(true)) out.add("F " + f.getEntryPoint() + " " + f.getBody() + " " + f.getPrototypeString(true, true));
		for (var s : program.getSymbolTable().getAllSymbols(false)) if (s.getAddress().isMemoryAddress()) out.add("S " + s.getAddress() + " " + s.getName(true) + " " + s.isPrimary());
		for (var it = program.getBookmarkManager().getBookmarksIterator(); it.hasNext();) {
			var b = it.next();
			out.add("B " + b.getAddress() + " " + b.getTypeString() + " " + b.getCategory() + " " + b.getComment());
		}
		java.util.Collections.sort(out);
		return out;
	}
}
