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

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Sets the prototype of each function whose signature nobody has set, from evidence on both sides of
 * its calls. A parameter is kept only where the function's own code uses the register and its
 * callers' instructions do not show it unpassed; an 8-byte return only where the function computes
 * the high half itself. Callees come before their callers, so a caller is decompiled against final
 * callee prototypes and does not seem to forward registers it never touched.
 * <p>
 * Callers are judged from their instructions, not their decompiled C, which misses arguments loaded
 * in a conditional call's delay slots. The rules (SPRAB89B, C6000 EABI; SPRU187U, the COFF-era
 * compiler guide):
 * <ul>
 * <li>An argument is complete before the E1 phase of the callee's first instruction (SPRAB89B
 * 3.1.4): it is written on the path to the call or in its delay slots, the call's own execute
 * packet included.</li>
 * <li>A4-A9 and B4-B9 are caller-save (SPRAB89B 3.2): an earlier call with no write since proves the
 * site does not pass the register. A4 and A5 then hold that call's result (SPRAB89B 3.4), so
 * f(g()) passes A4 unchanged.</li>
 * <li>CALLP returns to the execute packet after it (SPRAB89B 3.1.2). Any other branch issued within
 * the five delay slots before the call's own cannot have completed before it (3.1.4): it is the other
 * arm of a conditional pair, not an earlier call.</li>
 * <li>Arguments fill A4, B4, A6, B6, A8, B8, A10, B10, A12, B12 in order (SPRU187U 7.4.1): a write
 * above a slot the site is shown not to pass is a temporary. A10, B10, A12 and B12 are callee-saved
 * (SPRAB89B 3.2) and hold callers' long-lived locals, so they count only where written after the
 * previous call and every lower slot is shown passed; their stack save in a prologue is no use. No
 * other register carries an argument, and A3 (a returned struct's buffer, SPRAB89B 3.5) is never
 * taken: nothing in the code shows a struct return.</li>
 * </ul>
 * And on the callee's side:
 * <ul>
 * <li>A caller-save register's value does not survive a call to a callee that may write it (SPRAB89B
 * 3.2): what it holds after one is the callee's, not this function's input. It does survive one known
 * not to modify it (3.7): what the callee and the functions it calls write decides, and an indirect or
 * unknown callee may write anything. The same holds for an earlier call on the callers' side.</li>
 * <li>A use reached only through a merge with a value the function sets itself on another path, or
 * only by passing the register on unchanged to a callee, is kept only where more call sites set the
 * register than show it unset or forwarded: on that path it may simply be unset, and a callee's
 * interest is not the function's. A register the function reads itself before writing it (from the
 * entry to its first call: MV A4,A10 to keep it across a call, say, SPRAB89B 3.2) is its own
 * argument however the value travels on; a register it only passes on is one it never touches. A
 * merge that carries a value round a loop is not such a merge.</li>
 * <li>An argument whose odd register (A5 for A4, ...) the function reads itself before writing it is
 * the whole pair (SPRU187U 7.4.1), also where the decompiler gives that half as a separate input,
 * provided more call sites set the odd register than show it unpassed, and the low register is not
 * used as an address (an address is 32 bits, so it is then a 4-byte argument).</li>
 * <li>A value kept in a stack slot across a call is a use: the decompiler keeps it only where the
 * slot's address may be read (a prologue save of a callee-saved register excepted).</li>
 * <li>A function that jumps on through a register (a vtable or dispatch stub) passes every argument
 * on unchanged, which the decompiler shows as a call without arguments: its prototype stays open,
 * and passing a value on to it is a use.</li>
 * </ul>
 */
public class C6000PrototypeAnalyzer extends AbstractAnalyzer {
	/** Behind every analyzer, the delay-window confirmation included (C6000DelayWindowConfirmation). */
	private static final AnalysisPriority LAST = new AnalysisPriority("C6000 prototypes", Integer.MAX_VALUE / 2 + 16);
	private static final String[] SLOT = { "A4", "B4", "A6", "B6", "A8", "B8", "A10", "B10", "A12", "B12", "A3" };
	private static final int ARGS = 10, A3 = 10;
	static final int SET = 0, NOT_PASSED = 1, FORWARDED = 2, UNKNOWN = 3;

	public C6000PrototypeAnalyzer() {
		super("C6000 Prototypes",
			"Sets each unset function prototype from the registers it uses and its callers pass (C6000 ABI)",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setPriority(LAST);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var run = new Run(program, monitor);
		run.gather();
		var decompiler = new DecompInterface();
		var options = new DecompileOptions();
		options.grabFromProgram(program);
		decompiler.setOptions(options);
		decompiler.toggleCCode(false);
		decompiler.toggleSyntaxTree(true);
		if (!decompiler.openProgram(program)) {
			Msg.error(this, getName() + "> decompiler unavailable: " + decompiler.getLastMessage());
			return false;
		}
		run.decompiler = decompiler;
		try {
			for (Function f : run.calleesFirst()) {
				monitor.checkCancelled();
				if (f.isThunk() || f.isExternal() || f.getSignatureSource() != SourceType.DEFAULT) continue;
				var result = decompiler.decompileFunction(f, 60, monitor);
				if (result.isTimedOut()) Msg.warn(this, getName() + "> " + f.getEntryPoint() + " is not decompiled within 60 s, so it gets no prototype");
				HighFunction high = result.getHighFunction();
				if (high == null) { run.count("not decompiled"); continue; }
				try {
					run.commit(f, high);
				}
				catch (Exception e) {
					run.count("not set");
					Msg.warn(this, getName() + "> " + f.getEntryPoint() + ": " + e.getMessage());
				}
			}
		}
		finally {
			decompiler.dispose();
		}
		Msg.info(this, getName() + "> " + run.stats);
		return true;
	}

	/** The whole of one pass: the callers' evidence, then the commits, callees first. */
	static final class Run {
		final Program program;
		final TaskMonitor monitor;
		/** Decompiles a function again under a tentative prototype; null in probes. */
		DecompInterface decompiler;
		final Map<String, Integer> stats = new TreeMap<>();
		/** Callee entry: for each slot (and at ARGS + i the odd half of slot i's pair), sites per verdict. */
		final Map<Address, int[][]> evidence = new HashMap<>();
		/** Callee entry: call sites whose caller reads A4 after the call, those that overwrite it first, and the same for A5. */
		final Map<Address, int[]> returns = new HashMap<>();
		/** Committed callee entry: the parameter positions it really uses. */
		final Map<Address, Set<Integer>> committed = new HashMap<>();
		/** Functions left open because they jump on through a register: they pass every argument on. */
		final Set<Address> open = new HashSet<>();
		private boolean saved;

		Run(Program program, TaskMonitor monitor) {
			this.program = program;
			this.monitor = monitor;
		}

		void count(String key) { stats.merge(key, 1, Integer::sum); }

		/** Per function: the registers it or a function it calls may write; null for anything. */
		private final Map<Address, Set<String>> written = new HashMap<>();

		/**
		 * Whether a call from {@code site} may change {@code reg}. A caller-save register survives a
		 * call to a callee known not to modify it (SPRAB89B 3.7); an indirect or unknown callee may
		 * change any of them.
		 */
		boolean callChanges(Instruction site, String reg) {
			Function g = null;
			for (var r : site.getReferencesFrom())
				if (r.getReferenceType().isCall()) g = program.getFunctionManager().getFunctionAt(r.getToAddress());
			if (g == null) return true;
			Set<String> w = writes(g, new HashSet<>());
			return w == null || w.contains(reg);
		}

		/** Whether the function or one it calls may write A5. */
		boolean writesA5(Function f) {
			Set<String> w = writes(f, new HashSet<>());
			return w == null || w.contains("A5");
		}

		private Set<String> writes(Function g, Set<Function> active) {
			if (g.isThunk()) g = g.getThunkedFunction(true);
			if (g == null || g.isExternal()) return null;
			if (written.containsKey(g.getEntryPoint())) return written.get(g.getEntryPoint());
			if (!active.add(g)) return Set.of(); // a cycle: what the others write is added by them
			Set<String> w = new HashSet<>();
			for (Instruction insn : program.getListing().getInstructions(g.getBody(), true)) {
				for (Object o : insn.getResultObjects())
					if (o instanceof Register x) for (String part : x.getName().split("[_:]")) w.add(part);
				var flow = insn.getFlowType();
				if (flow.isCall() && flow.isComputed()) { w = null; break; }
				for (var r : insn.getReferencesFrom()) {
					if (!r.getReferenceType().isCall()) continue;
					Function h = program.getFunctionManager().getFunctionAt(r.getToAddress());
					Set<String> hw = h == null ? null : writes(h, active);
					if (hw == null) { w = null; break; }
					w.addAll(hw);
				}
				if (w == null) break;
			}
			active.remove(g);
			written.put(g.getEntryPoint(), w);
			return w;
		}

		static int slotOf(String register) {
			String low = register.replaceAll("^[AB]\\d+_", "");
			for (int i = 0; i < SLOT.length; i++) if (SLOT[i].equals(low)) return i;
			return -1;
		}

		/** Slot i below SLOT.length; at SLOT.length + i the odd register of slot i's pair. */
		static String register(int i) {
			if (i < SLOT.length) return SLOT[i];
			String r = SLOT[i - SLOT.length];
			if (r.equals("A3")) return r;
			return r.charAt(0) + String.valueOf(Integer.parseInt(r.substring(1)) + 1);
		}

		void gather() throws CancelledException {
			var refs = program.getReferenceManager();
			for (Function g : program.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				Function target = g.isThunk() ? g.getThunkedFunction(true) : g;
				if (target == null) continue;
				for (var r : refs.getReferencesTo(g.getEntryPoint())) {
					if (!r.getReferenceType().isCall()) continue;
					Instruction site = program.getListing().getInstructionAt(r.getFromAddress());
					Function caller = site == null ? null : program.getFunctionManager().getFunctionContaining(site.getAddress());
					if (caller == null) continue;
					int[] verdict = site(site, caller, g.getEntryPoint());
					int[][] e = evidence.computeIfAbsent(target.getEntryPoint(), k -> new int[SLOT.length * 2][4]);
					for (int i = 0; i < verdict.length; i++) e[i][verdict[i]]++;
					int[] ret = returns.computeIfAbsent(target.getEntryPoint(), k -> new int[4]);
					int used = returnUse(site, caller, "A4");
					if (used >= 0) ret[used]++;
					used = returnUse(site, caller, "A5");
					if (used >= 0) ret[2 + used]++;
					count("call sites");
				}
			}
		}

		/**
		 * 0 where the caller reads A4 after the call returns, before writing it (it uses the return
		 * value, SPRAB89B 3.4); 1 where it writes A4 first; -1 where that is not seen before the next
		 * call or jump. The return point is the execute packet after a CALLP, the label an ADDKPC sets
		 * B3 to, or the instruction after the call's delay slots.
		 */
		int returnUse(Instruction site, Function caller, String reg) {
			Instruction at = site;
			if (C6000CallAnalyzer.baseName(site).startsWith("ADDKPC")) {
				Address back = null;
				for (Object o : site.getOpObjects(0)) if (o instanceof Address a) back = a;
				if (back == null && site.getScalar(0) != null) back = site.getAddress().getNewAddress(site.getScalar(0).getUnsignedValue());
				at = back == null ? null : program.getListing().getInstructionAt(back);
			}
			else {
				for (int k = 0; k < 8 && at != null && parallelWithNext(at); k++) at = at.getNext();
				if (at != null) at = at.getNext();
				while (at != null && at.isInDelaySlot()) at = at.getNext();
			}
			boolean start = true, ending = false;
			for (int n = 0; at != null && n < 40 && caller.getBody().contains(at.getAddress()); n++) {
				// Per execute packet: its instructions read their operands before any result lands
				// (SPRUFE8B 3.4), so a read beside a write of the register reads the call's value.
				if (start) {
					int use = packetUse(at, Set.of(reg), false);
					if (use == 1) return 0;
					if (use == 0) return 1;
				}
				start = !parallelWithNext(at);
				var flow = at.getFlowType();
				boolean call = false;
				Function next = null;
				for (var r : at.getReferencesFrom())
					if (r.getReferenceType().isCall()) {
						call = true;
						next = program.getFunctionManager().getFunctionAt(r.getToAddress());
					}
				// A call by branch (B f with ADDKPC) still runs the slots after it: a write there replaces the
				// value before the callee starts, a read there is the caller's own.
				if (call) {
					boolean ps = start;  // whether the next instruction starts a packet
					for (Instruction x = at.getNext(); x != null && x.isInDelaySlot() && caller.getBody().contains(x.getAddress()); x = x.getNext()) {
						if (ps) {
							int use = packetUse(x, Set.of(reg), false);
							if (use == 1) return 0;
							if (use == 0) return 1;
						}
						ps = !parallelWithNext(x);
					}
				}
				// Handed on to the next call: read there if that callee reads it before writing it, as its
				// arguments are complete before the callee's first instruction (SPRAB89B 3.1.4).
				if (call && next != null && readsBeforeCall(next, reg)) return 0;
				if (call) return -1;
				// An unconditional jump's or a return's delay slots still run (BNOP t,2 || ... ; OR A4,B0
				// in a slot; BNOP B3,0 || ... ; AND A4,A3,A3 in the return's slots).
				if (flow.isTerminal() || flow.isJump() && !flow.isConditional()) ending = true;
				at = at.getNext();
				if (ending && (at == null || !at.isInDelaySlot())) return -1;
			}
			return -1;
		}

		/** Per slot, what one call site shows. */
		int[] site(Instruction site, Function caller, Address callee) {
			int[] c = new int[SLOT.length * 2];
			for (int i = 0; i < c.length; i++) c[i] = classify(site, caller, callee, register(i));
			for (int k = 1; k < ARGS; k++) {
				boolean gap = false;
				for (int j = 0; j < k; j++) gap |= c[j] == NOT_PASSED;
				if (k >= 6) for (int j = 0; j < k; j++) gap |= c[j] != SET && c[j] != FORWARDED;
				if (gap && c[k] == SET) { c[k] = UNKNOWN; count("site writes above a gap"); }
				if (gap && c[k + SLOT.length] == SET) c[k + SLOT.length] = UNKNOWN;
			}
			return c;
		}

		/**
		 * A branch to another function's entry is a call, not a jump on, where B3 is written in its delay
		 * window: the callee comes back to this function (SPRAB89B 3.1.4; ADDKPC sets the return point).
		 * The window is five issue cycles after the branch's own (SPRUFE8B 3.4), counting NOP n and
		 * BNOP n as n further cycles and a parallel instruction as none.
		 */
		private boolean returnsHere(Instruction jump, Function f, Address target) {
			if (program.getFunctionManager().getFunctionAt(target) == null) return false;
			int cycles = 0;
			Instruction insn = jump;
			try {
				if (C6000CallAnalyzer.baseName(jump).startsWith("BNOP")) cycles += C6000ExecutionPackets.bnopCount(program, jump);
			}
			catch (MemoryAccessException | IllegalArgumentException e) {
				return false;
			}
			boolean parallel = parallelWithNext(jump);
			for (int n = 0; n < 40; n++) {
				insn = insn.getNext();
				if (insn == null) return false;
				// A fetch packet header issues nothing (SPRUFE8B 3.10).
				if (C6000CallAnalyzer.baseName(insn).equals("CPKT")) continue;
				if (!parallel) cycles++;
				if (cycles > 5) return false;
				for (Object o : insn.getResultObjects()) if (o instanceof Register x && x.getName().equals("B3")) return true;
				String name = C6000CallAnalyzer.baseName(insn);
				if (name.startsWith("NOP") && insn.getScalar(0) != null) cycles += (int) insn.getScalar(0).getValue() - 1;
				parallel = parallelWithNext(insn);
			}
			return false;
		}

		private boolean parallelWithNext(Instruction insn) {
			try {
				return C6000ExecutionPackets.parallelWithNext(program, insn);
			}
			catch (MemoryAccessException | IllegalArgumentException e) {
				return false;
			}
		}

		private static boolean writes(Instruction insn, String reg) {
			for (Object o : insn.getResultObjects())
				if (o instanceof Register x)
					for (String part : x.getName().split("[_:]")) if (part.equals(reg)) return true;
			return false;
		}

		int classify(Instruction site, Function caller, Address callee, String reg) {
			boolean result = reg.equals("A4") || reg.equals("A5");
			Instruction at = site;
			for (int k = 0; k < 8 && parallelWithNext(at); k++) {
				Instruction next = at.getNext();
				if (next == null) break;
				at = next;
			}
			int steps = 0, packets = 0;
			while (at != null && steps++ < 400) {
				if (writes(at, reg)) return SET;
				if (at.getAddress().equals(caller.getEntryPoint())) return FORWARDED;
				Instruction prev = at.getPrevious();
				if (prev == null || !caller.getBody().contains(prev.getAddress())) return UNKNOWN;
				for (var r : program.getReferenceManager().getReferencesTo(at.getAddress())) {
					var type = r.getReferenceType();
					if (type.isFlow() && !type.isCall() && !r.getFromAddress().equals(prev.getAddress())) return UNKNOWN;
				}
				if (!parallelWithNext(prev)) packets++;
				for (var r : prev.getReferencesFrom()) {
					if (!r.getReferenceType().isCall()) continue;
					if (r.getToAddress().equals(callee) && site.getAddress().subtract(prev.getAddress()) < 64) continue;
					boolean callp = C6000CallAnalyzer.baseName(prev).startsWith("CALLP");
					if (!callp && packets <= 6) continue;
					// A callee that leaves a caller-save register alone keeps the caller's value (SPRAB89B
					// 3.7). A callee-saved one survives every call; a write to it before an earlier call is
					// the caller's own long-lived local, not an argument set up for this call.
					if (!reg.matches("[AB]1[0-5]") && !callChanges(prev, reg)) continue;
					return result ? SET : NOT_PASSED;
				}
				at = prev;
			}
			return UNKNOWN;
		}

		List<Function> calleesFirst() throws CancelledException {
			List<Function> out = new ArrayList<>();
			Set<Function> seen = new HashSet<>();
			for (Function root : program.getFunctionManager().getFunctions(true)) {
				if (!seen.add(root)) continue;
				Deque<Object[]> stack = new ArrayDeque<>();
				stack.push(new Object[] { root, null });
				while (!stack.isEmpty()) {
					monitor.checkCancelled();
					Object[] top = stack.peek();
					Function f = (Function) top[0];
					@SuppressWarnings("unchecked")
					Iterator<Function> it = (Iterator<Function>) top[1];
					// In address order: the set is hashed by object, so among functions that call each other its order would decide
					// which one goes first, and differ from run to run.
					if (it == null) { it = f.getCalledFunctions(monitor).stream().sorted(Comparator.comparing(Function::getEntryPoint)).iterator(); top[1] = it; }
					if (it.hasNext()) {
						Function g = it.next();
						if (!g.isExternal() && seen.add(g)) stack.push(new Object[] { g, null });
					}
					else {
						stack.pop();
						out.add(f);
					}
				}
			}
			return out;
		}

		/** Whether the callers allow slot {@code slot} as a parameter of the function {@code entry}. */
		boolean callersPass(Address entry, int slot) {
			if (slot == A3) return false;
			int[][] ev = evidence.get(entry);
			if (ev == null) return slot < 6;
			if (slot >= 6) return ev[slot][SET] > 0 && ev[slot][NOT_PASSED] <= ev[slot][SET];
			return ev[slot][NOT_PASSED] <= ev[slot][SET];
		}

		void commit(Function f, HighFunction high) throws Exception {
			// A jump on through a register (a vtable or dispatch stub, B A3) hands the target every
			// argument register unchanged; the decompiler shows it as a call without arguments. Its
			// own uses say nothing about its parameters: leave its prototype open.
			// So does a jump straight into other code (a tail-jump stub, B other ; NOP 5): the target
			// gets every argument register as it is.
			for (Instruction insn : program.getListing().getInstructions(f.getBody(), true))
				for (var r : insn.getReferencesFrom())
					if (r.getReferenceType().isJump() && !r.getReferenceType().isCall() && !f.getBody().contains(r.getToAddress()) &&
						program.getListing().getInstructionAt(r.getToAddress()) != null && !returnsHere(insn, f, r.getToAddress())) {
						open.add(f.getEntryPoint());
						count("left open: jumps on into other code");
						return;
					}
			for (Iterator<PcodeOpAST> it = high.getPcodeOps(); it.hasNext();) {
				PcodeOpAST op = it.next();
				if (op.getOpcode() != PcodeOp.CALLIND) continue;
				Instruction insn = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
				if (insn != null && !insn.getFlowType().isCall()) {
					open.add(f.getEntryPoint());
					count("left open: jumps on through a register");
					return;
				}
			}
			LocalSymbolMap map = high.getLocalSymbolMap();
			int[][] ev = evidence.get(f.getEntryPoint());
			List<Variable> params = new ArrayList<>();
			Set<Integer> real = new HashSet<>();
			// The decompiler's own parameters that are not kept, by position: below the highest kept
			// one they stay as placeholders, because arguments are positional (SPRU187U 7.4.1): an unused
			// first argument is still the first, and the next one is still param_2. Callers passing a
			// value there is no evidence for anything (only positions in {@code real} count).
			Map<Integer, VariableStorage> gaps = new TreeMap<>();
			for (int i = 0; i < map.getNumParams(); i++) {
				HighSymbol symbol = map.getParamSymbol(i);
				VariableStorage storage = symbol.getStorage();
				HighVariable v = symbol.getHighVariable();
				boolean register = storage.isRegisterStorage();
				int slot = register ? slotOf(storage.getRegister().getName()) : -1;
				saved = register && storage.getRegister().getName().matches(".*[AB]1[0-5].*");
				int all = v == null ? 0 : uses(v), use = all & 3;
				boolean callers = register ? slot >= 0 && callersPass(f.getEntryPoint(), slot) : true;
				// A register the function reads itself, before writing it and before its first call, is
				// its own argument however the value travels on (MV A4,A10 to keep it across a call,
				// say, which the decompiler folds into a plain pass): a register a function only passes
				// on is one it never touches.
				if (use == 0 && all != 0 && register && readsBeforeCall(f, storage.getRegister().getName())) use = all >> 2;
				if (use == 0 && all != 0) {
					// Used only after a merge with a value the function sets itself on another path, or only
					// passed on unchanged to a callee: on such a path the register may simply be unset. A
					// caller has to show it set.
					// More call sites must set it than show it unset or forwarded: one caller that sets the
					// register for its own reasons is no evidence that it is an argument here.
					if (ev == null || slot < 0 || ev[slot][SET] > ev[slot][NOT_PASSED] + ev[slot][FORWARDED]) use = all >> 2;
					else {
						count("parameters used on some paths only or passed on, no caller sets them");
						if (slot >= 0 && slot < ARGS) gaps.put(i, storage);
						continue;
					}
				}
				boolean position = slot >= 0 && slot < ARGS || storage.isStackStorage();
				if (use == 0) { count("parameters unused or only forwarded"); if (position) gaps.put(i, storage); continue; }
				if (!callers) { count("parameters refused by the callers or the ABI"); if (position) gaps.put(i, storage); continue; }
				if (storage.size() == 8 && register && ev != null && slot >= 0 &&
					ev[slot + SLOT.length][NOT_PASSED] > ev[slot + SLOT.length][SET]) use &= 1;
				// A 64- or 40-bit argument travels in an odd:even pair (SPRU187U 7.4.1). Where the
				// function reads the odd register itself (A5 for A4, ...) before writing it, the
				// argument is the pair, whether the decompiler gave the odd half as part of it or apart
				// (in_A5): never narrowed, and widened where its callers set the odd register.
				boolean pairRead = register && slot >= 0 && slot < ARGS && !(v != null && lowIsAddress(v)) &&
					readsBeforeCall(f, register(slot + SLOT.length)) &&
					!(ev != null && ev[slot + SLOT.length][NOT_PASSED] > ev[slot + SLOT.length][SET]);
				if (pairRead && storage.size() == 8) use |= 2;
				// Widening needs callers that pass the pair: more call sites setting the odd register
				// than showing it unpassed. A function reading a leftover A5 beside an A4 pointer, with no
				// callers that set A5, keeps the decompiler's view (A5 an input of its own).
				// Nor where the low register is a pointer: an address is 32 bits, so A4 used as one is a
				// 4-byte first argument, and A5 is then no argument register at all (SPRU187U 7.4.1).
				if (pairRead && storage.size() == 4 && ev != null &&
					ev[slot + SLOT.length][SET] > ev[slot + SLOT.length][NOT_PASSED]) {
					Register pair = program.getRegister(register(slot + SLOT.length) + "_" + SLOT[slot]);
					if (pair != null) { storage = new VariableStorage(program, pair); count("pairs widened (odd register read)"); }
				}
				if (storage.size() == 8 && register && (use & 2) == 0) {
					Register low = program.getRegister(storage.getRegister().getName().replaceAll("^[AB]\\d+_", ""));
					if (low != null) { storage = new VariableStorage(program, low); count("pairs narrowed"); }
				}
				for (var gap : new ArrayList<>(gaps.entrySet())) {
					if (gap.getKey() > i) break;
					params.add(new ParameterImpl(null, Undefined.getUndefinedDataType(gap.getValue().size()), gap.getValue(), program));
					gaps.remove(gap.getKey());
					count("placeholders below a parameter");
				}
				real.add(params.size());
				DataType type = Undefined.getUndefinedDataType(storage.size());
				params.add(new ParameterImpl(null, type, storage, program));
			}
			// An argument register the function's instructions read before writing it is a parameter
			// even where the decompiler lists none: it drops writes to control registers (MVC B4,CSR)
			// and with them the argument they consume. Where the callers set it.
			List<Integer> extra = new ArrayList<>();
			Set<Integer> present = new HashSet<>();
			for (Variable p : params) if (p.getVariableStorage().isRegisterStorage()) present.add(slotOf(p.getVariableStorage().getRegister().getName()));
			for (int k = 0; k < ARGS; k++)
				if (!present.contains(k) && ev != null && ev[k][SET] > ev[k][NOT_PASSED] + ev[k][FORWARDED] && readsBeforeCall(f, SLOT[k]))
					extra.add(k);
			if (!extra.isEmpty()) {
				TreeMap<Integer, Variable> bySlot = new TreeMap<>();
				List<Variable> stack = new ArrayList<>();
				Set<Integer> realSlots = new HashSet<>();
				for (int i = 0; i < params.size(); i++) {
					Variable p = params.get(i);
					if (!p.getVariableStorage().isRegisterStorage()) { stack.add(p); continue; }
					int k = slotOf(p.getVariableStorage().getRegister().getName());
					bySlot.put(k, p);
					if (real.contains(i)) realSlots.add(k);
				}
				for (int k : extra) {
					bySlot.put(k, new ParameterImpl(null, Undefined.getUndefinedDataType(4), new VariableStorage(program, program.getRegister(SLOT[k])), program));
					realSlots.add(k);
					count("parameters read by the instructions only");
				}
				int top = bySlot.lastKey();
				for (int k = 0; k < top; k++)
					if (!bySlot.containsKey(k)) bySlot.put(k, new ParameterImpl(null, Undefined.getUndefinedDataType(4), new VariableStorage(program, program.getRegister(SLOT[k])), program));
				params = new ArrayList<>(bySlot.values());
				params.addAll(stack);
				real = new HashSet<>();
				int i = 0;
				for (var e : bySlot.entrySet()) { if (realSlots.contains(e.getKey())) real.add(i); i++; }
				for (int j = 0; j < stack.size(); j++) real.add(i + j);
			}
			Variable ret = new ReturnParameterImpl(DataType.DEFAULT, program);
			VariableStorage rs = high.getFunctionPrototype().getReturnStorage();
			boolean locked = false, fromCallers = false;
			int[] used = returns.get(f.getEntryPoint());
			// The decompiler's own 8-byte result, unless callers were seen and none reads A5 after the
			// call: then A5 is the function's scratch, and the value is A4's (SPRAB89B 3.4).
			boolean highUnread = used != null && used[2] == 0 && used[0] + used[1] + used[3] > 0;
			if (rs != null && rs.size() == 8 && ownsHighHalf(high) && !highUnread) {
				ret = new ReturnParameterImpl(Undefined8DataType.dataType, rs, program);
				locked = true;
				count("8-byte returns");
			}
			else if (used != null && used[2] > used[3] && used[2] > 0 && writesA5(f)) {
				// Its callers read A5 after the call too, and it (or a function it calls) writes A5: a
				// long or double comes back in A5:A4 (SPRAB89B 3.4). A callee that leaves A5 alone
				// hands back the caller's own A5 (SPRAB89B 3.7), which is no return.
				ret = new ReturnParameterImpl(Undefined8DataType.dataType,
					new VariableStorage(program, program.getRegister("A5"), program.getRegister("A4")), program);
				locked = true;
				fromCallers = true;
				count("8-byte returns from the callers' use");
			}
			else if (used != null && used[0] > used[1]) {
				// Its callers read A4 after the call: it returns a value there (SPRAB89B 3.4), even
				// where it sets A4 on some paths only. Left open, the set (void) inputs would leave
				// the decompiler no value to return on the other paths.
				ret = new ReturnParameterImpl(ghidra.program.model.data.Undefined4DataType.dataType,
					new VariableStorage(program, program.getRegister("A4")), program);
				locked = true;
				count("returns set from the callers' use");
			}
			// Set even where it is what the decompiler finds by itself: its callers are then decompiled
			// against it rather than a guess. A set signature type-locks the parameters, so the
			// function's own C gives a later write to a parameter's register a variable of its own
			// (LocalSymbolMap.grabFromFunction; merge.cc), as for any function with a set signature.

			f.updateFunction(program.getCompilerSpec().getDefaultCallingConvention().getName(), ret, params,
				FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
			if (fromCallers && decompiler != null) {
				// A long or double is returned in A5:A4 on every path (SPRAB89B 3.4). Where a path
				// returns the function's own input A5, or what a callee that never writes A5 left there
				// (SPRAB89B 3.7), the function does not return 8 bytes: keep A4 as below.
				HighFunction again = decompiler.decompileFunction(f, 60, monitor).getHighFunction();
				if (again == null || returnsInputHigh(again)) {
					count("8-byte returns from the callers' use undone");
					stats.merge("8-byte returns from the callers' use", -1, Integer::sum);
					ret = used[0] > used[1] ? new ReturnParameterImpl(ghidra.program.model.data.Undefined4DataType.dataType,
						new VariableStorage(program, program.getRegister("A4")), program) : new ReturnParameterImpl(DataType.DEFAULT, program);
					f.updateFunction(program.getCompilerSpec().getDefaultCallingConvention().getName(), ret, params,
						FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
				}
			}
			committed.put(f.getEntryPoint(), real);
			stats.merge("parameters", real.size(), Integer::sum);
			count("prototypes set");
		}

		/**
		 * Bit 1: a use of the value or its low half; bit 2: a use of an 8-byte value's high half. The
		 * same shifted left by two: such a use reached only through a merge with an unrelated value.
		 */
		int uses(HighVariable v) {
			int r = 0;
			for (Varnode x : v.getInstances()) if (x.isInput()) r |= flow(x, 3, new HashSet<>(), 0, false, false);
			return r;
		}

		private static int mark(int part, boolean partial) { return partial ? part << 2 : part; }

		/** Whether {@code v} is computed from {@code target}: the merge carries a value round a loop. */
		private static boolean derivedFrom(Varnode v, Varnode target, Set<Varnode> seen, int depth) {
			if (v == target) return true;
			if (depth > 30 || !seen.add(v) || v.getDef() == null) return false;
			for (Varnode in : v.getDef().getInputs()) if (derivedFrom(in, target, seen, depth + 1)) return true;
			return false;
		}

		/** A caller-save register (SPRAB89B 3.2): A0-A9, A16-A31, B0-B9, B16-B31. */
		private boolean callerSave(Varnode v) {
			if (!v.isRegister()) return false;
			Register r = program.getRegister(v.getAddress(), v.getSize());
			return r != null && !r.getName().matches("[AB]1[0-5](_.*)?|.*_[AB]1[0-5]");
		}

		private int flow(Varnode x, int part, Set<Varnode> seen, int depth, boolean partial, boolean moved) {
			if (!seen.add(x) || depth > 40) return 0;
			int r = 0;
			for (Iterator<PcodeOp> it = x.getDescendants(); it.hasNext();) {
				PcodeOp op = it.next();
				int code = op.getOpcode();
				Varnode out = op.getOutput();
				switch (code) {
					case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.MULTIEQUAL: case PcodeOp.INDIRECT: {
						if (code == PcodeOp.INDIRECT && op.getInput(0) != x) break;
						// A caller-save register does not keep its value across a call (SPRAB89B 3.2):
						// what is there after it is the callee's, not this function's input.
						if (code == PcodeOp.INDIRECT && out != null && callerSave(out)) {
							Instruction at = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
							boolean call = false;
							if (at != null) for (var ref : at.getReferencesFrom()) call |= ref.getReferenceType().isCall();
							Register reg = program.getRegister(out.getAddress(), out.getSize());
							// Unless the callee is known not to modify it (SPRAB89B 3.7).
							if ((call || at != null && at.getFlowType().isCall()) && (reg == null || callChanges(at, reg.getName()))) break;
						}
						// A value kept in a stack slot across a call is read through the slot's address,
						// which the decompiler keeps only where it may be (a prologue save excepted).
						if (code == PcodeOp.INDIRECT && out != null && out.getAddress().isStackAddress() && !saved) { r |= mark(part, partial); break; }
						boolean merged = partial;
						if (code == PcodeOp.MULTIEQUAL && out != null)
							for (Varnode in : op.getInputs())
								if (in != x && !derivedFrom(in, out, new HashSet<>(), 0)) merged = true;
						// A copy into memory the decompiler kept is a use: a global, or a stack slot read
						// later, also through its address. A callee-saved register's stack copy is its
						// save (SPRAB89B 3.2).
						if (out != null && code == PcodeOp.COPY) {
							Address a = out.getAddress();
							if (a.isStackAddress() ? !saved : a.isMemoryAddress()) { r |= mark(part, merged); break; }
						}
						if (out != null) r |= flow(out, part, seen, depth + 1, merged, moved);
						break;
					}
					case PcodeOp.SUBPIECE: {
						long off = op.getInput(1).getOffset();
						int p = x.getSize() == 8 ? (off >= 4 ? 2 : (out.getSize() + off > 4 ? 3 : 1)) : part;
						p &= part;
						int q = p != 0 && out != null ? flow(out, 3, seen, depth + 1, partial, moved) : 0;
						if ((q & 3) != 0) r |= mark(p, partial);
						else if (q != 0) r |= p << 2;
						break;
					}
					case PcodeOp.PIECE: {
						int q = out != null ? flow(out, 3, seen, depth + 1, partial, moved) : 0;
						if ((q & 3) != 0) r |= mark(part, partial);
						else if (q != 0) r |= part << 2;
						break;
					}
					case PcodeOp.CALL: {
						if (op.getInput(0) == x) { r |= mark(part, partial); break; }
						// Passed on: a use only where the callee takes that position, or its prototype was
						// set by someone else.
						Function g = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
						if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
						int position = op.getSlot(x) - 1;
						// Passed on: evidence of the callee's interest, not that this function receives the
						// argument, so it counts as a use on some paths only would (but see readsBeforeCall).
						if (g != null && committed.containsKey(g.getEntryPoint())) {
							if (committed.get(g.getEntryPoint()).contains(position)) r |= part << 2;
						}
						else if (g != null && (open.contains(g.getEntryPoint()) || g.getSignatureSource() != SourceType.DEFAULT))
							r |= part << 2;
						break;
					}
					case PcodeOp.CALLIND:
						r |= op.getInput(0) == x ? mark(part, partial) : part << 2;
						break;
					default:
						r |= mark(part, partial);
				}
				if ((r & 3) == 3) return r;
			}
			return r;
		}

		/** Whether the value (its low word, for a pair) is used as an address of a load or store. */
		boolean lowIsAddress(HighVariable v) {
			for (Varnode x : v.getInstances()) if (x.isInput() && address(x, new HashSet<>(), 0)) return true;
			return false;
		}

		private boolean address(Varnode x, Set<Varnode> seen, int depth) {
			if (!seen.add(x) || depth > 20) return false;
			for (Iterator<PcodeOp> it = x.getDescendants(); it.hasNext();) {
				PcodeOp op = it.next();
				int code = op.getOpcode();
				if ((code == PcodeOp.LOAD || code == PcodeOp.STORE) && op.getInput(1) == x) return true;
				Varnode out = op.getOutput();
				if (out == null) continue;
				boolean follow = switch (code) {
					case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.MULTIEQUAL, PcodeOp.PTRADD, PcodeOp.PTRSUB -> true;
					case PcodeOp.SUBPIECE -> op.getInput(1).getOffset() == 0 && out.getSize() == 4;
					case PcodeOp.INT_ADD, PcodeOp.INT_SUB -> op.getInput(1).isConstant() || op.getInput(0).isConstant();
					default -> false;
				};
				if (follow && address(out, seen, depth + 1)) return true;
			}
			return false;
		}

		/**
		 * Whether the function's instructions read {@code reg} (or a half of the pair) before writing it,
		 * from the entry up to the execute packet of its first call, in address order.
		 */
		boolean readsBeforeCall(Function f, String reg) {
			Set<String> names = new HashSet<>(List.of(reg.split("_")));
			int n = 0;
			boolean calleeSaved = reg.matches("[AB]1[0-5](_.*)?");
			Address jump = null;
			Instruction insn = program.getListing().getInstructionAt(f.getEntryPoint());
			boolean start = true;
			while (insn != null && f.getBody().contains(insn.getAddress()) && n++ <= 64) {
				// Per execute packet: its instructions read their operands before any result lands
				// (SPRUFE8B 3.4), so CALLP g || LDW *A3,A4 || MV A4,B4 reads the caller's A4.
				if (start) {
					int use = packetUse(insn, names, calleeSaved);
					if (use == 1) return true;
					if (use == 0) return false;
				}
				start = !parallelWithNext(insn);
				boolean call = false;
				for (var r : insn.getReferencesFrom()) {
					call |= r.getReferenceType().isCall();
					// Follow an unconditional jump within the body (a stub into its own far block),
					// after its delay slots, as the hardware does.
					if (r.getReferenceType().isJump() && !r.getReferenceType().isConditional() && !r.getReferenceType().isComputed() &&
						f.getBody().contains(r.getToAddress())) jump = r.getToAddress();
				}
				if (call && !parallelWithNext(insn)) break;
				Instruction next = insn.getNext();
				if (jump != null && (next == null || !next.isInDelaySlot())) {
					next = program.getListing().getInstructionAt(jump);
					jump = null;
				}
				insn = next;
			}
			return false;
		}

		/**
		 * What the execute packet that starts at {@code first} does with {@code names}: 1 where an
		 * instruction of it reads one (all read before any result lands, SPRUFE8B 3.4), 0 where it only
		 * writes one, -1 where it does neither. A callee-saved register's save to the stack is no use of
		 * it (SPRAB89B 3.2). A write the packet stages reads the register's old value only to keep it for
		 * the packet's other instructions (C6000_STAGE_OLD): a write, unless a source operand names it too.
		 */
		int packetUse(Instruction first, Set<String> names, boolean calleeSaved) {
			boolean write = false;
			Instruction insn = first;
			for (int k = 0; insn != null && k < 8; k++) {
				boolean save = calleeSaved && C6000CallAnalyzer.baseName(insn).startsWith("ST") && insn.toString().contains("B15");
				if (!save) {
					boolean staged = false;
					for (Object o : insn.getResultObjects()) if (o instanceof Register x && x.getName().equals("C6000_STAGE_OLD")) staged = true;
					boolean w = false;
					for (Object o : insn.getResultObjects())
						if (o instanceof Register x) for (String part : x.getName().split("[_:]")) if (names.contains(part) && operand(insn, part)) w = true;
					if (!(staged && w && !sourceNames(insn, names)))
						for (Object o : insn.getInputObjects())
							if (o instanceof Register x)
								for (String part : x.getName().split("[_:]")) if (names.contains(part) && operand(insn, part)) return 1;
					write |= w;
				}
				if (!parallelWithNext(insn)) break;
				insn = insn.getNext();
			}
			return write ? 0 : -1;
		}

		/**
		 * A register (or a pair's half) named by one of the instruction's operands. A branch's input and
		 * result objects also list what its delay slots' instructions read and write (its p-code carries
		 * them): that is no read or write of the branch's.
		 */
		private static boolean operand(Instruction insn, String part) {
			// The operands as printed: a pair operand ("A5:A4") has no operand objects.
			for (int op = 0; op < insn.getNumOperands(); op++)
				for (String p : insn.getDefaultOperandRepresentation(op).split("[^A-Za-z0-9]+")) if (p.equals(part)) return true;
			return false;
		}

		private static boolean writes(Instruction insn, Set<String> names) {
			for (Object o : insn.getResultObjects())
				if (o instanceof Register x) for (String part : x.getName().split("[_:]")) if (names.contains(part)) return true;
			return false;
		}

		/** A source operand (every operand but the last, which is the destination) names one of {@code names}. */
		private static boolean sourceNames(Instruction insn, Set<String> names) {
			for (int op = 0; op < insn.getNumOperands() - 1; op++)
				for (Object o : insn.getOpObjects(op))
					if (o instanceof Register x) for (String part : x.getName().split("[_:]")) if (names.contains(part)) return true;
			return false;
		}

		/** Every return's value has a high half the function computes: not an input or a callee's leftover. */
		/** A return's high half is, on some path, the input A5 or a leftover of a callee that does not write A5. */
		boolean returnsInputHigh(HighFunction high) {
			for (Iterator<PcodeOpAST> it = high.getPcodeOps(); it.hasNext();) {
				PcodeOpAST op = it.next();
				if (op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() < 2) continue;
				Varnode v = op.getInput(1);
				PcodeOp def = v.getDef();
				if (def != null && def.getOpcode() == PcodeOp.PIECE && inputHigh(high, def.getInput(0), new HashSet<>())) return true;
				if (def == null && v.isInput()) return true;
			}
			return false;
		}

		private boolean inputHigh(HighFunction high, Varnode v, Set<Varnode> seen) {
			if (!seen.add(v)) return false;
			if (v.isInput()) return true;
			PcodeOp d = v.getDef();
			if (d == null) return false;
			switch (d.getOpcode()) {
				case PcodeOp.COPY: case PcodeOp.CAST: return inputHigh(high, d.getInput(0), seen);
				case PcodeOp.MULTIEQUAL:
					for (Varnode x : d.getInputs()) if (inputHigh(high, x, seen)) return true;
					return false;
				case PcodeOp.INDIRECT: {
					// A5 across a call: a callee that returns 8 bytes gives it as the call's own output
					// (SUBPIECE of the CALL), not here. Otherwise it is undefined after the call, or the
					// caller's own from before (SPRAB89B 3.2, 3.7): no result the function computed.
					Address at = d.getSeqnum().getTarget();
					for (Iterator<PcodeOpAST> it = high.getPcodeOps(at); it.hasNext();)
						if (it.next().getOpcode() == PcodeOp.CALL) return true;
					return inputHigh(high, d.getInput(0), seen);
				}
				default: return false;
			}
		}

		static boolean ownsHighHalf(HighFunction high) {
			boolean any = false;
			for (Iterator<PcodeOpAST> it = high.getPcodeOps(); it.hasNext();) {
				PcodeOpAST op = it.next();
				if (op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() < 2) continue;
				any = true;
				Varnode v = op.getInput(1);
				PcodeOp def = v.getDef();
				if (v.getSize() != 8 || def == null) return false;
				Varnode hi = def.getOpcode() == PcodeOp.PIECE ? def.getInput(0) : null;
				if (hi == null) continue;
				if (hi.isInput()) return false;
				PcodeOp hd = hi.getDef();
				if (hd == null || hd.getOpcode() == PcodeOp.CALL || hd.getOpcode() == PcodeOp.CALLIND ||
					hd.getOpcode() == PcodeOp.INDIRECT) return false;
			}
			return any;
		}
	}
}
