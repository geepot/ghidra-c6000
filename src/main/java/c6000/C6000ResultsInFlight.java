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
import java.util.LinkedList;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.Varnode;

/**
 * What is in flight where control comes in or may leave, for a late result that staging wants to hold
 * (C6000SamePacketHazardAnalyzer.lateReads, issue #152). Each answer is a proof; no answer keeps the warning.
 */
final class C6000ResultsInFlight {
	/** Cycles looked back for a result still in flight: the longest delay is nine slots (SPRUFE8B Table 3-8, 4.2). */
	private static final int BACK = 10;
	private static final int LANDS = 1 + C6000CallAnalyzer.DELAY_CYCLES;

	private C6000ResultsInFlight() {}

	/**
	 * Control comes in at {@code path[k]} between {@code path[w]}, whose late result {@code register} waits, and
	 * {@code path[j]}, behind which it is committed. The writers on the other ways in, one for each jump there, where
	 * every such jump brings a result for the same register that lands in the same cycle: held the same way, the one
	 * commit is right on every path (a loop that loads its next element in its branch's delay slots). Null where that
	 * is not shown.
	 */
	static List<Instruction> carried(Program program, C6000CallAnalyzer.Walker walker, List<Instruction> path, int[] cycles,
			int w, int k, int j, Varnode register, int delay) {
		Address at = path.get(k).getMinAddress();
		if (k == 0 || cycles[k] == cycles[k - 1] || entry(program, at)) return null;
		int land = cycles[w] + delay - cycles[k];
		if (land < 0) return null;
		for (int i = 0; i <= j; i++) {
			// Another result for the register: one that lands from w's issue on, or any write behind the label.
			if (i != w && writes(path.get(i), register) && (i >= k || cycles[i] + delay(path.get(i)) >= cycles[w])) return null;
			// Another way in just before w may bring one too.
			if (i <= w && cycles[w] - cycles[i] <= C6000CallAnalyzer.DELAY_CYCLES && entered(program, path.get(i))) return null;
		}
		List<Instruction> writers = new ArrayList<>();
		for (var ref : program.getReferenceManager().getReferencesTo(at)) {
			if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
			Instruction writer = carrier(program, walker, program.getListing().getInstructionAt(ref.getFromAddress()), at, register, land);
			if (writer == null) return null;
			if (!writers.contains(writer)) writers.add(writer);
		}
		return writers.isEmpty() ? null : writers;
	}

	/**
	 * The instruction in {@code jump}'s delay slots that writes {@code register} and lands {@code land} cycles after
	 * {@code to}, where the jump goes. Null unless it runs whenever the jump goes, and, where the jump does not go, does
	 * not run: there nothing would commit it.
	 */
	private static Instruction carrier(Program program, C6000CallAnalyzer.Walker walker, Instruction jump, Address to, Varnode register, int land) {
		// BDEC and BPOS may fall through whatever their predicate says (SPRUFE8B 4.2.6): there nothing would commit it.
		if (jump == null || C6000SamePacketHazardAnalyzer.counter(jump) != null || C6000PacketStagingAnalyzer.inert(jump) || C6000PacketStagingAnalyzer.landing(jump)) return null;
		var flow = C6000PacketStagingAnalyzer.flow(jump);
		Address[] targets = C6000PacketStagingAnalyzer.hardware(jump).getDefaultFlows();
		if (!flow.isJump() || flow.isComputed() || flow.isCall() || flow.isTerminal() || targets.length != 1 || !targets[0].equals(to)) return null;
		var functions = program.getFunctionManager();
		if (functions.getFunctionContaining(to) == null || !functions.getFunctionContaining(to).equals(functions.getFunctionContaining(jump.getMinAddress()))) return null;
		List<Instruction> run = around(program, walker, jump, LANDS);
		if (run == null) return null;
		int[] cycles = walker.issueCycles(run);
		int b = run.indexOf(jump), found = -1;
		for (int i = 0; i < run.size(); i++) {
			Instruction insn = run.get(i);
			if (i != b && transfer(insn) || C6000PacketStagingAnalyzer.landing(insn) || untimed(program, insn)) return null;
			if (cycles[i] < cycles[b] || !writes(insn, register)) continue;
			if (cycles[i] + delay(insn) != cycles[b] + LANDS + land) continue;
			if (found >= 0) return null;
			found = i;
		}
		if (found < 0) return null;
		Instruction writer = run.get(found);
		Instruction hardware = C6000PacketStagingAnalyzer.hardware(writer);
		if (C6000CallAnalyzer.exactResultDelay(hardware) <= 0 || C6000SamePacketHazardAnalyzer.floating(writer) ||
			C6000SamePacketHazardAnalyzer.movedAway(writer) ||
			C6000SamePacketHazardAnalyzer.lateWrites(writer).stream().noneMatch(register::equals)) return null;
		String goes = C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(jump)), runs = C6000CallAnalyzer.predicate(hardware);
		if (goes != null && !goes.equals(runs)) return null;
		Register flag = goes == null ? null : program.getRegister(goes.replace("!", ""));
		Varnode tested = flag == null ? null : new Varnode(flag.getAddress(), flag.getMinimumByteSize());
		for (int i = 0; i < run.size(); i++) {
			Instruction insn = run.get(i);
			// Code that comes in on the way would run the writer without the jump, or bring results of its own;
			// what it brings further back has landed.
			if (i <= found && cycles[b] - cycles[i] <= BACK && entered(program, insn)) return null;
			int lands = cycles[i] + delay(insn);
			if (i != found && writes(insn, register) && lands >= cycles[found]) return null;
			// The jump and the writer test one value: nothing lands between the two reads (SPRUFE8B 3.6).
			if (tested != null && writes(insn, tested) && lands >= cycles[b] && lands < cycles[found]) return null;
		}
		return writer;
	}

	/**
	 * Whether {@code writer} never issues while {@code branch} is in flight, though it stands in the branch's delay
	 * slots in address order: other branches, issued before it on every way, land first and take control elsewhere
	 * (a one-cycle loop entered with a branch in each of the cycles before it).
	 */
	static boolean landsFirst(Program program, C6000CallAnalyzer.Walker walker, Instruction branch, Instruction writer) {
		List<Instruction> run = around(program, walker, branch, 0);
		if (run == null) return false;
		int[] cycles = walker.issueCycles(run);
		int b = run.indexOf(branch);
		List<Flight> flights = new ArrayList<>();
		for (int i = 0; i < run.size(); i++) {
			Instruction insn = run.get(i);
			if (cycles[b] - cycles[i] > C6000CallAnalyzer.DELAY_CYCLES) continue;
			if (untimed(program, insn) || entered(program, insn)) return false;
			if (transfer(insn)) flights.add(new Flight(insn, cycles[i] + LANDS, i == b));
		}
		Instruction next = run.get(run.size() - 1);
		int busy = 1;
		for (int i = run.size() - 1; i >= 0 && cycles[i] == cycles[b]; i--) busy = Math.max(busy, length(program, run.get(i)));
		return clear(program, after(program, next), cycles[b] + 1, busy - 1, flights, writer);
	}

	/** A branch issued and not landed; {@code goes}: it is the one asked about, taken by assumption. */
	private record Flight(Instruction branch, int lands, boolean goes) {
		boolean sure() { return goes || C6000SamePacketHazardAnalyzer.counter(branch) == null &&
			C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(branch)) == null; }
	}

	/** Run from {@code at} in {@code cycle}, with {@code idle} NOP cycles left, until the branch asked about lands: writer never issues. */
	private static boolean clear(Program program, Address at, int cycle, int idle, List<Flight> flights, Instruction writer) {
		List<Flight> now = flights.stream().filter(f -> f.lands() == cycle).toList();
		if (now.stream().anyMatch(Flight::goes)) return true;
		if (now.size() > 1) return false;
		List<Flight> left = new ArrayList<>(flights);
		left.removeAll(now);
		if (!now.isEmpty()) {
			Address[] targets = C6000PacketStagingAnalyzer.hardware(now.get(0).branch()).getDefaultFlows();
			if (targets.length != 1 || !clear(program, targets[0], cycle, 0, left, writer)) return false;
			if (now.get(0).sure()) return true;
		}
		if (idle > 0) return clear(program, at, cycle + 1, idle - 1, left, writer);
		int busy = 1;
		for (int n = 0; ; n++) {
			Instruction insn = at == null ? null : program.getListing().getInstructionAt(at);
			if (insn == null || n == 8 || insn.equals(writer) || untimed(program, insn)) return false;
			if (transfer(insn)) left.add(new Flight(insn, cycle + LANDS, false));
			busy = Math.max(busy, length(program, insn));
			at = after(program, insn);
			try {
				if (!C6000ExecutionPackets.parallelWithNext(program, insn)) break;
			}
			catch (MemoryAccessException unavailable) {
				return false;
			}
		}
		return clear(program, at, cycle + 1, busy - 1, left, writer);
	}

	/**
	 * The instructions in address order from {@link #BACK} cycles before {@code middle} to its packet's end, and on to
	 * {@code ahead} cycles after its issue; null where they do not follow on one another.
	 */
	private static List<Instruction> around(Program program, C6000CallAnalyzer.Walker walker, Instruction middle, int ahead) {
		var listing = program.getListing();
		LinkedList<Instruction> run = new LinkedList<>(List.of(middle));
		for (Instruction first = middle; ; ) {
			Address end = first.getMinAddress().previous();
			if (end != null && header(program, end.getNewAddress(end.getOffset() & ~3))) end = end.subtract(4);
			Instruction before = end == null ? null : listing.getInstructionContaining(end);
			if (before == null) return null;
			run.addFirst(first = before);
			int[] cycles = walker.issueCycles(run);
			if (cycles[run.indexOf(middle)] - cycles[0] > BACK) break;
		}
		while (true) {
			Address next = after(program, run.getLast());
			Instruction behind = next == null ? null : listing.getInstructionAt(next);
			if (behind == null) return ahead == 0 && run.getLast() != middle ? run : null;
			run.addLast(behind);
			int[] cycles = walker.issueCycles(run);
			int since = cycles[run.size() - 1] - cycles[run.indexOf(middle)];
			if (since > 0 && since >= ahead) {
				run.removeLast();
				return new ArrayList<>(run);
			}
		}
	}

	private static Address after(Program program, Instruction insn) {
		Address next = insn.getMaxAddress().next();
		return next != null && header(program, next) ? next.add(4) : next;
	}

	/** A fetch packet's header is at {@code at}, listed or not. */
	private static boolean header(Program program, Address at) {
		try {
			return (at.getOffset() & 31) == 28 && program.getMemory().getInt(at) >>> 28 == 0xe;
		}
		catch (MemoryAccessException unavailable) {
			return false;
		}
	}

	/** Control comes in at {@code insn} other than from the instruction before it. */
	private static boolean entered(Program program, Instruction insn) {
		if (entry(program, insn.getMinAddress())) return true;
		for (var ref : program.getReferenceManager().getReferencesTo(insn.getMinAddress()))
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return true;
		return false;
	}

	private static boolean entry(Program program, Address at) {
		return program.getFunctionManager().getFunctionAt(at) != null || program.getSymbolTable().isExternalEntryPoint(at);
	}

	private static boolean transfer(Instruction insn) {
		return C6000SamePacketHazardAnalyzer.transfer(insn);
	}

	private static boolean writes(Instruction insn, Varnode register) {
		return C6000SamePacketHazardAnalyzer.overlap(C6000SamePacketHazardAnalyzer.writes(insn), Set.of(register)) != null;
	}

	private static int delay(Instruction insn) {
		return C6000CallAnalyzer.resultDelay(C6000PacketStagingAnalyzer.hardware(insn));
	}

	private static int length(Program program, Instruction insn) {
		try {
			Integer cycles = C6000ExecutionPackets.cycles(program, C6000PacketStagingAnalyzer.hardware(insn));
			return cycles == null ? 1 : cycles;
		}
		catch (MemoryAccessException unavailable) {
			return 1;
		}
	}

	private static boolean untimed(Program program, Instruction insn) {
		try {
			return C6000ExecutionPackets.cycles(program, C6000PacketStagingAnalyzer.hardware(insn)) == null;
		}
		catch (MemoryAccessException unavailable) {
			return true;
		}
	}
}
