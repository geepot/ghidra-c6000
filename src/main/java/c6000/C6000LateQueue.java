// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Results in flight into one register or register pair (SPRUFE8B 3.4: a load is written in E5, so loads into one register in
 * successive cycles give it one value after the other). One held write per register cannot show that. Here every late write
 * of such a run is held, each in a shared C6000_HOLD register, and each word is committed where no instruction in between
 * reads or writes it out of turn: every reader then has the hardware's value. Only on code that runs straight from the first
 * of the writes to the last landing, with every access to the register timed; anything else keeps its warning.
 *
 * Words count apart: a double-precision result writes its low word one cycle before its high word, and a double-precision
 * reader reads them in different cycles (Table 3-8, 4.2.7-4.2.16). A floating-point instruction that writes or reads a word
 * in flight starts such a run too, also with one result; C6000SamePacketHazardAnalyzer.late makes no claim about it.
 */
final class C6000LateQueue {
	private static final int SLOTS = 7;
	/** Double results whose low word lands one cycle before the high one (SPRUFE8B 4.2.7, 4.2.9, 4.2.11, 4.2.13-4.2.16). */
	private static final Set<String> SPLIT = Set.of("SPDP", "ABSDP", "RCPDP", "RSQRDP", "INTDP", "INTDPU", "MPYSP2DP", "ADDDP", "SUBDP", "MPYSPDP",
		"MPYDP", "MPYID");
	/** They read the low words in E1, the high ones in E2 (4.2.10, 4.2.11). */
	private static final Set<String> LOW_FIRST = Set.of("ADDDP", "SUBDP", "CMPEQDP", "CMPGTDP", "CMPLTDP");

	/** A late write held in {@code slot} from {@code writer}; {@code committers}: behind which instruction each word is written. */
	record Held(Instruction writer, int[] registers, Instruction[] committers, int slot) {}

	/** A read of {@code register}, or a write to it, that comes while the result of {@code writer} is in flight and is not modelled. */
	record Unheld(Instruction reader, Instruction writer, int register, int late, String why) {}

	/** One word of a late result: written by {@code path[at]}, the first cycle that reads it is {@code lands + 1}. */
	private record Write(int at, int lands, int word) {}

	private C6000LateQueue() {}

	/** The held writes of {@code function}; {@code commits} says how many commits an instruction carries already, for writes not among them. */
	static List<Held> plan(Program program, Function function, Map<Address, Map<Address, Integer>> commits, TaskMonitor monitor) throws CancelledException {
		List<Held> held = new ArrayList<>();
		if (program.getRegister("c_defer_slot") != null) scan(program, function, commits, held, null, monitor);
		return held;
	}

	/** The reads a floating-point instruction takes part in that no plan serves. */
	static List<Unheld> unheld(Program program, Function function, TaskMonitor monitor) throws CancelledException {
		List<Unheld> found = new ArrayList<>();
		scan(program, function, new HashMap<>(), new ArrayList<>(), found, monitor);
		return found;
	}

	private static void scan(Program program, Function function, Map<Address, Map<Address, Integer>> commits, List<Held> held, List<Unheld> unheld,
			TaskMonitor monitor) throws CancelledException {
		// Writers with a reader the one waiting result per register cannot serve.
		Map<Address, Set<Integer>> wanted = new HashMap<>();
		for (var read : C6000SamePacketHazardAnalyzer.lateReads(program, function, monitor)) {
			if (!read.second() || C6000SamePacketHazardAnalyzer.overlap(Set.of(read.register()), C6000SamePacketHazardAnalyzer.reads(program, read.reader())) == null) continue;
			int[] index = C6000PacketStagingAnalyzer.index(program, read.register());
			if (index != null) for (int i : index) wanted.computeIfAbsent(read.writer().getAddress(), k -> new HashSet<>()).add(i);
		}
		var walker = new C6000CallAnalyzer.Walker(program);
		for (List<Instruction> path : C6000SamePacketHazardAnalyzer.stretches(program, function, monitor)) {
			monitor.checkCancelled();
			if (path.size() < 2) continue;
			boolean any = false;
			for (Instruction ins : path) any |= wanted.containsKey(ins.getAddress()) || C6000SamePacketHazardAnalyzer.floating(ins);
			if (!any) continue;
			int[] cycles = walker.issueCycles(path);
			List<Unheld> floating = floating(program, path, cycles);
			Map<Address, Set<Integer>> seeds = new HashMap<>();
			for (Unheld read : floating) seeds.computeIfAbsent(read.writer().getAddress(), k -> new TreeSet<>()).add(read.register());
			// Commits as late as they may come, or, where that leaves one of the runs no place, as early.
			Attempt best = null;
			for (boolean early : new boolean[] { false, true }) {
				Attempt attempt = attempt(program, path, cycles, wanted, seeds, commits, early);
				if (best == null || attempt.refused().size() < best.refused().size()) best = attempt;
				if (best.refused().isEmpty()) break;
			}
			Set<Address> done = new HashSet<>();
			for (Held one : best.held()) {
				done.add(one.writer().getAddress());
				for (Instruction committer : one.committers())
					commits.computeIfAbsent(committer.getAddress(), k -> new HashMap<>()).merge(one.writer().getAddress(), 1, Integer::sum);
			}
			held.addAll(best.held());
			Map<Address, String> why = best.refused();
			if (unheld == null) continue;
			for (Unheld read : floating) {
				// One held as before, past this reader too.
				Address commit = C6000PacketStagingAnalyzer.committed(program, read.writer(), varnode(program, read.register()));
				if (commit != null && commit.compareTo(read.reader().getAddress()) >= 0) continue;
				if (!done.contains(read.writer().getAddress()) || C6000PacketStagingAnalyzer.field(read.writer(), "c_defer_slot") == 0)
					unheld.add(new Unheld(read.reader(), read.writer(), read.register(), read.late(), why.getOrDefault(read.writer().getAddress(), "the results in flight could not all be held")));
			}
		}
	}

	/** The runs of one stretch that are held, and why the others are not, by the writer they were found from. */
	private record Attempt(List<Held> held, Map<Address, String> refused) {}

	private static Attempt attempt(Program program, List<Instruction> path, int[] cycles, Map<Address, Set<Integer>> wanted, Map<Address, Set<Integer>> seeds,
			Map<Address, Map<Address, Integer>> before, boolean early) {
		Map<Address, Map<Address, Integer>> commits = new HashMap<>();
		for (Instruction ins : path) if (before.containsKey(ins.getAddress())) commits.put(ins.getAddress(), new HashMap<>(before.get(ins.getAddress())));
		Attempt attempt = new Attempt(new ArrayList<>(), new HashMap<>());
		List<int[]> slots = new ArrayList<>();
		Set<Address> done = new HashSet<>();
		for (int i = 0; i < path.size(); i++) {
			Address writer = path.get(i).getAddress();
			Set<Integer> registers = new TreeSet<>(seeds.getOrDefault(writer, Set.of()));
			registers.addAll(wanted.getOrDefault(writer, Set.of()));
			if (registers.isEmpty() || done.contains(writer)) continue;
			List<Held> run = new ArrayList<>();
			String refused = run(program, path, cycles, i, registers.iterator().next(), commits, slots, early, run);
			if (refused != null) attempt.refused().put(writer, refused);
			for (Held one : run) {
				done.add(one.writer().getAddress());
				// Its earlier commit, for one register, is given up.
				for (var at : commits.values()) at.remove(one.writer().getAddress());
			}
			for (Held one : run)
				for (Instruction committer : one.committers())
					commits.computeIfAbsent(committer.getAddress(), k -> new HashMap<>()).merge(one.writer().getAddress(), 1, Integer::sum);
			attempt.held().addAll(run);
		}
		return attempt;
	}

	/** The longest a result is in flight. */
	private static final int LONGEST = 10;

	/**
	 * Each read that a floating-point instruction takes part in, as the reader or as a writer of the word, and that finds another value
	 * in the lifted order, where each instruction writes at its place, than on the hardware, where each result lands.
	 */
	private static List<Unheld> floating(Program program, List<Instruction> path, int[] cycles) {
		List<Unheld> found = new ArrayList<>();
		// Per word, the instructions that write it: {index, the last cycle that does not see it}.
		Map<Integer, List<int[]>> writers = new HashMap<>();
		int stop = Integer.MAX_VALUE;
		for (int j = 0; j < path.size(); j++) {
			Instruction ins = path.get(j);
			// Where an unpredicated jump, return or tail call has gone, what follows is not reached from here.
			if (cycles[j] >= stop) {
				writers.clear();
				stop = Integer.MAX_VALUE;
			}
			if (leaves(ins)) stop = Math.min(stop, cycles[j] + 6);
			if (C6000SamePacketHazardAnalyzer.movedAway(ins)) continue;
			for (var e : writers.entrySet()) {
				int now = cycles[j], reader = j;
				e.getValue().removeIf(w -> cycles[w[0]] < now - LONGEST);
				// Its packet mates' writes come after its reads; C6000SamePacketHazardAnalyzer.oldReads has those.
				List<int[]> before = e.getValue().stream().filter(w -> cycles[w[0]] < now && !apart(program, path, cycles, w[0], reader)).toList();
				if (before.isEmpty()) continue;
				int[] reads = readCycles(program, ins, e.getKey());
				if (reads == null) continue;
				boolean floats = C6000SamePacketHazardAnalyzer.floating(ins);
				List<Integer> lifted = visible(program, path, before, Integer.MAX_VALUE, false);
				for (int at : new int[] { now + reads[0], now + reads[1] }) {
					List<Integer> hardware = visible(program, path, before, at, true);
					if (same(program, path, lifted, hardware)) continue;
					int n = 0;
					while (n < lifted.size() && n < hardware.size() && lifted.get(n).equals(hardware.get(n))) n++;
					// The result that is seen too early, or the one that a later write undid.
					int w = n < lifted.size() && delay(path.get(lifted.get(n))) != 0 ? lifted.get(n) : n < hardware.size() ? hardware.get(n) : lifted.get(n);
					if (delay(path.get(w)) <= 0) break;
					if (floats || C6000SamePacketHazardAnalyzer.floating(path.get(w)) || n < hardware.size() && C6000SamePacketHazardAnalyzer.floating(path.get(hardware.get(n))))
						found.add(new Unheld(ins, path.get(w), e.getKey(), delay(path.get(w), e.getKey()), null));
					break;
				}
			}
			if (C6000SamePacketHazardAnalyzer.transfer(ins)) continue;
			Set<Integer> late = delay(ins) != 0 ? words(program, ins) : Set.of();
			for (int word : late) writers.computeIfAbsent(word, k -> new ArrayList<>()).add(new int[] { j, cycles[j] + (delay(ins) < 0 ? 3 : delay(ins, word)) });
			for (Varnode v : C6000SamePacketHazardAnalyzer.writes(ins)) {
				int[] index = v.getSize() == 4 || v.getSize() == 8 ? C6000PacketStagingAnalyzer.index(program, v) : null;
				if (index != null) for (int word : index) if (!late.contains(word)) writers.computeIfAbsent(word, k -> new ArrayList<>()).add(new int[] { j, cycles[j] });
			}
		}
		return found;
	}

	/** The writers whose value a read finds, the last one first: predicated ones, and the first that always runs. */
	private static List<Integer> visible(Program program, List<Instruction> path, List<int[]> writers, int at, boolean landing) {
		List<int[]> order = new ArrayList<>(writers.stream().filter(w -> !landing || w[1] < at).toList());
		if (landing) order.sort(java.util.Comparator.<int[]>comparingInt(w -> w[1]).thenComparingInt(w -> w[0]));
		List<Integer> seen = new ArrayList<>();
		for (int i = order.size() - 1; i >= 0; i--) {
			seen.add(order.get(i)[0]);
			if (C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(path.get(order.get(i)[0]))) == null) break;
		}
		return seen;
	}

	/** One value, whatever the predicates: the same writers, in another order only where two of them never both run. */
	private static boolean same(Program program, List<Instruction> path, List<Integer> a, List<Integer> b) {
		if (a.size() != b.size() || !a.containsAll(b)) return false;
		for (int i = 0; i < a.size(); i++)
			for (int k = i + 1; k < a.size(); k++)
				if (b.indexOf(a.get(i)) > b.indexOf(a.get(k)) && !C6000SamePacketHazardAnalyzer.never(program, path, Math.min(a.get(i), a.get(k)), Math.max(a.get(i), a.get(k)))) return false;
		return true;
	}

	/** Where {@code path[w]} runs, {@code path[j]} does not: opposite predicates, or a branch on the writer's own has gone. */
	private static boolean apart(Program program, List<Instruction> path, int[] cycles, int w, int j) {
		if (C6000SamePacketHazardAnalyzer.never(program, path, w, j)) return true;
		String predicate = C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(path.get(w)));
		if (predicate == null) return false;
		int register = Integer.parseInt(predicate.replaceAll("\\D", "")) + (predicate.contains("B") ? 32 : 0);
		for (int t = w; t >= 0 && cycles[t] + 6 > cycles[w]; t--) {
			if (C6000SamePacketHazardAnalyzer.transfer(path.get(t)) && cycles[t] + 6 <= cycles[j] && !C6000PacketStagingAnalyzer.flow(path.get(t)).isCall() &&
				predicate.equals(C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(path.get(t))))) return true;
			// The branch and the writer test one value.
			if (t < w && writes(program, path.get(t), register)) return false;
		}
		return false;
	}

	/** An unpredicated transfer that does not come back. */
	private static boolean leaves(Instruction ins) {
		if (!C6000SamePacketHazardAnalyzer.transfer(ins)) return false;
		var flow = C6000PacketStagingAnalyzer.flow(ins);
		return (flow.isJump() || flow.isTerminal()) && !flow.isConditional();
	}

	/** Holds the run of overlapping late writes that {@code path[seed]}'s to {@code register} is one of; the reason where one of them cannot be. */
	private static String run(Program program, List<Instruction> path, int[] cycles, int seed, int register,
			Map<Address, Map<Address, Integer>> commits, List<int[]> slots, boolean early, List<Held> held) {
		// Widen until no other late write to the words is in flight at either end; a pair brings its other half.
		Set<Integer> words = new TreeSet<>(Set.of(register));
		int lo = cycles[seed], hi = lo + delay(path.get(seed));
		// In a software loop only its own code follows: what lands behind it is written at its end, if that is shown to be the same.
		int back = seed, head = seed;
		while (back < path.size() && C6000PacketStagingAnalyzer.field(path.get(back), "c_spback") == 0 && !loop(path.get(back))) back++;
		while (head >= 0 && !loop(path.get(head)) && (head == seed || C6000PacketStagingAnalyzer.field(path.get(head), "c_spback") == 0)) head--;
		boolean looped = back < path.size() && head >= 0 && C6000PacketStagingAnalyzer.field(path.get(back), "c_spback") != 0 && loop(path.get(head));
		int limit = looped ? back : path.size() - 1;
		List<Write> late = new ArrayList<>();
		for (int before = -1; before != late.size();) {
			before = late.size();
			late.clear();
			for (int i = 0; i <= limit && cycles[i] <= hi; i++) {
				int delay = delay(path.get(i));
				if (delay == 0 || cycles[i] + (delay < 0 ? 3 : delay) < lo) continue;
				Set<Integer> written = words(program, path.get(i));
				if (java.util.Collections.disjoint(written, words)) continue;
				if (delay < 0) return "the delay of " + path.get(i) + " is only an estimate";
				if (written.size() > 2 || !whole(program, path.get(i), written)) return path.get(i) + " writes more than its result, or part of a register";
				words.addAll(written);
				for (int word : written) late.add(new Write(i, cycles[i] + delay(path.get(i), word), word));
				lo = Math.min(lo, cycles[i]);
				hi = Math.max(hi, cycles[i] + delay);
			}
		}
		int first = late.get(0).at(), last = first;
		while (last < limit && cycles[last + 1] <= hi) last++;
		if (last + 1 == path.size()) return "a result lands past the code that follows";
		if (looped && hi > cycles[back]) {
			String refused = pastEnd(program, path, cycles, head, back, late);
			if (refused != null) return refused;
		}
		// Control neither comes in nor leaves before every result has landed.
		for (int t = 0; t <= last; t++)
			if (C6000SamePacketHazardAnalyzer.transfer(path.get(t)) && cycles[t] + 6 > lo && cycles[t] + 6 <= hi)
				return "control can leave before the last one lands, by " + path.get(t) + " at " + path.get(t).getMinAddress();
		// What each instruction does to each word: {index, first cycle, last cycle} of a read, {index, cycle} of an immediate write.
		Map<Integer, List<int[]>> reads = new HashMap<>(), writes = new HashMap<>();
		for (int i = first; i <= last; i++) {
			Instruction ins = path.get(i);
			if (i > first && C6000SamePacketHazardAnalyzer.enteredByFlow(program, ins)) return "control can come in between, at " + ins.getMinAddress();
			// A software loop goes back behind this one (c6000.sinc SpBack).
			if (i < last && C6000PacketStagingAnalyzer.field(ins, "c_spback") != 0) return "a software loop goes back before the last one lands";
			if (untimed(program, ins)) return "the timing of " + ins + " is not known";
			Set<Integer> comesLate = delay(ins) != 0 ? words(program, ins) : Set.of();
			for (int word : words) {
				int[] read = readCycles(program, ins, word);
				boolean now = writes(program, ins, word) && !comesLate.contains(word);
				if (read == null && !now && !comesLate.contains(word)) continue;
				if (C6000SamePacketHazardAnalyzer.movedAway(ins) || C6000PacketStagingAnalyzer.field(ins, "c_hoisted") != 0) return ins + " does not run where it stands";
				if (read != null) reads.computeIfAbsent(word, k -> new ArrayList<>()).add(new int[] { i, cycles[i] + read[0], cycles[i] + read[1] });
				if (now) writes.computeIfAbsent(word, k -> new ArrayList<>()).add(new int[] { i, cycles[i] });
			}
		}
		Set<Address> mine = new HashSet<>();
		for (Write write : late) mine.add(path.get(write.at()).getAddress());
		// Each word of each result: behind every access that comes before it lands, in front of every one after.
		Map<Integer, Integer> added = new HashMap<>();
		Map<Integer, Integer> behind = new HashMap<>();
		Map<Integer, int[]> placed = new java.util.TreeMap<>();
		List<Write> order = new ArrayList<>(late);
		order.sort(java.util.Comparator.comparingInt(Write::lands).thenComparingInt(Write::at));
		Set<Long> landings = new HashSet<>();
		for (Write write : order) {
			if (!landings.add((long) write.lands() << 8 | write.word())) return "two results land in one cycle";
			int from = Math.max(write.at(), behind.getOrDefault(write.word(), -1)) + 1, to = last;
			while (cycles[to] > write.lands()) to--;
			for (int[] read : reads.getOrDefault(write.word(), List.of())) {
				if (read[1] <= write.lands() && read[2] > write.lands()) return path.get(read[0]) + " reads one register before and after it changes";
				if (read[2] <= write.lands()) from = Math.max(from, read[0]);
				else to = Math.min(to, read[0] - 1);
			}
			for (int[] now : writes.getOrDefault(write.word(), List.of())) {
				if (now[1] == write.lands()) return "two results land in one cycle";
				if (now[1] < write.lands()) {
					int end = now[0];
					while (end < last && cycles[end + 1] == cycles[now[0]]) end++;
					from = Math.max(from, end);
				}
				else to = Math.min(to, now[0] - 1);
			}
			int at = -1;
			for (int n = 0; n <= to - from && at < 0; n++) {
				int i = early ? from + n : to - n;
				if (inPlace(path.get(i)) && carried(commits, path.get(i), mine) + added.getOrDefault(i, 0) < 2) at = i;
			}
			if (at < 0) return "there is no place between the accesses for all the results";
			added.merge(at, 1, Integer::sum);
			behind.put(write.word(), at);
			placed.computeIfAbsent(write.at(), k -> new int[] { -1, -1 })[write.word() & 1] = at;
		}
		List<int[]> taken = new ArrayList<>(slots);
		List<Held> plan = new ArrayList<>();
		for (var e : placed.entrySet()) {
			Instruction writer = path.get(e.getKey());
			int[] at = e.getValue();
			boolean pair = at[0] >= 0 && at[1] >= 0;
			// c_defer_ran says whether a single register's holder ran; a pair has no such record.
			if (pair && C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(writer)) != null) return "a predicated register pair cannot be held";
			int slot = 1;
			while (slot <= SLOTS && (at[0] >= 0 && busy(taken, 2 * slot, e.getKey(), at[0]) || at[1] >= 0 && busy(taken, 2 * slot + 1, e.getKey(), at[1]))) slot++;
			if (slot > SLOTS) return "too many results are in flight at once";
			for (int half = 0; half < 2; half++) if (at[half] >= 0) taken.add(new int[] { 2 * slot + half, e.getKey(), at[half] });
			int even = words.iterator().next() & ~1;
			plan.add(new Held(writer, pair ? new int[] { even, even + 1 } : new int[] { even + (at[0] >= 0 ? 0 : 1) },
				pair ? new Instruction[] { path.get(at[0]), path.get(at[1]) } : new Instruction[] { path.get(Math.max(at[0], at[1])) }, slot));
		}
		slots.clear();
		slots.addAll(taken);
		held.addAll(plan);
		return null;
	}

	private static boolean loop(Instruction ins) {
		return C6000CallAnalyzer.baseName(ins).startsWith("SPLOOP");
	}

	/**
	 * Whether results that land behind the last cycle of a software loop's body may be written at its end; null if so. The next pass
	 * starts an initiation interval after this one (SPRUFE8B 7.7.2): it must neither read a word before the result lands there, unless
	 * it has written that word itself, nor write one that this result then overwrites. Nor may the code behind the loop, which
	 * starts the interval and the SPKERNEL's delay into the last pass, or at its end (7.9.4).
	 */
	private static String pastEnd(Program program, List<Instruction> path, int[] cycles, int head, int back, List<Write> late) {
		String no = "a software loop goes back before the last one lands";
		if (path.get(head).getScalar(0) == null) return no;
		int interval = (int) path.get(head).getScalar(0).getUnsignedValue(), start = head + 1;
		while (start < back && cycles[start] == cycles[head]) start++;
		int after = interval;
		for (int i = back; i > start && cycles[i] == cycles[back]; i--)
			if (C6000CallAnalyzer.baseName(path.get(i)).startsWith("SPKERNEL") && path.get(i).getScalar(0) != null && interval >= 1 && interval <= 14)
				after += C6000LoopBuffer.fetchDelay(interval, (int) path.get(i).getScalar(0).getUnsignedValue());
		after = Math.min(after, cycles[back] - cycles[start] + 1);
		for (Write write : late) {
			if (write.lands() <= cycles[back]) continue;
			int own = Integer.MAX_VALUE;
			for (int i = start; i <= back; i++) {
				if (firstPass(path.get(i)) || !writes(program, path.get(i), write.word())) continue;
				int lands = cycles[i] + (delay(path.get(i)) == 0 ? 0 : delay(path.get(i), write.word()));
				if (lands + interval <= write.lands()) return no + ", and " + path.get(i) + " at " + path.get(i).getMinAddress() + " writes the register in the next pass before that";
				if (C6000CallAnalyzer.predicate(C6000PacketStagingAnalyzer.hardware(path.get(i))) == null) own = Math.min(own, lands);
			}
			for (int i = start; i <= back; i++) {
				int[] read = readCycles(program, path.get(i), write.word());
				if (read != null && !firstPass(path.get(i)) && cycles[i] + read[0] <= own && cycles[i] + read[0] + interval <= write.lands()) return no + ", and " + path.get(i) + " at " + path.get(i).getMinAddress() + " reads the register in the next pass before that";
			}
			for (int i = back + 1; i < path.size() && after + cycles[i] - cycles[back] - 1 <= write.lands() - cycles[start]; i++) {
				int[] read = readCycles(program, path.get(i), write.word());
				if (read != null || writes(program, path.get(i), write.word())) return no + ", and " + path.get(i) + " at " + path.get(i).getMinAddress() + " uses the register before that";
			}
		}
		return null;
	}

	/** Masked by SPMASK: it runs in the loop's first pass only (SPRUFE8B 7.11). */
	private static boolean firstPass(Instruction ins) {
		return C6000SamePacketHazardAnalyzer.movedAway(ins) || C6000PacketStagingAnalyzer.field(ins, "c_spmasked") != 0;
	}

	/** The p-code of {@code ins}, and a commit behind it, runs where it stands, on every pass of a software loop. */
	private static boolean inPlace(Instruction ins) {
		for (String elsewhere : new String[] { "c_spmoved", "c_spmasked", "c_spsave", "c_hoisted", "c_hoist" })
			if (C6000PacketStagingAnalyzer.field(ins, elsewhere) != 0) return false;
		return true;
	}

	/** Commits {@code ins} carries for writers other than {@code mine}, whose own are given up. */
	private static int carried(Map<Address, Map<Address, Integer>> commits, Instruction ins, Set<Address> mine) {
		int n = 0;
		for (var e : commits.getOrDefault(ins.getAddress(), Map.of()).entrySet()) if (!mine.contains(e.getKey())) n += e.getValue();
		return n;
	}

	/** A writer's hold comes before a commit on the same instruction, so the ends count too. */
	private static boolean busy(List<int[]> taken, int slot, int from, int to) {
		for (int[] t : taken) if (t[0] == slot && t[1] <= to && from <= t[2]) return true;
		return false;
	}

	/** The delay slots of {@code ins}' result; -1 where that is only an estimate; 0 for a transfer. */
	private static int delay(Instruction ins) {
		return C6000SamePacketHazardAnalyzer.transfer(ins) ? 0 : C6000CallAnalyzer.exactResultDelay(C6000PacketStagingAnalyzer.hardware(ins));
	}

	/** The delay slots of one word of {@code ins}' result. */
	private static int delay(Instruction ins, int word) {
		int delay = delay(ins);
		return delay > 0 && (word & 1) == 0 && SPLIT.contains(operation(ins)) ? delay - 1 : delay;
	}

	private static String operation(Instruction ins) {
		String name = C6000CallAnalyzer.baseName(C6000PacketStagingAnalyzer.hardware(ins));
		int dot = name.indexOf('.');
		return dot < 0 ? name : name.substring(0, dot);
	}

	private static Varnode varnode(Program program, int word) {
		return new Varnode(program.getRegister((word >= 32 ? "B" : "A") + (word & 31)).getAddress(), 4);
	}

	/** The general registers {@code ins} writes with its result, not a load's updated base. */
	private static Set<Integer> words(Program program, Instruction ins) {
		Set<Integer> words = new TreeSet<>();
		if (C6000SamePacketHazardAnalyzer.transfer(ins)) return words;
		for (Varnode v : C6000SamePacketHazardAnalyzer.lateWrites(ins))
			for (int word = 0; word < 64; word++) if (C6000SamePacketHazardAnalyzer.overlap(Set.of(v), Set.of(varnode(program, word))) != null) words.add(word);
		return words;
	}

	private static boolean writes(Program program, Instruction ins, int word) {
		return C6000SamePacketHazardAnalyzer.overlap(C6000SamePacketHazardAnalyzer.writes(ins), Set.of(varnode(program, word))) != null;
	}

	/** The first and last cycle after its issue in which {@code ins} reads {@code word}; null if it does not. */
	private static int[] readCycles(Program program, Instruction ins, int word) {
		Varnode v = varnode(program, word);
		if (C6000SamePacketHazardAnalyzer.overlap(C6000SamePacketHazardAnalyzer.reads(program, ins), Set.of(v)) == null) return null;
		String op = operation(ins);
		boolean high = (word & 1) == 1, multiplies = op.equals("MPYDP") || op.equals("MPYSPDP");
		if (!LOW_FIRST.contains(op) && !multiplies && !op.equals("MPYI") && !op.equals("MPYID"))
			// Table 4-35 marks a second read cycle for MPYSP2DP, its own page and Table 4-21 do not: either way.
			return new int[] { 0, op.equals("MPYSP2DP") ? 1 : 0 };
		Instruction hardware = C6000PacketStagingAnalyzer.hardware(ins);
		String predicate = C6000CallAnalyzer.predicate(hardware);
		int from = Integer.MAX_VALUE, to = -1;
		if (predicate != null && predicate.replace("!", "").equals((word >= 32 ? "B" : "A") + (word & 31))) from = to = 0;
		for (int operand = 0; operand < 2; operand++) {
			// A pair's operand objects do not name both of its registers; its text does.
			String text = hardware.getDefaultOperandRepresentation(operand);
			if (text == null || !java.util.Arrays.asList(text.split("[^AB0-9]+")).contains((word >= 32 ? "B" : "A") + (word & 31))) continue;
			int a = 0, b = 3;
			if (LOW_FIRST.contains(op)) a = b = high ? 1 : 0;
			else if (op.equals("MPYSPDP")) { a = operand == 1 && high ? 1 : 0; b = operand == 1 && !high ? 0 : 1; }
			// src1: low E1 and E2, high E3 and E4; src2: low E1 and E3, high E2 and E4 (Table 4-19).
			else if (op.equals("MPYDP")) { a = operand == 0 ? high ? 2 : 0 : high ? 1 : 0; b = operand == 0 ? high ? 3 : 1 : high ? 3 : 2; }
			from = Math.min(from, a);
			to = Math.max(to, b);
		}
		return to < 0 ? new int[] { 0, 3 } : new int[] { from, to };
	}

	private static boolean overlaps(Register r, Varnode v) {
		return r.getAddress().getAddressSpace().equals(v.getAddress().getAddressSpace()) &&
			C6000SamePacketHazardAnalyzer.overlap(Set.of(new Varnode(r.getAddress(), r.getMinimumByteSize())), Set.of(v)) != null;
	}

	/** Its result is one whole register or one pair, and it writes no part of it at once. */
	private static boolean whole(Program program, Instruction ins, Set<Integer> written) {
		if (written.size() == 2 && (written.iterator().next() & 1) != 0) return false;
		for (Varnode v : C6000SamePacketHazardAnalyzer.lateWrites(ins)) if (v.getOffset() < 0x2000 && v.getSize() != 4 && v.getSize() != 8) return false;
		Instruction hardware = C6000PacketStagingAnalyzer.hardware(ins);
		if (C6000CallAnalyzer.Walker.loadDestination(hardware) == null) return true;
		String memory = hardware.getDefaultOperandRepresentation(0);
		if (memory == null || !memory.contains("++") && !memory.contains("--")) return true;
		for (Object part : hardware.getOpObjects(0)) if (part instanceof Register r) for (int word : written) if (overlaps(r, varnode(program, word))) return false;
		return true;
	}

	/** Its cycles are not known; a loop's own SPMASK and SPKERNEL only accompany a packet. */
	private static boolean untimed(Program program, Instruction ins) {
		String name = C6000CallAnalyzer.baseName(ins);
		if (name.startsWith("SPMASK") || name.startsWith("SPKERNEL")) return false;
		try {
			return C6000ExecutionPackets.cycles(program, C6000PacketStagingAnalyzer.hardware(ins)) == null;
		}
		catch (MemoryAccessException e) {
			return true;
		}
	}
}
