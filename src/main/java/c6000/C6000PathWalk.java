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

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;

/**
 * Which of some general registers a function reads, from a point on, before writing them, on the paths
 * the hardware can take. C6000 Prototypes asks it what a caller does with a call's result, C6000 Predicate
 * Drops what reads the old value where a predicated instruction does not run.
 * <p>
 * The search follows the hardware instructions (a row the lifting moved is taken as the instruction it
 * holds) in hardware order (SPRUFE8B 3, 4):
 * <ul>
 * <li>an execute packet reads before it writes, and a write ends a register's old value when its
 * packet ends, and only a single-cycle write sure to run (a multi-cycle one lands later);</li>
 * <li>a predicated instruction runs as its predicate register's value on the path says (SPRUFE8B 3.6,
 * read at E1); where that value is not known, the search splits on it and keeps it while the register
 * is not written. A write of a predicate register with delay slots (TI's tables) leaves its old value
 * through them, then nothing is known of it; where the writer's delay is not known nothing is known of
 * it until the write can have landed, counted in cycles (C6000ExecutionPackets.cycles; NOPs a branch cuts short
 * count as far as they run). An
 * instruction reads its predicate register whether it runs or not;</li>
 * <li>a native branch's delay slots run, then it transfers (SPRUFE8B 3.4); a branch inside another's
 * window is not followed;</li>
 * <li>a latched branch records whether it is taken and its landing transfers then (C6000 Nested Branch
 * Lifting, c6000.sinc Land);</li>
 * <li>calls, returns and jumps out of the function read and write what the client's {@link Rules}
 * say; a call leaves nothing known of the predicate registers (they are caller-saved, SPRAB89B 3.2).
 * Code runs on into whatever follows, inside the function's body or not.</li>
 * </ul>
 * What the search cannot follow (a computed jump, a loop that is not bounded, a nested window, too many states)
 * ends it without an answer.
 */
final class C6000PathWalk {
	/** What calls, returns and jumps out of the function read and write, as masks of {@link #gpr}. */
	interface Rules {
		/** What a call to {@code callee} (null where not known) at {@code site} reads. */
		long callReads(Instruction site, Address callee);

		/** What a call to {@code callee} at {@code site} surely writes when it runs. */
		long callWrites(Instruction site, Address callee);

		/** What a return reads. */
		long returnReads();

		/** What a jump out of the function to {@code target} reads: a tail call, then the return. */
		long exitReads(Address target);
	}

	/** The predicate registers (SPRUFE8B 3.6, Table 3-9), in the order of a path's facts about them. */
	static final List<String> PREDICATES = List.of("A0", "A1", "A2", "B0", "B1", "B2");
	static final int TAKEN = 1, NOT_TAKEN = 2, BOTH = 3;
	/** A fact about a predicate register: nothing known, zero, nonzero. */
	static final int UNKNOWN = 0, ZERO = 1, NONZERO = 2;
	private static final int NEVER = 0, SURE = 1, MAYBE = 2;
	/** Cycles after a multi-cycle write of a predicate register during which it may still change, where the
	 * writer's delay is not known: the longest delay of a C674x instruction (MPYDP, 9 delay slots, SPRUFE8B 4.3). */
	private static final int HOLD = 10;

	/**
	 * One point of a search: the next instruction, the registers still tracked, writes that end them
	 * when the packet ends, the facts (2 bits per predicate register), each latch's decision (2 bits:
	 * 0 not set on this path), cycles each predicate register may still change in (4 bits) and, above
	 * bit 32, cycles until a write with a known delay lands in it (4 bits), and the
	 * native branch whose window this is in, with its slots left and its decision; and registers tracked
	 * only from the next packet on (a packet reads before it writes: its other members
	 * read the old value whether or not the instruction the search is about runs).
	 */
	record State(Address at, long live, long pending, int facts, int latches, long hold, Address branch, int slots,
			int decision, long arm, Late late) {
		State(Address at, long live, long pending, int facts, int latches, long hold, Address branch, int slots,
				int decision, long arm) {
			this(at, live, pending, facts, latches, hold, branch, slots, decision, arm, Late.NONE);
		}

		State(Address at, long live, long pending, int facts, int latches, long hold, Address branch, int slots,
				int decision) {
			this(at, live, pending, facts, latches, hold, branch, slots, decision, 0);
		}

		State at(Address a, long l) {
			return new State(a, l, 0, facts, latches, hold, null, 0, 0, 0, late);
		}
	}

	/**
	 * Writes still in flight: {@code q[k]} lands after k + 1 more cycles. A result with d delay slots is seen
	 * by the instructions d + 1 cycles after its own (SPRUFE8B 4.2: a load's in E5, four delay slots).
	 */
	record Late(long q0, long q1, long q2, long q3, long q4) {
		static final Late NONE = new Late(0, 0, 0, 0, 0);

		/** {@code regs} written {@code delay} (1 to 4) delay slots from now. */
		Late add(int delay, long regs) {
			return switch (delay) {
				case 1 -> new Late(q0, q1 | regs, q2, q3, q4);
				case 2 -> new Late(q0, q1, q2 | regs, q3, q4);
				case 3 -> new Late(q0, q1, q2, q3 | regs, q4);
				case 4 -> new Late(q0, q1, q2, q3, q4 | regs);
				default -> this;
			};
		}

		/** One cycle on: what lands now is q0. */
		Late tick() {
			return new Late(q1, q2, q3, q4, 0);
		}
	}

	/** A search's start where no window is open and nothing is known. */
	static State start(Address at, long live) {
		return new State(at, live, 0, 0, 0, 0, null, 0, 0);
	}

	private static final Map<String, Long> GPR = new HashMap<>();
	static {
		for (int i = 0; i < 32; i++) {
			GPR.put("A" + i, 1L << i);
			GPR.put("B" + i, 1L << (32 + i));
		}
	}

	/** The general registers in {@code names} as a mask (pairs and their halves alike). */
	static long gpr(String... names) {
		long m = 0;
		for (String n : names)
			for (String part : n.split("[_:]")) m |= GPR.getOrDefault(part, 0L);
		return m;
	}

	static long gpr(Register r) {
		return r == null ? 0 : gpr(r.getName());
	}

	static long gpr(Object[] objects) {
		long m = 0;
		for (Object o : objects) if (o instanceof Register r) m |= gpr(r);
		return m;
	}

	private static long gpr(Program program, Varnode v) {
		if (v == null || !v.isRegister()) return 0;
		return gpr(program.getRegister(v.getAddress(), v.getSize()));
	}

	static int fact(int facts, int p) {
		return (facts >>> (2 * p)) & 3;
	}

	static int withFact(int facts, int p, int f) {
		return (facts & ~(3 << (2 * p))) | (f << (2 * p));
	}

	private static int latchOf(int latches, int t) {
		return (latches >>> (2 * t)) & 3;
	}

	private static int withLatch(int latches, int t, int d) {
		return (latches & ~(3 << (2 * t))) | (d << (2 * t));
	}

	private static boolean held(long hold, int p) {
		return ((hold >>> (4 * p)) & 15) != 0;
	}

	/** {@code hold} with predicate {@code p} held for at least {@code cycles} cycles. */
	private static long holdFor(long hold, int p, int cycles) {
		long n = Math.max((hold >>> (4 * p)) & 15, cycles);
		return hold & ~(15L << (4 * p)) | n << (4 * p);
	}

	/** {@code hold} with a write landing in predicate {@code p} after {@code cycles} cycles (the later one). */
	private static long landsIn(long hold, int p, int cycles) {
		return holdFor(hold >>> 32, p, cycles) << 32 | hold & 0xffffffffL;
	}

	/** Whether a BNOP's own NOPs fill all five delay slots (SPRUFE8B 3.4: BNOP's count, 5 for Sbu8/Sbu8c). */
	private boolean nopsFillSlots(Instruction hw) {
		try {
			return C6000ExecutionPackets.bnopCount(program, hw) >= 5;
		}
		catch (IllegalArgumentException | MemoryAccessException e) {
			return false;
		}
	}

	/** Whether row {@code y}'s one flow is the target its hardware instruction {@code hw} encodes. */
	private static boolean ownTarget(Instruction y, Instruction hw) {
		Address[] flows = y.getFlows();
		if (flows.length != 1 || hw.getNumOperands() == 0) return false;
		Address t = hw.getAddress(0);
		if (t == null && hw.getScalar(0) != null) t = hw.getAddress().getNewAddress(hw.getScalar(0).getUnsignedValue());
		return flows[0].equals(t);
	}

	/** Longer than any result is in flight. */
	private static final int LONG = 15;

	/** The cycles {@code hw} holds its execute packet (C6000ExecutionPackets.cycles); one where that is not timed. */
	private int cycles(Instruction hw) throws MemoryAccessException {
		Integer n = C6000ExecutionPackets.cycles(program, hw);
		return n == null ? 1 : n;
	}

	/** A fetch packet's header: it is no member of an execute packet and takes no cycle (SPRUFE8B 3.10.2). */
	private static boolean header(Instruction y) {
		return C6000CallAnalyzer.baseName(y).startsWith("CPKT");
	}

	/** The cycles the execute packet that ends with {@code last} takes: the longest of its members. */
	private int packetCycles(Instruction last) throws MemoryAccessException {
		int n = 1;
		for (Instruction x = last; x != null; ) {
			n = Math.max(n, cycles(C6000PacketStagingAnalyzer.hardware(x)));
			Instruction before = program.getListing().getInstructionBefore(x.getAddress());
			if (before != null && header(before)) before = program.getListing().getInstructionBefore(before.getAddress());
			if (before == null || x.getAddress().subtract(before.getMaxAddress()) > 5 || !C6000ExecutionPackets.parallelWithNext(program, before)) break;
			x = before;
		}
		return n;
	}

	/** Cycles from the packet of {@code from} up to the packet that ends with {@code last}, which follows it in the listing. */
	private int cyclesBefore(Instruction from, Instruction last) throws MemoryAccessException {
		int n = 0;
		for (Instruction x = from; x != null && x.getAddress().compareTo(last.getAddress()) < 0; x = program.getListing().getInstructionAfter(x.getAddress()))
			if (!header(x) && !C6000ExecutionPackets.parallelWithNext(program, x)) n += packetCycles(x);
		return n;
	}

	/**
	 * The cycles of the {@code n}-cycle packet ending with {@code y} that run before landing {@code k} (1 or 2) behind it: six from
	 * the issue of the branch that sets its latch (SPRUFE8B 3.4), less the packets in between. {@code n} where there is no such
	 * landing; 0 where that branch is not the one straight before it, or control comes in between the two.
	 */
	private int cut(Instruction y, int k, int n) throws MemoryAccessException {
		if (C6000PacketStagingAnalyzer.field(y, "c_land" + k) == 0) return n;
		int t = C6000PacketStagingAnalyzer.field(y, "c_land" + k + "_t"), rows = 0;
		for (Instruction x = y; x != null && rows < 48; x = program.getListing().getInstructionBefore(x.getAddress()), rows++) {
			if (x != y && C6000PacketStagingAnalyzer.field(x, "c_inert_wrap") != 0 && C6000PacketStagingAnalyzer.field(x, "c_latch_t") == t) {
				int left = 1 + C6000CallAnalyzer.DELAY_CYCLES - cyclesBefore(x, y);
				return left < 1 || left > n ? 0 : left;
			}
			if (C6000SamePacketHazardAnalyzer.enteredByFlow(program, x)) return 0;
		}
		return 0;
	}

	/** What time changes on a path: values that end, facts that lapse, results on their way. */
	private record Clock(long live, int facts, long hold, Late late) {
		/**
		 * After {@code min} to {@code max} cycles. A fact lasts until its register's write lands; where that may or may not have
		 * happened nothing is known until it must have.
		 */
		Clock after(int min, int max) {
			long l = live, h = 0;
			int f = facts;
			Late t = late;
			for (int c = min; c > 0; c--) {
				l &= ~t.q0();
				t = t.tick();
			}
			for (int p = 0; p < PREDICATES.size(); p++) {
				long unknown = Math.max(0, ((hold >>> (4 * p)) & 15) - min), lands = (hold >>> (32 + 4 * p)) & 15;
				if (min == max && lands > max) h |= lands - max << (32 + 4 * p);
				else if (lands != 0) {
					f = withFact(f, p, UNKNOWN);
					unknown = Math.max(unknown, lands - min);
				}
				h |= unknown << (4 * p);
			}
			return new Clock(l, f, h, t);
		}
	}

	/** How far a loop body may reach from its SPLOOP to its SPKERNEL packet. */
	private static final int LOOP_SCAN = 256;
	private static final java.util.regex.Pattern UNIT = java.util.regex.Pattern.compile("\\.([LSDM])([12])");

	/**
	 * The point past a software-pipelined loop starting at {@code loop} (an SPLOOP, SPLOOPD or SPLOOPW), and
	 * its reads of what is tracked, from its first iteration in issue order. Each later iteration issues the
	 * same instructions later than the first (SPRUFE8B 7.7), so it reads a value from before the loop only
	 * where the first iteration does. The instructions in parallel with the SPLOOP run once, before the body,
	 * and SPMASKed ones run once from program memory (7.11.2). The first iteration of an SPLOOP or SPLOOPD
	 * runs to its end even where the loop exits early (7.8.2: it drains); an SPLOOP with ILC 0 runs only its
	 * masked instructions (7.9.1: the initial termination condition). An SPLOOPW stops at a stage boundary
	 * without draining, so only its first stage (ii cycles) surely runs. Those writes, unpredicated, land surely
	 * (after their delay slots): a read after one has landed reads the loop's value. Other writes end nothing,
	 * and predicate registers the body writes become unknown. The search goes on after the
	 * SPKERNEL packet, with what surely landed by then written. Null where the body cannot be bounded or holds a
	 * branch (7.14: a taken branch idles the buffer and goes on at its target).
	 */
	private State overLoop(Instruction loop, State s) throws MemoryAccessException {
		var listing = program.getListing();
		String kind = C6000CallAnalyzer.baseName(loop);
		int ii = loop.getScalar(0) == null ? 0 : (int) loop.getScalar(0).getUnsignedValue();
		long entry = s.live() | s.arm(), hit = 0, written = 0;
		var pred = C6000Guards.predicate(program, loop);
		if (pred != null) hit |= entry & gpr(pred.register());
		// Sure writes as {cycle from which they are seen, registers}; the SPLOOP packet is cycle -1, and the
		// writes of its instructions before the SPLOOP (walked already) land as it ends.
		List<long[]> sure = new ArrayList<>();
		sure.add(new long[] { 0, s.pending() });
		int cycle = -1;
		Instruction x = loop, y = null;
		boolean first = true, kernel = false;
		for (int n = 0; n < LOOP_SCAN && !kernel; n++) {
			List<Instruction> packet = new ArrayList<>();
			if (!first && !header(x)) packet.add(x);
			for (y = x; header(y) || C6000ExecutionPackets.parallelWithNext(program, y); ) {
				y = listing.getInstructionAfter(y.getAddress());
				if (y == null || !function.getBody().contains(y.getAddress())) return null;
				if (!header(y)) packet.add(y);
			}
			int mask = 0, span = 1;
			for (Instruction i : packet) {
				Instruction hw = C6000PacketStagingAnalyzer.hardware(i);
				String name = C6000CallAnalyzer.baseName(hw);
				if (name.startsWith("SPLOOP")) return null;
				if (i.getDelaySlotDepth() > 0 || hw.getDelaySlotDepth() > 0 || name.startsWith("CALLP")) return null;
				if (name.startsWith("SPMASK") && hw.getScalar(0) != null) mask |= (int) hw.getScalar(0).getUnsignedValue();
				if (name.startsWith("SPKERNEL")) kernel = true;
				span = Math.max(span, cycles(hw));
			}
			long seen = landed(sure, cycle);
			for (Instruction i : packet) {
				Instruction hw = C6000PacketStagingAnalyzer.hardware(i);
				var p = C6000Guards.predicate(program, hw);
				hit |= entry & ~seen & (inputs(hw) | (p == null ? 0 : gpr(p.register())));
				long out = outputs(hw);
				written |= out;
				boolean masked = (unit(hw) & mask) != 0;
				boolean issues = first || (kind.startsWith("SPLOOPW") ? cycle < ii : masked || kind.startsWith("SPLOOPD"));
				if (runs(program, hw, 0, 0) == SURE && issues) {
					int d = C6000PipelineCompiler.singleCycle(hw) ? 0 : C6000CallAnalyzer.exactResultDelay(hw);
					if (d >= 0 && d <= 9) sure.add(new long[] { cycle + d + 1, out });
				}
			}
			cycle += first ? 1 : span;
			first = false;
			if (!kernel) {
				x = listing.getInstructionAfter(y.getAddress());
				if (x == null || !function.getBody().contains(x.getAddress())) return null;
			}
		}
		if (!kernel) return null;
		Instruction next = listing.getInstructionAfter(y.getAddress());
		if (next == null) return null;
		read |= hit;
		// Writes in flight from before the loop age by its first iteration, the least it takes.
		// It may take longer: nothing is known of a register whose write lands after that.
		Clock past = new Clock(0, s.facts(), s.hold(), Late.NONE).after(Math.max(0, cycle), LONG);
		long hold = past.hold();
		int facts = past.facts();
		for (int q = 0; q < PREDICATES.size(); q++) {
			if ((written & gpr(PREDICATES.get(q))) == 0) continue;
			facts = withFact(facts, q, UNKNOWN);
			hold = holdFor(hold, q, HOLD);
		}
		return new State(next.getAddress(), entry & ~landed(sure, cycle), 0, facts, s.latches(), hold, null, 0, 0, 0, s.late());
	}

	/** The registers of {@code sure} writes seen at {@code cycle}. */
	private static long landed(List<long[]> sure, int cycle) {
		long m = 0;
		for (long[] w : sure) if (w[0] <= cycle) m |= w[1];
		return m;
	}

	/** The functional unit of {@code hw} as an SPMASK bit (L1, L2, S1, S2, D1, D2, M1, M2; SPRUFE8B 7.11). */
	private static int unit(Instruction hw) {
		var m = UNIT.matcher(hw.getMnemonicString());
		return m.find() ? 1 << ("LSDM".indexOf(m.group(1)) * 2 + m.group(2).charAt(0) - '1') : 0;
	}

	/**
	 * Where the path goes on from {@code y}: its fall-through, or the next instruction of its execute packet
	 * where the fall-through skips it. A call with no delay-slot depth (a CALLP whose one slot is a 16-bit
	 * instruction) falls through past the instructions after it in its packet, which still run in that cycle.
	 */
	private Address inPacket(Instruction y) throws MemoryAccessException {
		Address ft = y.getFallThrough();
		if (ft == null || y.getDelaySlotDepth() > 0 || !C6000ExecutionPackets.parallelWithNext(program, y)) return ft;
		Instruction next = program.getListing().getInstructionAfter(y.getAddress());
		return next != null && next.getAddress().compareTo(ft) < 0 ? next.getAddress() : ft;
	}

	/** What the instructions after {@code y} in its execute packet surely write in one cycle. */
	private long restWrites(Instruction y, int facts, long hold) throws MemoryAccessException {
		long w = 0;
		for (Instruction x = y; C6000ExecutionPackets.parallelWithNext(program, x); ) {
			x = program.getListing().getInstructionAfter(x.getAddress());
			if (x == null) break;
			Instruction hw = C6000PacketStagingAnalyzer.hardware(x);
			if (runs(program, hw, facts, hold) == SURE && C6000PipelineCompiler.singleCycle(hw)) w |= outputs(hw);
		}
		return w;
	}

	/** How {@code hw} runs with these facts: SURE, NEVER, MAYBE, or -1 where its predicate's value is not known. */
	private static int runs(Program program, Instruction hw, int facts, long hold) throws MemoryAccessException {
		var pred = C6000Guards.predicate(program, hw);
		if (pred == null) return hw.toString().startsWith("[") ? MAYBE : SURE;  // a predicate not read
		int p = PREDICATES.indexOf(pred.register().getName());
		if (p < 0 || held(hold, p)) return MAYBE;
		if (fact(facts, p) == UNKNOWN) return -1;
		return (fact(facts, p) == NONZERO) == pred.whenNonzero() ? SURE : NEVER;
	}

	/** The decision of a branch {@code b} with these facts; BOTH where its predicate's value is not known. */
	static int decision(Program program, Instruction b, int facts) throws MemoryAccessException {
		int r = runs(program, C6000PacketStagingAnalyzer.hardware(b), facts, 0);
		return r == NEVER ? NOT_TAKEN : r == SURE && C6000SamePacketHazardAnalyzer.counter(b) == null ? TAKEN : BOTH;
	}

	private final Program program;
	private final Function function;
	private final Rules rules;
	private final int budget;
	private final ArrayDeque<State> work = new ArrayDeque<>();
	private long read;
	private long track;

	private C6000PathWalk(Program program, Function function, Rules rules, int budget) {
		this.program = program;
		this.function = function;
		this.rules = rules;
		this.budget = budget;
	}

	/**
	 * Of the registers the start states track, those the function may read before writing them, on the
	 * paths from those states; null where the search cannot follow a path.
	 */
	static Long readsIfFollowed(Program program, Function function, Rules rules, int budget, List<State> starts)
			throws MemoryAccessException {
		C6000PathWalk w = new C6000PathWalk(program, function, rules, budget);
		for (State s : starts) {
			w.track |= s.live() | s.arm();
			w.work.push(s);
		}
		return w.run() ? w.read : null;
	}

	private boolean run() throws MemoryAccessException {
		var listing = program.getListing();
		Set<State> seen = new HashSet<>();
		int visited = 0;
		while (!work.isEmpty()) {
			State s = work.pop();
			if (s.live() == 0 && s.pending() == 0 && s.arm() == 0) continue;
			if (!seen.add(s)) continue;
			if (++visited > budget) return false;
			if (s.at() == null) {
				// A window is over: its branch transfers.
				State over = s.arm() == 0 ? s : new State(null, s.live() | s.arm(), 0, s.facts(), s.latches(), s.hold(), s.branch(), 0, s.decision(), 0, s.late());
				if (!transfer(listing.getInstructionAt(s.branch()), s.decision(), null, over)) return false;
				continue;
			}
			Instruction y = listing.getInstructionAt(s.at());
			if (y == null) {
				read |= s.live() | s.arm();                           // runs into what is not code
				continue;
			}
			Instruction hw = C6000PacketStagingAnalyzer.hardware(y);
			String name = C6000CallAnalyzer.baseName(hw);
			if (name.startsWith("SPLOOP") && s.branch() == null) {
				// A software-pipelined loop: its first iteration stands for all of them. Then on past the SPKERNEL packet.
				State past = overLoop(y, s);
				if (past == null) return false;
				work.push(past);
				continue;
			}
			// A mask only says which instructions of its packet come from program memory (SPRUFE8B
			// 7.11): outside a body the packet runs as written.
			if (name.startsWith("SP") && !name.startsWith("SPACK") && !name.startsWith("SPMASK")) return false;  // a loop buffer replays
			int runs = runs(program, hw, s.facts(), s.hold());
			var pred = C6000Guards.predicate(program, hw);
			if (runs < 0) {
				// The path depends on the predicate register here: one path for each value.
				int p = PREDICATES.indexOf(pred.register().getName());
				for (int f : new int[] { ZERO, NONZERO })
					work.push(new State(s.at(), s.live(), s.pending(), withFact(s.facts(), p, f), s.latches(), s.hold(), s.branch(),
						s.slots(), s.decision(), s.arm(), s.late()));
				continue;
			}
			long live = s.live(), pending = s.pending(), hold = s.hold(), arm = s.arm();
			int facts = s.facts(), latches = s.latches();
			Late late = s.late();
			if (pred != null) read |= live & gpr(pred.register());    // read where it runs or not
			FlowType flow = C6000PacketStagingAnalyzer.flow(y);
			boolean latched = C6000PacketStagingAnalyzer.field(y, "c_inert_wrap") != 0;
			boolean land = C6000PacketStagingAnalyzer.field(y, "c_land1") != 0 || C6000PacketStagingAnalyzer.field(y, "c_land2") != 0;
			// BDEC and BPOS test their counter too (SPRUFE8B 4.2.6): one that runs may still not go.
			int decision = runs == NEVER ? NOT_TAKEN : runs == SURE && C6000SamePacketHazardAnalyzer.counter(y) == null ? TAKEN : BOTH;
			if (runs != NEVER) read |= live & inputs(hw);
			if (latched) {
				// A latched branch: records whether it is taken; its landing transfers.
				latches = withLatch(latches, C6000PacketStagingAnalyzer.field(y, "c_latch_t"), decision);
			}
			else if (y.getDelaySlotDepth() > 0) {
				if (s.branch() != null) return false;                    // a branch in a window
				// A BDEC counts down as it issues: a predicate register it counts in is not known past it.
				Register counter = runs == NEVER ? null : C6000SamePacketHazardAnalyzer.counted(y);
				if (counter != null) for (int q = 0; q < PREDICATES.size(); q++)
					if ((gpr(counter) & gpr(PREDICATES.get(q))) != 0) facts = withFact(facts, q, UNKNOWN);
				// A native branch: its delay slots run, then it transfers.
				Instruction next = listing.getInstructionAfter(y.getAddress());
				if (next == null) return false;
				if (!C6000ExecutionPackets.parallelWithNext(program, y)) {
					int n = packetCycles(y);
					Clock clock = new Clock(live & ~pending | arm, facts, hold, late).after(n, n);
					live = clock.live();
					facts = clock.facts();
					hold = clock.hold();
					late = clock.late();
					pending = 0;
					arm = 0;
				}
				work.push(new State(next.getAddress(), live, pending, facts, latches, hold, y.getAddress(), C6000DelaySlots.slots(program, y), decision, arm, late));
				continue;
			}
			else {
				Address g = callee(program, y);
				boolean call = g != null || flow.isCall();
				if (call) {
					// The callee starts after the whole execute packet: what the packet surely writes (an
					// argument set beside a CALLP, before it or after it), and an earlier result landing as
					// the packet ends (a load four delay slots back), is the value it reads.
					if (runs != NEVER) read |= live & ~pending & ~restWrites(y, facts, hold) & ~late.q0() & rules.callReads(y, g);
					// At a landing the row's own predicate is another instruction's: the landing applies the
					// call's writes where its latched branch is taken.
					if (runs == SURE && g != null && !land) pending |= rules.callWrites(y, g);
					facts = 0;
					hold = 0;
				}
				long w = outputs(hw);
				if (runs == SURE && C6000PipelineCompiler.singleCycle(hw)) pending |= w;
				else if (runs == SURE && !call) {
					// A result with delay slots lands later (TI's tables, C6000CallAnalyzer); an unknown
					// one stays unwritten.
					int d = C6000CallAnalyzer.exactResultDelay(hw);
					if (d == 0) pending |= w;
					else late = late.add(d, w);
				}
				for (int q = 0; q < PREDICATES.size(); q++) {
					if ((w & gpr(PREDICATES.get(q))) == 0) continue;
					int d = C6000PipelineCompiler.singleCycle(hw) ? 0 : C6000CallAnalyzer.exactResultDelay(hw);
					if (d > 0 && d < HOLD) {
						// Through the write's delay slots the register keeps its old value (SPRUFE8B 4.2: a
						// load's result is seen four cycles on); from the cycle after them it has the new one,
						// not known, which the search splits on.
						hold = landsIn(hold, q, d + 1);
						continue;
					}
					facts = withFact(facts, q, UNKNOWN);
					// A result in its own cycle (TI's table) holds nothing; one of a delay not known is held
					// for the longest.
					if (d != 0) hold = holdFor(hold, q, HOLD);
				}
				if (!call && !land && flow.isTerminal() && s.branch() == null) {
					if (runs != NEVER) read |= live & rules.returnReads();
					if (runs == SURE) continue;
				}
			}
			// A branch whose delay slots are not rows of their own goes as its predicate says (below).
			String op = name.replaceFirst("\\..*", "");
			boolean own = op.matches("B|BNOP|BDEC|BPOS") && ownTarget(y, hw);
			// The clock where a branch lands here and goes: it cuts a packet's idle cycles short (SPRUFE8B 3.12 NOP).
			Clock gone = new Clock(live, facts, hold, late);
			if (!header(y) && !C6000ExecutionPackets.parallelWithNext(program, y)) {
				Clock before = new Clock(live & ~pending | arm, facts, hold, late);   // armed values count from the next packet
				int n = packetCycles(y);
				Clock on = before.after(n, n);
				gone = on;
				if (land && n > 1) {
					int one = cut(y, 1, n), two = cut(y, 2, n);
					gone = one == 0 || two == 0 ? before.after(1, n) : before.after(Math.min(one, two), Math.max(one, two));
				}
				else if (s.branch() != null && lastSlot(y, s.slots())) {
					int left = 1 + C6000CallAnalyzer.DELAY_CYCLES - cyclesBefore(listing.getInstructionAt(s.branch()), y);
					if (left < n) gone = before.after(Math.max(1, left), Math.max(1, left));
				}
				else if (own && n < 1 + C6000CallAnalyzer.DELAY_CYCLES) gone = before.after(n, 1 + C6000CallAnalyzer.DELAY_CYCLES);
				live = on.live();
				facts = on.facts();
				hold = on.hold();
				late = on.late();
				pending = 0;
				arm = 0;
			}
			if (live == 0 && gone.live() == 0 && arm == 0) continue;
			if (s.branch() != null) {
				// In a native window: the last slot ends it, then the branch transfers.
				int left = s.slots() - 1;
				if (left > 0) {
					Instruction next = listing.getInstructionAfter(y.getAddress());
					if (next == null) return false;
					work.push(new State(next.getAddress(), live, pending, facts, latches, hold, s.branch(), left, s.decision(), arm, late));
					continue;
				}
				Instruction b = listing.getInstructionAt(s.branch());
				if ((s.decision() & NOT_TAKEN) != 0 && !transfer(b, NOT_TAKEN, y.getFallThrough(),
						new State(null, live & ~pending, 0, facts, latches, hold, null, 0, 0, 0, late))) return false;
				if ((s.decision() & TAKEN) != 0 && !transfer(b, TAKEN, y.getFallThrough(), at(gone, pending, latches))) return false;
				continue;
			}
			if (land) {
				if (!landing(y, new State(null, live & ~pending, 0, facts, latches, hold, null, 0, 0, 0, late), at(gone, pending, latches))) return false;
				continue;
			}
			// A branch whose delay slots are not rows of their own goes as its predicate says: where it does not
			// run it does not transfer, and a BNOP 5 (its own NOPs fill all five slots) that surely runs does not
			// fall through (its packet-mates still run). With fewer NOPs the slots left are the rows that follow,
			// which run either way. Only where the row's flow is its own target: the nested lifting gives rows
			// the flows of other branches that land there.
			Address on = inPacket(y);
			if (on != null && own && runs == SURE && op.equals("BNOP") && nopsFillSlots(hw) && !C6000ExecutionPackets.parallelWithNext(program, y)) on = null;
			if (on != null) work.push(new State(on, live, pending, facts, latches, hold, null, 0, 0, arm, late));
			// Other flows the lifting gives an instruction: follow them all.
			if (!latched && !(own && runs == NEVER) && callee(program, y) == null && !flow.isTerminal())
				for (Address to : y.getFlows()) follow(to, at(gone, pending, latches));
		}
		return true;
	}

	/** The function a call, or a jump into another function's entry, at {@code insn} goes to; or null. */
	static Address callee(Program program, Instruction insn) {
		Function from = program.getFunctionManager().getFunctionContaining(insn.getMinAddress());
		for (var ref : insn.getReferencesFrom()) {
			var type = ref.getReferenceType();
			if (!type.isCall() && !(type.isJump() && from != null && !from.getBody().contains(ref.getToAddress()))) continue;
			Function g = program.getFunctionManager().getFunctionAt(ref.getToAddress());
			if (g != null && g.isThunk()) g = g.getThunkedFunction(true);
			if (g != null && !g.isExternal()) return g.getEntryPoint();
		}
		return null;
	}

	/** A jump to {@code to} on path {@code s}: on inside the function, or out of it. */
	private void follow(Address to, State s) {
		if (function.getBody().contains(to)) work.push(s.at(to, s.live()));
		else read |= s.live() & rules.exitReads(to);
	}

	/**
	 * The registers {@code hw} reads before writing them. A register its p-code writes and then reads
	 * again is not an input: the address arithmetic (ADDAW, SUBAB, ...) writes its result and then
	 * merges that value under the AMR mask (circular addressing, SPRUFE8B 2.8.3). A write counts from
	 * its op on, until an op an internal branch can land on, where the path that skipped it joins.
	 */
	private long inputs(Instruction hw) {
		long m = gpr(hw.getInputObjects());
		PcodeOp[] ops = hw.getPcode();
		boolean[] joins = new boolean[ops.length + 1];
		for (int i = 0; i < ops.length; i++) {
			int code = ops[i].getOpcode();
			if ((code == PcodeOp.BRANCH || code == PcodeOp.CBRANCH) && ops[i].getInput(0).isConstant()) {
				long to = i + (int) ops[i].getInput(0).getOffset();
				if (to >= 0 && to <= ops.length) joins[(int) to] = true;
			}
		}
		long written = 0;
		for (int i = 0; i < ops.length; i++) {
			if (joins[i]) written = 0;
			for (Varnode in : ops[i].getInputs()) m |= gpr(program, in) & ~written;
			written |= gpr(program, ops[i].getOutput());
		}
		return m;
	}

	private long outputs(Instruction hw) {
		long m = 0;
		for (PcodeOp op : hw.getPcode()) m |= gpr(program, op.getOutput());
		return m;
	}

	/** A branch's transfer: falls on to {@code after} where not taken; false where the search cannot follow it. */
	private boolean transfer(Instruction b, int decision, Address after, State s) {
		if (b == null) return false;
		long live = s.live();
		if (live == 0) return true;
		if ((decision & NOT_TAKEN) != 0) {
			Address on = after != null ? after : b.getFallThrough();
			if (on == null) return false;
			work.push(s.at(on, live));
		}
		if ((decision & TAKEN) == 0) return true;
		FlowType flow = C6000PacketStagingAnalyzer.flow(b);
		if (flow.isTerminal()) {
			read |= live & rules.returnReads();
			return true;
		}
		Address g = callee(program, b);
		if (flow.isCall() || g != null && !flow.isJump()) {
			read |= live & rules.callReads(b, g);
			long left = g == null ? live : live & ~rules.callWrites(b, g);
			// The callee returns where B3 points: behind the window (ADDKPC), or a jump beside the call;
			// it may have written the predicate registers.
			Address back = after != null ? after : b.getFallThrough();
			if (back != null) work.push(new State(back, left, 0, 0, s.latches(), 0, null, 0, 0));
			return true;
		}
		Address[] targets = b.getFlows();
		if (flow.isComputed() || targets.length == 0) return false;
		for (Address t : targets) follow(t, s);
		return true;
	}

	/** A path that goes on elsewhere with this clock; {@code pending}: what the rest of its packet has written. */
	private static State at(Clock clock, long pending, int latches) {
		return new State(null, clock.live() & ~pending, 0, clock.facts(), latches, clock.hold(), null, 0, 0, 0, clock.late());
	}

	/** Whether no instruction but a header follows {@code y} in a native window with {@code slots} rows left. */
	private boolean lastSlot(Instruction y, int slots) {
		if (slots == 1) return true;
		Instruction next = slots == 2 ? program.getListing().getInstructionAfter(y.getAddress()) : null;
		return next != null && header(next);
	}

	/** The landings behind {@code y}, Land1 then Land2 (c6000.sinc), each firing as its latch says, once; {@code gone}: the state where one goes. */
	private boolean landing(Instruction y, State s, State gone) {
		int kind1 = C6000PacketStagingAnalyzer.field(y, "c_land1"), kind2 = C6000PacketStagingAnalyzer.field(y, "c_land2");
		boolean ret2 = kind2 == 3 && C6000PacketStagingAnalyzer.field(y, "c_land2_ind") == 0;
		long live = s.live();
		// Paths on to Land2: {live, facts, latches, landed}.
		java.util.List<long[]> on = new java.util.ArrayList<>();
		int latches = s.latches();
		int d1 = kind1 == 0 ? NOT_TAKEN : landDecision(y, 1, latches);
		if (kind1 != 0) latches = withLatch(latches, C6000PacketStagingAnalyzer.field(y, "c_land1_t"), NOT_TAKEN);
		if ((d1 & NOT_TAKEN) != 0) on.add(new long[] { live, s.facts(), latches, 0 });
		if ((d1 & TAKEN) != 0) {
			Address to = landTarget(y, 1);
			if (kind1 == 2) {
				Address g = to == null ? null : callee(program, y);
				read |= live & rules.callReads(y, g);
				long left = g == null ? live : live & ~rules.callWrites(y, g);
				on.add(new long[] { left, 0, latches, 1 });
			}
			else if (!leave(y, kind1, to, new State(null, gone.live(), 0, gone.facts(), latches, gone.hold(), null, 0, 0, 0, gone.late()))) return false;
		}
		for (long[] o : on) {
			// Results still in flight land on where no call ran in between (after one, inside the callee).
			Late late = o[3] != 0 ? Late.NONE : s.late();
			State w = new State(null, o[0], 0, (int) o[1], (int) o[2], s.hold(), null, 0, 0, 0, late);
			if (ret2) {
				Address to = o[3] != 0 ? landTarget(y, 2) : y.getFallThrough();
				if (to == null) return false;
				work.push(w.at(to, o[0]));
				continue;
			}
			int d2 = kind2 == 0 ? NOT_TAKEN : landDecision(y, 2, (int) o[2]);
			int after = kind2 == 0 ? (int) o[2] : withLatch((int) o[2], C6000PacketStagingAnalyzer.field(y, "c_land2_t"), NOT_TAKEN);
			State w2 = new State(null, o[0], 0, (int) o[1], after, s.hold(), null, 0, 0, 0, late);
			if ((d2 & NOT_TAKEN) != 0 && y.getFallThrough() != null) work.push(w2.at(y.getFallThrough(), o[0]));
			if ((d2 & TAKEN) != 0) {
				Address to = landTarget(y, 2);
				if (kind2 == 2) {
					Address g = to == null ? null : callee(program, y);
					read |= o[0] & rules.callReads(y, g);
					long left = g == null ? o[0] : o[0] & ~rules.callWrites(y, g);
					if (y.getFallThrough() != null) work.push(new State(y.getFallThrough(), left, 0, 0, after, 0, null, 0, 0));
				}
				else if (!leave(y, kind2, to, o[3] != 0 ? w2 :
						new State(null, gone.live(), 0, gone.facts(), after, gone.hold(), null, 0, 0, 0, gone.late()))) return false;
			}
		}
		return true;
	}

	/** A landing's jump (kind 1) or return (kind 3). */
	private boolean leave(Instruction y, int kind, Address to, State s) {
		long live = s.live();
		if (kind == 3) {
			read |= live & rules.returnReads();
			return true;
		}
		if (to == null) {
			// A register target: every flow the listing gives the landing.
			Address[] flows = y.getFlows();
			if (flows.length == 0) return false;
			for (Address t : flows) follow(t, s);
			return true;
		}
		follow(to, s);
		return true;
	}

	/** Which way landing n's latch goes on this path: as recorded, or both where it was set before the search. */
	private static int landDecision(Instruction y, int n, int latches) {
		if (C6000PacketStagingAnalyzer.field(y, "c_land" + n + "_sure") != 0) return TAKEN;
		int d = latchOf(latches, C6000PacketStagingAnalyzer.field(y, "c_land" + n + "_t"));
		return d == 0 ? BOTH : d;
	}

	/** Landing n's displacement target (c6000.sinc LandTgt); null for a register target. */
	private static Address landTarget(Instruction y, int n) {
		if (C6000PacketStagingAnalyzer.field(y, "c_land" + n + "_ind") != 0) return null;
		var field = y.getProgram().getRegister("c_land" + n + "_disp");
		BigInteger v = C6000PacketStagingAnalyzer.value(y, field, true);
		if (v == null) return null;
		long base = y.getAddress().getOffset() & ~0x1fL;
		return y.getAddress().getNewAddress(base + (v.longValue() << 1));
	}
}
