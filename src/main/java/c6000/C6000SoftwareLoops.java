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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Annotates the code fetched into a C6000 software-pipelined loop buffer.
 *
 * <p>SPKERNEL is an end-of-loading marker, not an architectural branch. The
 * repeat schedule depends on ILC, predicates, stage boundaries and SPMASK.
 * Where running the body once per iteration gives what the hardware does, the
 * loop is lifted as one (modelLoop); a bookmark says so, or why it is not.
 */
public final class C6000SoftwareLoops {

	private static final String CATEGORY = "C6000 Software Loop";
	// The buffer holds at most 14 execute packets (SPRUFE8B section 7.4.1).
	// 1024 bytes generously covers 14 packets including compact headers.
	private static final long MAX_SPAN = 1024;
	private static final String[] UNITS = {
		"L1", "L2", "S1", "S2", "D1", "D2", "M1", "M2"
	};

	private C6000SoftwareLoops() {
	}

	public static final class Result {
		public int paired;
		public int masked;
		public int unmatched;
	}

	/** Annotate disassembled loop instructions in {@code set}; safe to rerun. */
	public static Result annotate(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		Result result = new Result();
		Listing listing = program.getListing();
		InstructionIterator instructions = listing.getInstructions(set, true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			Instruction insn = instructions.next();
			String name = insn.getMnemonicString();
			if (isLoopStart(name)) {
				Instruction kernel = findKernel(listing, insn);
				if (kernel != null) {
					annotatePair(program, insn, kernel);
					result.paired++;
				}
				else {
					result.unmatched++;
				}
			}
			else if (isKernel(name)) {
				// The kernel may be in a newly disassembled address set while
				// its SPLOOP was already disassembled in an earlier pass.
				Instruction start = findStart(listing, insn);
				if (start != null && !set.contains(start.getMinAddress())) {
					annotatePair(program, start, insn);
					result.paired++;
				}
				else if (start == null) {
					result.unmatched++;
				}
			}
			if (name.contains("SPMASK")) {
				int mask = operand(insn);
				String note = "Buffer mask " + unitNames(mask) +
					(name.contains("SPMASKR") ? "; nested loop reload point" : "");
				program.getBookmarkManager().setBookmark(insn.getMinAddress(),
					BookmarkType.INFO, CATEGORY, note);
				result.masked++;
			}
		}
		return result;
	}

	private static void annotatePair(Program program, Instruction start, Instruction kernel) {
		int ii = operand(start);
		int rawDelay = operand(kernel);
		String startName = start.getMnemonicString();
		String kernelName = kernel.getMnemonicString();
		String kind = startName.contains("SPLOOPW") ? "predicate-terminated" :
			"ILC-counted";
		String delay = kernelName.contains("SPKERNELR") ?
			"reload at first epilog cycle" : stageCycle(ii, rawDelay);
		int undecoded = missingBytes(program.getListing(), start, kernel);
		String common = "ii=" + ii + ", " + kind + "; " + delay +
			(undecoded == 0 ? "" : "; " + undecoded + " undecoded body byte(s)");
		if (undecoded == 0) {
			String body = describeBody(program, start, kernel);
			if (body != null) {
				common += "; " + body;
			}
		}
		String loop = modelLoop(program, start, kernel, undecoded == 0);
		if (loop != null) common += "; " + loop;
		program.getBookmarkManager().setBookmark(start.getMinAddress(),
			BookmarkType.INFO, CATEGORY,
			"SPLOOP buffer ends at " + kernel.getMinAddress() + "; " + common);
		program.getBookmarkManager().setBookmark(kernel.getMinAddress(),
			BookmarkType.INFO, CATEGORY,
			"SPKERNEL for " + start.getMinAddress() + "; " + common);
	}

	/** The context fields of the loop model (c6000.sinc, c_spany). */
	static final String[] MODEL = { "c_spany", "c_sphead", "c_spkind", "c_spforce", "c_spmasked", "c_spbuf", "c_spmoved",
		"c_sphoist", "c_spback", "c_spback_disp", "c_spexit_disp", "c_spwreg", "c_spwz", "c_spsave", "c_spsreg" };

	/**
	 * Lift the loop as a loop where that is sound (c6000.sinc, SpHead): the body runs, SPMASK'd instructions
	 * on the first pass only, and the SPKERNEL packet goes back to the body: ILC times for SPLOOP, ILC + m for
	 * SPLOOPD, while SPLOOPW's condition holds (both languages). A masked
	 * instruction that commutes with the body before it moves to the SPLOOP packet (c_spmoved, c6000_sphoist),
	 * so it is no loop-carried choice. Refused, keeping the single pass, for a nested or reloading loop
	 * (predicated SPLOOP/SPLOOPD, SPKERNELR, SPMASKR: SPRUFE8B 7.9.6), a body with flow (7.14), or a branch
	 * before the SPLOOP whose landing isn't known; one that lands in the first pass keeps the
	 * masked ones in place. Returns a note for the bookmark, or null without the fields.
	 */
	static String modelLoop(Program program, Instruction start, Instruction kernel, boolean decoded) {
		if (program.getRegister("c_spany") == null) return null;
		Map<Address, Map<String, Integer>> want = new HashMap<>();
		String refused = null;
		C6000LoopBuffer buffer = null;
		try {
			if (!decoded) refused = "undecoded body";
			else buffer = C6000LoopBuffer.fromProgram(program, start, kernel);
		}
		catch (MemoryAccessException | IllegalArgumentException e) {
			refused = e.getMessage();
		}
		List<Instruction> body = buffer == null ? List.of() : buffer.bodyInstructions();
		List<Instruction> packet = new ArrayList<>();
		packet.add(start);
		try {
			for (Instruction ins = start; ins != null && C6000ExecutionPackets.parallelWithNext(program, ins); ) {
				ins = executableAfter(program.getListing(), ins);
				if (ins != null) packet.add(ins);
			}
		}
		catch (MemoryAccessException e) {
			if (refused == null) refused = e.getMessage();
		}
		if (refused == null) refused = refusal(program, start, buffer);
		int moved = 0, masked = 0, renamed = 0;
		if (refused == null) {
			int kind = buffer.kind() == C6000LoopBuffer.Kind.SPLOOPW ? 0 : buffer.kind() == C6000LoopBuffer.Kind.SPLOOP ? 1 : 2;
			int ii = buffer.initiationInterval();
			int force = kind == 2 ? (ii == 1 ? 3 : ii <= 3 ? 1 : 0) : 0;
			set(want, start.getMinAddress(), "c_sphead", 1, "c_spkind", kind, "c_spforce", force);
			// Masked instructions: moved up when they commute with the body issued before them.
			// A branch landing in the first pass skips the rest of it: masked instructions stay in place.
			boolean lands = LANDS.equals(delayWindow(program, start));
			Set<Address> only = buffer.programOnly();
			List<Instruction> stay = new ArrayList<>();
			for (Instruction ins : body) {
				if (isMarker(ins)) continue;
				if (!only.contains(ins.getMinAddress())) { stay.add(ins); continue; }
				if (!lands && hoistable(ins, stay) && !usedEarly(program, ins, body)) { set(want, ins.getMinAddress(), "c_spmoved", 1); moved++; }
				else { set(want, ins.getMinAddress(), "c_spmasked", 1); stay.add(ins); masked++; }
			}
			// A kept masked write the later iterations never see on the hardware: merged into its masked reader.
			Set<Address> kept = new HashSet<>();
			for (Instruction ins : stay) if (only.contains(ins.getMinAddress())) kept.add(ins.getMinAddress());
			for (var r : renames(program, buffer, kept).entrySet()) {
				Address w = r.getKey().ins().getMinAddress(), l = r.getValue();
				int reg = r.getKey().index();
				set(want, w, "c_spsave", 1, "c_spsreg", reg);
				if (l != null) set(want, l, "c_spsave", 2, "c_spsreg", reg);
				renamed++;
			}
			Instruction anchor = packet.get(packet.size() - 1);
			Address end = buffer.kernelEnd();
			if (moved > 0) set(want, anchor.getMinAddress(), "c_sphoist", 1);
			if (kind == 1 && masked == 0 && !lands) {
				// SPLOOP with ILC 0 runs only its masked instructions, all moved: skip the body (7.9.1). Not
				// where a branch lands in the loop: the anchor is then in its delay window, which can't jump.
				Instruction after = executableAfter(program.getListing(), program.getListing().getInstructionAt(end));
				long exit = after == null ? -1 : (after.getMinAddress().getOffset() - anchor.getMinAddress().getOffset()) / 2;
				if (exit <= 0 || exit >= 1024) refused = "no exit within reach of the SPLOOP";
				else {
					set(want, anchor.getMinAddress(), "c_sphoist", 1, "c_spexit_disp", (int) exit);
				}
			}
			else if (kind == 1) {
				for (Instruction ins : body)
					if (!only.contains(ins.getMinAddress())) set(want, ins.getMinAddress(), "c_spbuf", 1);
			}
			long disp = (end.getOffset() - buffer.bodyStart().getOffset()) / 2;
			if (disp < 0 || disp >= 1024) refused = "body too long for c_spback_disp";
			else set(want, end, "c_spback", 1, "c_spback_disp", (int) disp, "c_spkind", kind);
			if (refused == null && kind == 0) {
				// SPLOOPW's condition, tested at the end of each pass (c6000.sinc, SpWCond).
				int[] cond = condition(start);
				if (cond == null) refused = "SPLOOPW condition not decoded";
				else set(want, end, "c_spwreg", cond[0], "c_spwz", cond[1]);
			}
		}
		if (refused != null) want.clear();
		// Every instruction of the loop gets the fields it should have, zero where none.
		List<Instruction> all = new ArrayList<>(body);
		all.addAll(packet);
		Map<Address, Map<Address, Map<Register, BigInteger>>> units = new TreeMap<>();
		for (Instruction ins : all) {
			Map<String, Integer> named = want.getOrDefault(ins.getMinAddress(), Map.of());
			Map<Register, BigInteger> w = new HashMap<>();
			boolean same = true;
			for (String field : MODEL) {
				int v = field.equals("c_spany") ? (named.isEmpty() ? 0 : 1) : named.getOrDefault(field, 0);
				w.put(program.getRegister(field), BigInteger.valueOf(v));
				same &= C6000PacketStagingAnalyzer.field(ins, field) == v;
			}
			if (same) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			units.computeIfAbsent(owner.getMinAddress(), k -> new HashMap<>()).put(ins.getMinAddress(), w);
		}
		try {
			for (var unit : units.entrySet()) C6000DelaySlots.recontext(program, unit.getKey(), unit.getValue());
		}
		catch (Exception e) {
			return "lifted once: " + e.getMessage();
		}
		if (refused != null) return "lifted once: " + refused;
		return "lifted as a loop" + (moved + masked == 0 ? "" : " (" + moved + " masked moved up, " + masked + " kept" +
			(renamed == 0 ? "" : ", " + renamed + " merged into their masked reader") + ")");
	}

	/**
	 * The body instructions of the function's SPLOOPW loops whose predicate is the loop's own condition and is
	 * true wherever they run (C6000PredicateDropAnalyzer drops their test). The pass runs while the condition
	 * holds (c6000.sinc, SpWCond), so it is true at the start of every pass after the first; it is true at the
	 * first when the last write of its register before the loop makes it so (entryTrue). Within a pass it holds
	 * through the execute packet of the first write of the register, and only when every body write of the
	 * register lands in the cycle after it issues (no write crosses into the next pass).
	 */
	static Set<Address> alwaysTrueGuards(Program program, ghidra.program.model.listing.Function function) {
		Set<Address> out = new HashSet<>();
		if (program.getRegister("c_spwreg") == null) return out;
		Listing listing = program.getListing();
		for (Instruction start : listing.getInstructions(function.getBody(), true)) {
			if (!C6000CallAnalyzer.baseName(start).startsWith("SPLOOPW")) continue;
			try {
				Instruction kernel = findKernel(listing, start);
				if (kernel == null) continue;
				C6000LoopBuffer buffer = C6000LoopBuffer.fromProgram(program, start, kernel);
				if (refusal(program, start, buffer) != null) continue;
				int[] cond = condition(start);
				if (cond == null) continue;
				Register reg = program.getRegister(List.of("B0", "B1", "B2", "A1", "A2", "A0").get(cond[0] - 1));
				// The SPLOOP packet and masked instructions (moved to the head) must leave the register alone.
				boolean ok = true;
				for (Instruction ins = start; ok && C6000ExecutionPackets.parallelWithNext(program, ins); ) {
					ins = executableAfter(listing, ins);
					ok = ins != null && !writes(ins, reg);
				}
				if (!ok || !entryTrue(program, start, reg, cond[1])) continue;
				Set<Address> only = buffer.programOnly();
				for (Instruction ins : buffer.bodyInstructions())
					if (writes(ins, reg) && (only.contains(ins.getMinAddress()) || !singleCycle(ins))) ok = false;
				if (!ok) continue;
				// A write takes effect after its execute packet: its packet's members still read the old value.
				boolean written = false;
				for (Instruction ins : buffer.bodyInstructions()) {
					int[] c = condition(ins);
					if (c != null && c[0] == cond[0] && c[1] == cond[1]) out.add(ins.getMinAddress());
					written |= writes(ins, reg);
					if (written && !C6000ExecutionPackets.parallelWithNext(program, ins)) break;
				}
			}
			catch (MemoryAccessException | IllegalArgumentException e) {
				// No proof for this loop.
			}
		}
		return out;
	}

	/**
	 * Is SPLOOPW's condition (register reg, negated when z) true where the loop starts? The last write of reg
	 * before it on the fall-through path sets a constant that makes it true: unconditionally, or under [P]
	 * with a branch on the opposite of P in the same packet that leaves (so where P fails the loop is not
	 * reached). Nothing between that write and the loop is a branch target or a transfer.
	 */
	private static boolean entryTrue(Program program, Instruction start, Register reg, int z) throws MemoryAccessException {
		Listing listing = program.getListing();
		var refs = program.getReferenceManager();
		Instruction w = null;
		Instruction cur = executableBefore(listing, start);
		for (int n = 0; cur != null && n < 64; n++, cur = executableBefore(listing, cur)) {
			if (writes(cur, reg)) { w = cur; break; }
			if (transfers(cur)) return false;
			for (var r : refs.getReferencesTo(cur.getMinAddress())) if (r.getReferenceType().isFlow()) return false;
		}
		if (w == null) return false;
		// Between w and the loop: no flow in (the loop's own references don't matter, start is excluded).
		for (Instruction x = executableAfter(listing, w); x != null && x.getMinAddress().compareTo(start.getMinAddress()) < 0; x = executableAfter(listing, x))
			for (var r : refs.getReferencesTo(x.getMinAddress())) if (r.getReferenceType().isFlow()) return false;
		String name = C6000CallAnalyzer.baseName(w);
		if (!(name.startsWith("MVK.") || name.startsWith("MVKL.") || name.equals("MVK") || name.equals("MVKL"))) return false;
		Scalar value = w.getScalar(0);
		if (value == null || (value.getValue() != 0) == (z == 1)) return false;
		int[] p = condition(w);
		if (p == null) return w.getMnemonicString().indexOf('[') < 0 && w.getDelaySlotDepth() == 0;
		// [P] w: a branch on the opposite of P in w's packet that leaves the stretch from w to the loop.
		List<Instruction> packet = new ArrayList<>();
		Instruction first = w;
		for (Instruction b = executableBefore(listing, w); b != null && C6000ExecutionPackets.parallelWithNext(program, b); b = executableBefore(listing, b)) first = b;
		for (Instruction x = first; x != null; x = executableAfter(listing, x)) {
			packet.add(x);
			if (!C6000ExecutionPackets.parallelWithNext(program, x)) break;
		}
		for (Instruction b : packet) {
			int[] q = condition(b);
			if (q == null || q[0] != p[0] || q[1] == p[1] || !transfers(b)) continue;
			for (Address to : C6000PacketStagingAnalyzer.hardware(b).getFlows())
				if (to.compareTo(w.getMinAddress()) < 0 || to.compareTo(start.getMinAddress()) > 0) return true;
		}
		return false;
	}

	/** Does the instruction (as the hardware has it) write any byte of reg? */
	private static boolean writes(Instruction ins, Register reg) {
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(ins).getPcode()) {
			Varnode out = op.getOutput();
			if (out != null && out.isRegister() && out.getOffset() < reg.getOffset() + reg.getMinimumByteSize()
				&& reg.getOffset() < out.getOffset() + out.getSize()) return true;
		}
		return false;
	}

	/** Does every write of the instruction land in the cycle after it issues? */
	private static boolean singleCycle(Instruction ins) {
		return C6000PipelineCompiler.singleCycle(C6000PacketStagingAnalyzer.hardware(ins));
	}

	/** The creg and z of a predicated instruction, from its listed condition ("[B2]", "[!A0]"), or null. */
	static int[] condition(Instruction ins) {
		String m = ins.getMnemonicString();
		if (m.startsWith("_")) m = m.substring(1);
		int open = m.indexOf('['), close = m.indexOf(']');
		if (open != 0 || close < 0) return null;
		String c = m.substring(1, close);
		int z = c.startsWith("!") ? 1 : 0;
		int creg = List.of("B0", "B1", "B2", "A1", "A2", "A0").indexOf(c.substring(z)) + 1;
		return creg == 0 ? null : new int[] { creg, z };
	}

	private static void set(Map<Address, Map<String, Integer>> want, Address at, Object... pairs) {
		var m = want.computeIfAbsent(at, k -> new HashMap<>());
		for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], (Integer) pairs[i + 1]);
	}

	/** A masked write to save: the instruction, and its register's index in c_spsreg (A0-A31, B0-B31). */
	record Save(Instruction ins, int index) {}

	/**
	 * Kept masked instructions whose write the hardware's later iterations never see, though the sequential
	 * lift would show it to them, each with its one masked reader (null when none reads it: then it is dropped).
	 * The masked instruction issues at its source cycle s of the first pass while iteration k's stages run
	 * at k*ii + s' (SPRUFE8B 7.7): on the cycle replay, the reads of its value (from its landing to the
	 * register's next write) must be at most one kept masked instruction, and in the listed pass nothing else
	 * may read or write the register, or write the write's inputs, between the two; and some unmasked read
	 * after them, before the register's next listed write (in this pass or the next), would see it. Running the
	 * write in the reader's own first-pass block, the register saved before and restored after (c6000_sprename,
	 * c6000_sprestore), then gives every read the hardware's value, under one guard. Single-cycle, plain data
	 * writers only, of one A or B register; other writers of it single-cycle or a load's data (5 cycles).
	 */
	static Map<Save, Address> renames(Program program, C6000LoopBuffer buffer, Set<Address> kept) {
		Map<Save, Address> out = new LinkedHashMap<>();
		if (kept.isEmpty()) return out;
		int ii = buffer.initiationInterval(), stages = (buffer.dynamicLength() + ii - 1) / ii, iters = 2 * stages + 3;
		List<C6000LoopBuffer.Operation> ops = new ArrayList<>();
		int max = (iters + stages + 2) * ii + buffer.dynamicLength();
		try {
			if (buffer.kind() == C6000LoopBuffer.Kind.SPLOOPW) {
				try { buffer.replayWhile(0, max, c -> ops.addAll(c.operations), () -> true); }
				catch (IllegalStateException e) { /* the trace never ends with the condition held */ }
			}
			else buffer.replayCounted(buffer.kind() == C6000LoopBuffer.Kind.SPLOOP ? iters : iters + 4, max, c -> ops.addAll(c.operations));
		}
		catch (RuntimeException e) {
			return out;
		}
		ops.removeIf(o -> o.idleOnly || o.sourceCycle < 0 || o.iteration >= iters);
		List<Instruction> body = new ArrayList<>();
		for (Instruction ins : buffer.bodyInstructions()) if (!isMarker(ins)) body.add(ins);
		Set<Address> only = buffer.programOnly();
		Set<Address> used = new HashSet<>();
		for (int wi = 0; wi < body.size(); wi++) {
			Instruction w = body.get(wi);
			if (!kept.contains(w.getMinAddress()) || !singleCycle(w) || used.contains(w.getMinAddress()) || !plain(w)) continue;
			Register reg = soleOutput(program, w);
			if (reg == null) continue;
			Integer index = regIndex(reg);
			if (index == null) continue;
			// The hardware: w lands at s + 1; its value lasts to the next landing write of reg.
			int sw = -1;
			for (var o : ops) if (o.iteration == 0 && o.instruction.equals(w)) sw = o.sourceCycle;
			if (sw < 0) continue;
			long land = sw + 1, next = Long.MAX_VALUE;
			boolean ok = true;
			for (var o : ops) {
				if (o.instruction.equals(w) || !writes(o.instruction, reg)) continue;
				Integer lat = landing(o.instruction, reg);
				if (lat == null) { ok = false; break; }
				long t = (long) o.iteration * ii + o.sourceCycle + lat;
				if (t == land) { ok = false; break; }
				if (t > land) next = Math.min(next, t);
			}
			if (!ok) continue;
			Set<Address> readers = new HashSet<>();
			for (var o : ops) {
				long t = (long) o.iteration * ii + o.sourceCycle;
				if (t < land || t >= next || !reads(o.instruction, reg)) continue;
				if (o.iteration != 0 || !kept.contains(o.instruction.getMinAddress()) || lateReads(o.instruction)) { ok = false; break; }
				readers.add(o.instruction.getMinAddress());
			}
			if (!ok || readers.size() > 1) continue;
			// The listed pass: its one masked reader, nothing else touching reg or w's inputs up to it.
			int li = wi;
			for (int j = wi + 1; j < body.size(); j++) if (readers.contains(body.get(j).getMinAddress())) li = j;
			if (readers.size() > 0 && li == wi) continue;
			List<Register> inputs = inputs(program, w);
			if (inputs == null) continue;
			// W's packet mates read reg as it was before W either way (packet semantics, kept by staging).
			Set<Address> mates = packetOf(program, w);
			for (int j = wi + 1; ok && j <= li; j++) {
				Instruction x = body.get(j);
				if (j == li && readers.size() == 1) { if (writes(x, reg) || !plain(x)) ok = false; continue; }
				if (writes(x, reg) || reads(x, reg) && !mates.contains(x.getMinAddress())) ok = false;
				for (Register in : inputs) if (writes(x, in)) ok = false;
			}
			if (!ok) continue;
			// Exposed: an unmasked read after it in this pass or the next, before reg's next listed write.
			boolean exposed = false;
			scan:
			for (int pass = 0; pass < 2; pass++)
				for (int j = pass == 0 ? li + 1 : 0; j < body.size(); j++) {
					Instruction x = body.get(j);
					if (pass == 1 && only.contains(x.getMinAddress())) continue;
					if (reads(x, reg) && !only.contains(x.getMinAddress())) { exposed = true; break scan; }
					if (writes(x, reg)) break scan;
				}
			if (!exposed) continue;
			Address l = readers.isEmpty() ? null : body.get(li).getMinAddress();
			if (l != null && used.contains(l)) continue;
			used.add(w.getMinAddress());
			if (l != null) used.add(l);
			out.put(new Save(w, index), l);
		}
		return out;
	}

	/** Plain data p-code (no test, flow or opaque op) and no staging: it can run inside a payload. */
	private static boolean plain(Instruction ins) {
		if (C6000PacketStagingAnalyzer.stagedOrLatched(ins)) return false;
		PcodeOp[] code = C6000PacketStagingAnalyzer.hardware(ins).getPcode();
		if (code.length == 0) return false;
		for (PcodeOp op : code)
			if (!(op.isAssignment() || op.getOpcode() == PcodeOp.STORE) || op.getOpcode() == PcodeOp.CALLOTHER) return false;
		return true;
	}

	/** The addresses of ins's execute packet. */
	private static Set<Address> packetOf(Program program, Instruction ins) {
		Set<Address> out = new HashSet<>();
		var listing = program.getListing();
		try {
			Instruction first = ins;
			for (Instruction prev = executableBefore(listing, first); prev != null && C6000ExecutionPackets.parallelWithNext(program, prev);
					prev = executableBefore(listing, prev))
				first = prev;
			for (Instruction cur = first; cur != null; cur = executableAfter(listing, cur)) {
				out.add(cur.getMinAddress());
				if (!C6000ExecutionPackets.parallelWithNext(program, cur)) break;
			}
		}
		catch (MemoryAccessException e) {
			out.add(ins.getMinAddress());
		}
		return out;
	}

	/** The registers an instruction reads, or null when one isn't a named register. */
	private static List<Register> inputs(Program program, Instruction ins) {
		List<Register> out = new ArrayList<>();
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(ins).getPcode())
			for (Varnode in : op.getInputs()) {
				if (!in.isRegister()) continue;
				Register r = program.getRegister(in.getAddress(), in.getSize());
				if (r == null) return null;
				out.add(r);
			}
		return out;
	}

	/** The one A or B register an instruction writes (flags and status aside), or null. */
	private static Register soleOutput(Program program, Instruction ins) {
		Register found = null;
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(ins).getPcode()) {
			Varnode out = op.getOutput();
			if (out == null || !out.isRegister()) continue;
			Register r = program.getRegister(out.getAddress(), out.getSize());
			if (r == null) return null;
			String n = r.getName();
			if (n.startsWith("C6000_") || Set.of("FADCR", "FAUCR", "FMCR", "CSR", "SSR").contains(n)) continue;
			if (out.getSize() != 4 || found != null && !found.equals(r)) return null;
			found = r;
		}
		return found;
	}

	private static Integer regIndex(Register r) {
		String n = r.getName();
		if (!n.matches("[AB]([0-9]|[12][0-9]|3[01])")) return null;
		return (n.charAt(0) == 'B' ? 32 : 0) + Integer.parseInt(n.substring(1));
	}

	/** Cycles after issue in which ins's write of reg lands: 1 single-cycle, 5 a load's data, 1 its address update. */
	private static Integer landing(Instruction ins, Register reg) {
		if (singleCycle(ins)) return 1;
		if (!C6000CallAnalyzer.baseName(ins).startsWith("LD")) return null;
		PcodeOp[] code = C6000PacketStagingAnalyzer.hardware(ins).getPcode();
		Set<Integer> data = C6000MemoryWritePhases.loadWrites(code);
		Integer lat = null;
		for (int q = 0; q < code.length; q++) {
			Varnode out = code[q].getOutput();
			if (out == null || !out.isRegister() || !out.intersects(new Varnode(reg.getAddress(), reg.getMinimumByteSize()))) continue;
			int l = data.contains(q) ? 5 : 1;
			if (lat != null && lat != l) return null;
			lat = l;
		}
		return lat;
	}

	/** Reads reg (an input not written earlier in its own p-code). */
	private static boolean reads(Instruction ins, Register reg) {
		Varnode r = new Varnode(reg.getAddress(), reg.getMinimumByteSize());
		boolean own = false;
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(ins).getPcode()) {
			if (!own) for (Varnode in : op.getInputs()) if (in.isRegister() && in.intersects(r)) return true;
			Varnode out = op.getOutput();
			if (out != null && out.isRegister() && out.intersects(r)) own = true;
		}
		return false;
	}

	/** Reads some operand after E1 (DP adds, compares and multiplies: C6000PipelineCompiler.decode). */
	private static boolean lateReads(Instruction ins) {
		String n = C6000CallAnalyzer.baseName(ins);
		int d = n.indexOf('.');
		n = d > 0 ? n.substring(0, d) : n;
		return Set.of("ADDDP", "SUBDP", "CMPEQDP", "CMPLTDP", "CMPGTDP", "MPYSPDP", "MPYDP").contains(n);
	}

	/** SPMASK and SPKERNEL themselves: no p-code of their own to move. */
	private static boolean isMarker(Instruction ins) {
		String name = C6000CallAnalyzer.baseName(ins);
		return name.startsWith("SPMASK") || name.startsWith("SPKERNEL");
	}

	/**
	 * May this masked instruction run in the SPLOOP packet instead, before {@code earlier}? Only plain
	 * data p-code (no test, flow or opaque op), no staging, and no register or memory order against them.
	 */
	static boolean hoistable(Instruction ins, List<Instruction> earlier) {
		if (C6000PacketStagingAnalyzer.stagedOrLatched(ins)) return false;
		PcodeOp[] own = C6000PacketStagingAnalyzer.hardware(ins).getPcode();
		if (own.length == 0) return false;
		Access mine = new Access();
		for (PcodeOp op : own) {
			int c = op.getOpcode();
			if (!(op.isAssignment() || c == PcodeOp.STORE) || c == PcodeOp.CALLOTHER) return false;
			mine.add(op);
		}
		for (Instruction e : earlier) {
			Access theirs = new Access();
			for (PcodeOp op : e.getPcode()) theirs.add(op);
			for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(e).getPcode()) theirs.add(op);
			if (theirs.opaque || mine.conflicts(theirs)) return false;
		}
		return true;
	}

	/**
	 * Does an instruction behind {@code ins} in the body read what it writes before that has landed, or write it too? It
	 * finds the value from before: a later member of the packet (SPRUFE8B 3.5), or one that issues in the delay slots of a
	 * load or multiply (3.4).
	 */
	private static boolean usedEarly(Program program, Instruction ins, List<Instruction> body) {
		Instruction hw = C6000PacketStagingAnalyzer.hardware(ins);
		int delay = C6000CallAnalyzer.exactResultDelay(hw);
		if (delay < 0) return true;
		Access mine = new Access(), late = new Access();
		for (PcodeOp op : hw.getPcode()) mine.add(op);
		// A load's address register is updated at once; only what it loads comes late.
		Register loaded = C6000CallAnalyzer.Walker.loadDestination(hw);
		if (loaded == null) late.writes.addAll(mine.writes);
		else late.writes.add(new Varnode(loaded.getAddress(), loaded.getMinimumByteSize()));
		try {
			int cycle = 0, span = 1;
			for (int i = body.indexOf(ins) + 1; i < body.size(); i++) {
				Instruction before = body.get(i - 1);
				if (!isMarker(before)) span = Math.max(span, C6000ExecutionPackets.cycles(program, before));
				if (!C6000ExecutionPackets.parallelWithNext(program, before)) {
					cycle += span;
					span = 1;
				}
				if (cycle > delay) return false;
				Access theirs = new Access();
				for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(body.get(i)).getPcode()) theirs.add(op);
				if (Access.overlaps(cycle == 0 ? mine.writes : late.writes, theirs.reads)) return true;
				if (cycle > 0 && Access.overlaps(late.writes, theirs.writes)) return true;
			}
			return false;
		}
		catch (MemoryAccessException e) {
			return true;
		}
	}

	/** The registers and memory one or more instructions read and write, for an order check. */
	private static final class Access {
		final List<Varnode> reads = new ArrayList<>(), writes = new ArrayList<>();
		boolean load, store, opaque;

		void add(PcodeOp op) {
			int c = op.getOpcode();
			if (c == PcodeOp.LOAD) load = true;
			if (c == PcodeOp.STORE) store = true;
			if (c == PcodeOp.CALLOTHER || c == PcodeOp.CALL || c == PcodeOp.CALLIND) opaque = true;
			for (Varnode in : op.getInputs()) if (in.isRegister() || in.isAddress()) reads.add(in);
			Varnode out = op.getOutput();
			if (out != null && (out.isRegister() || out.isAddress())) writes.add(out);
		}

		boolean conflicts(Access other) {
			if ((store && (other.load || other.store)) || (load && other.store)) return true;
			return overlaps(writes, other.reads) || overlaps(writes, other.writes) || overlaps(reads, other.writes);
		}

		private static boolean overlaps(List<Varnode> a, List<Varnode> b) {
			for (Varnode x : a) for (Varnode y : b) if (x.intersects(y)) return true;
			return false;
		}
	}

	private static String refusal(Program program, Instruction start, C6000LoopBuffer buffer) {
		if (buffer.kind() != C6000LoopBuffer.Kind.SPLOOPW && buffer.predicatedStart()) return "nested loop (predicated SPLOOP)";
		if (buffer.immediateReload()) return "SPKERNELR reload";
		for (Instruction ins : buffer.bodyInstructions()) {
			String name = C6000CallAnalyzer.baseName(ins);
			if (name.startsWith("SPMASKR")) return "SPMASKR reload";
			if (name.startsWith("SPLOOP")) return "nested SPLOOP";
			if (transfers(ins)) return "flow in the body at " + ins.getMinAddress();
		}
		String window = delayWindow(program, start);
		return window == null || window.equals(LANDS) ? null : window;
	}

	/** A branch, call or return as the hardware has it (not the listing's landings or loop edges). */
	private static boolean transfers(Instruction ins) {
		String name = C6000CallAnalyzer.baseName(ins);
		if (name.equals("B") || name.startsWith("B.") || name.startsWith("BNOP") || name.startsWith("BDEC") ||
			name.startsWith("BPOS") || name.startsWith("CALLP") || name.startsWith("IDLE")) return true;
		var flow = C6000PacketStagingAnalyzer.hardware(ins).getFlowType();
		return flow.isJump() || flow.isCall() || flow.isTerminal();
	}

	/** delayWindow's answer for a branch that lands in the loop. */
	private static final String LANDS = "lands";

	/** delayWindow's answer for a transfer that issues {@code distance} cycles before the SPLOOP's packet. */
	private static String lands(Instruction start, int distance) {
		// Body cycles run before the landing; past ii the second iteration has started, which the listed
		// pass doesn't show (C6000DelaySlots refuses that window).
		var ii = start.getScalar(0);
		int ran = 5 - distance;
		return ii != null && ran <= ii.getUnsignedValue() ? LANDS : "branch lands after the second iteration starts";
	}

	/**
	 * Is a transfer issued in the SPLOOP's packet or in the five cycles before it (SPRUFE8B 4.2.6)? null when
	 * none is, LANDS when one is: it lands in the first pass, which idles the loop buffer (7.14), and
	 * C6000DelaySlots lifts its window through the pass as listed; otherwise the reason its distance isn't known.
	 * An earlier loop's packets count one cycle each (it runs at least its listed first pass).
	 */
	private static String delayWindow(Program program, Instruction start) {
		Listing listing = program.getListing();
		try {
			for (Instruction ins = start; C6000ExecutionPackets.parallelWithNext(program, ins); ) {
				ins = executableAfter(listing, ins);
				if (ins == null) return "SPLOOP packet not decoded";
				if (transfers(ins)) return lands(start, 0);
			}
			int distance = 0;
			boolean earlierLoop = false;
			Instruction last = executableBefore(listing, start);
			while (last != null && distance < 6 && start.getMinAddress().getOffset() - last.getMinAddress().getOffset() < 256) {
				// One earlier execute packet, ending at last.
				List<Instruction> packet = new ArrayList<>();
				packet.add(last);
				Instruction before = executableBefore(listing, last);
				while (before != null && C6000ExecutionPackets.parallelWithNext(program, before)) {
					packet.add(before);
					before = executableBefore(listing, before);
				}
				int cycles = 1;
				for (Instruction ins : packet) {
					String name = C6000CallAnalyzer.baseName(ins);
					if (name.startsWith("SPLOOP") || name.startsWith("SPKERNEL") || name.startsWith("SPMASK")) {
						earlierLoop = true;
						continue;
					}
					Integer c = C6000ExecutionPackets.cycles(program, ins);
					if (c == null) return "untimed packet before the SPLOOP at " + ins.getMinAddress();
					cycles = Math.max(cycles, c);
				}
				distance += cycles;
				// Issued distance cycles before the SPLOOP's packet: lands 6 cycles after issue.
				for (Instruction ins : packet)
					if (transfers(ins) && distance <= 5)
						return earlierLoop ? "branch issued before an earlier loop, at " + ins.getMinAddress() : lands(start, distance);
				last = before;
			}
			return null;
		}
		catch (MemoryAccessException e) {
			return e.getMessage();
		}
	}

	private static Instruction executableAfter(Listing listing, Instruction ins) {
		Instruction next = listing.getInstructionAfter(ins.getMinAddress());
		while (next != null && C6000CallAnalyzer.baseName(next).equals("CPKT")) next = listing.getInstructionAfter(next.getMinAddress());
		return next;
	}

	private static Instruction executableBefore(Listing listing, Instruction ins) {
		Instruction prev = listing.getInstructionBefore(ins.getMinAddress());
		while (prev != null && C6000CallAnalyzer.baseName(prev).equals("CPKT")) prev = listing.getInstructionBefore(prev.getMinAddress());
		return prev;
	}

	private static String stageCycle(int ii, int encoded) {
		if (ii < 1 || ii > 14) {
			return "post-epilog fetch delay field=0x" +
				Integer.toHexString(encoded) + " (ii outside Table 3-28)";
		}
		int cycleBits = ii == 1 ? 0 : ii == 2 ? 1 :
			ii <= 4 ? 2 : ii <= 8 ? 3 : 4;
		int cycle = encoded & ((1 << cycleBits) - 1);
		// SPRUFE8B Table 3-29: bit 5 carries stage[0], bit 4 carries
		// stage[1], and so on. Cycle bits keep their ordinary bit order.
		int stage = 0;
		for (int bit = 0; bit < 6 - cycleBits; bit++) {
			stage |= ((encoded >>> (5 - bit)) & 1) << bit;
		}
		return "post-epilog fetch delay=(" + stage + " stages, " + cycle + " cycles)";
	}

	private static String describeBody(Program program, Instruction start,
			Instruction kernel) {
		try {
			C6000LoopBuffer buffer = C6000LoopBuffer.fromProgram(program, start, kernel);
			return "source body=" + buffer.bodyStart() + ".." + kernel.getMinAddress() +
				", " + buffer.sourcePackets() + " source execute packet(s), dynlen=" +
				buffer.dynamicLength() + " cycle(s)";
		}
		catch (MemoryAccessException | IllegalArgumentException e) {
			return null;
		}
	}

	private static int operand(Instruction insn) {
		Scalar scalar = insn.getScalar(0);
		return scalar == null ? 0 : (int) scalar.getUnsignedValue();
	}

	private static String unitNames(int mask) {
		StringBuilder out = new StringBuilder();
		for (int bit = 0; bit < UNITS.length; bit++) {
			if ((mask & (1 << bit)) != 0) {
				if (out.length() > 0) {
					out.append(',');
				}
				out.append(UNITS[bit]);
			}
		}
		return out.length() == 0 ? "none" : out.toString();
	}

	private static Instruction findKernel(Listing listing, Instruction start) {
		Instruction previous = start;
		for (Instruction cursor = listing.getInstructionAfter(start.getMinAddress());
				cursor != null && within(start, cursor) && adjacent(previous, cursor);
				cursor = listing.getInstructionAfter(cursor.getMinAddress())) {
			String name = cursor.getMnemonicString();
			if (isKernel(name)) {
				return cursor;
			}
			if (isLoopStart(name)) {
				return null;
			}
			previous = cursor;
		}
		return null;
	}

	private static Instruction findStart(Listing listing, Instruction kernel) {
		Instruction next = kernel;
		for (Instruction cursor = listing.getInstructionBefore(kernel.getMinAddress());
				cursor != null && within(cursor, kernel) && adjacent(cursor, next);
				cursor = listing.getInstructionBefore(cursor.getMinAddress())) {
			String name = cursor.getMnemonicString();
			if (isLoopStart(name)) {
				return cursor;
			}
			if (isKernel(name)) {
				return null;
			}
			next = cursor;
		}
		return null;
	}

	private static boolean isLoopStart(String name) {
		return name.contains("SPLOOP") && !name.contains("SPKERNEL");
	}

	private static boolean isKernel(String name) {
		return name.contains("SPKERNEL");
	}

	private static boolean within(Instruction first, Instruction second) {
		return first.getMinAddress().getAddressSpace().equals(
			second.getMinAddress().getAddressSpace()) &&
			second.getMinAddress().getOffset() - first.getMinAddress().getOffset() <= MAX_SPAN;
	}

	private static boolean adjacent(Instruction first, Instruction second) {
		long gap = second.getMinAddress().getOffset() - first.getMaxAddress().getOffset() - 1;
		// A legal but still undecoded 16/32-bit slot can lie inside a buffer.
		// The firmware has these gaps; keep them visible in the bookmark.
		return gap >= 0 && gap <= 4;
	}

	private static int missingBytes(Listing listing, Instruction start, Instruction kernel) {
		int missing = 0;
		Instruction previous = start;
		for (Instruction cursor = listing.getInstructionAfter(start.getMinAddress());
				cursor != null && cursor.getMinAddress().compareTo(kernel.getMinAddress()) <= 0;
				cursor = listing.getInstructionAfter(cursor.getMinAddress())) {
			missing += (int) (cursor.getMinAddress().getOffset() -
				previous.getMaxAddress().getOffset() - 1);
			previous = cursor;
		}
		return missing;
	}
}
