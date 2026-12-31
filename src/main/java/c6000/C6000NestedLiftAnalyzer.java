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
import java.util.List;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Issue #73: a branch issued in another branch's delay window lands after it, and native lifting
 * gives each branch one window that holds no other branch (SPRUFE8B 3.5, 4.2.6). Where the hardware
 * and the listing then run different instructions, this latches the branches of the stretch: each
 * records its predicate and target as it issues and does not transfer, and the instruction it lands
 * behind carries its jump, call or return (c6000.sinc Land). The latched lifting is kept only when
 * it runs what the hardware runs on every consistent outcome of the predicates, by the same
 * comparison that decides the nested-window warning; anything else keeps that warning.
 */
public final class C6000NestedLiftAnalyzer extends AbstractAnalyzer {
	public C6000NestedLiftAnalyzer() {
		super("C6000 Nested Branch Lifting",
			"Latches branches issued in each other's delay windows and lands each behind the instruction the hardware does, " +
				"where that is what the hardware runs on every path",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// After the windows and issue #52 releases; before packet staging and the warnings.
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_inert") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var walker = new C6000CallAnalyzer.Walker(program);
		int lifted = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			lifted += thread(program, walker, function, monitor);
			Set<Address> tried = new HashSet<>();
			// Refused for a branch in the code a jump goes to: tried again once more of the function is latched.
			Set<Address> waiting = new HashSet<>();
			int latched = 0, before = 0;
			boolean again = true;
			// A lifting decodes its stretch again, so start over after each one.
			while (again) {
				again = false;
				for (Instruction branch : program.getListing().getInstructions(reach(program, function), true)) {
					monitor.checkCancelled();
					String op = C6000CallAnalyzer.baseName(branch);
					if (!op.startsWith("B") || op.startsWith("BITC") || op.startsWith("BITR") || !tried.add(branch.getAddress())) continue;
					// Nested with another transfer, or a predicated call that returns to earlier code,
					// which needs its return and its fall-through both (issue #66).
					// Or a call that returns somewhere other than the end of its window (issue #155).
					if (!candidate(walker, branch)) continue;
					var plan = walker.liftPlan(branch);
					if (plan == null && walker.awaits) waiting.add(branch.getAddress());
					if (plan == null || walker.liftMismatch(plan, branch) != null) continue;
					boolean narrowed = walker.narrowed, cut = walker.cutAtCallp;
					try {
						if (lift(program, walker, plan, branch)) {
							if (cut) for (var latch : plan.latches()) if (latch.kind() == 3)
								CUT.computeIfAbsent(program, k -> java.util.Collections.synchronizedSet(new HashSet<>())).add(latch.land().getMinAddress());
							// Code that nothing names, coming in behind one of these branches, may lose its call.
							if (narrowed) program.getBookmarkManager().setBookmark(branch.getMinAddress(), ghidra.program.model.listing.BookmarkType.INFO,
								LATE, "latched without the landings no way in here takes: code that comes in between the branches from " +
									plan.first().getMinAddress() + " to " + plan.last() + ", and that nothing names, would lose its call; " +
									"a function declared there before analysis is compared, and warned if the plan does not hold for it");
							lifted++;
							latched++;
							again = true;
							// A landing the lifting made sure ends the flow there: code behind it that the
							// entry no longer reaches leaves the body (shrinkToReach).
							if (plan.latches().stream().anyMatch(l -> l.sure())) {
								shrinkToReach(program, function, monitor);
								rehomeSwitches(program, function);
							}
							break;
						}
					}
					catch (Exception e) {
						log.appendMsg(getName(), "left " + branch.getAddress() + " as it was: " + e.getMessage());
					}
				}
				if (!again && latched > before && !waiting.isEmpty()) {
					tried.removeAll(waiting);
					waiting.clear();
					before = latched;
					again = true;
				}
			}
		}
		int held = 0;
		// The released windows, once for the pass. One that ends before its entered NOPs keeps every effect.
		List<Address> releases = new ArrayList<>();
		var marks = program.getBookmarkManager().getBookmarksIterator(ghidra.program.model.listing.BookmarkType.ANALYSIS);
		while (marks.hasNext()) {
			var mark = marks.next();
			if (C6000DelaySlots.RELEASED.equals(mark.getCategory()) && !mark.getComment().startsWith("Native delay window ended"))
				releases.add(mark.getAddress());
		}
		if (!releases.isEmpty()) for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			held += released(program, walker, function, reach(program, function), releases, monitor, log);
		}
		if (held > 0) Msg.info(this, getName() + "> latched " + held + " released window(s)");
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			for (Instruction insn : List.copyOf(rows(program, walker, reach(program, function)))) leaves(program, walker, insn, log);
			// The code before this function may have been lifted before it was one.
			Instruction prior = program.getListing().getInstructionBefore(function.getEntryPoint());
			for (int n = 0; n < 16 && prior != null; n++, prior = program.getListing().getInstructionBefore(prior.getMinAddress()))
				if (!walker.landingsAt(prior.getMinAddress()).isEmpty()) { leaves(program, walker, prior, log); break; }
		}
		if (lifted > 0) Msg.info(this, getName() + "> latched " + lifted + " stretch(es)");
		int kept = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			kept += keepNativeWindows(program, walker, function, monitor);
		}
		if (kept > 0) Msg.info(this, getName() + "> decoded " + kept + " delay window(s) of nests left native");
		// Windows of nests left native are decoded first, so the settle walk below sees their code.
		// Rows where a latched return lands and no way runs on past it.
		int settled = 0;
		// Where each latched jump lands and goes. A row's flow references can be left from an earlier
		// lifting of its stretch, and miss a jump landed there since, so the landings say where they go.
		// Built on the first row that passes settle's own checks: it reads every instruction's landings,
		// and most passes have no such row.
		Map<Address, List<Address>> built = new HashMap<>();
		boolean[] done = { false };
		java.util.function.Supplier<Map<Address, List<Address>>> jumps = () -> {
			if (done[0]) return built;
			done[0] = true;
			for (Instruction insn : program.getListing().getInstructions(true))
				for (var land : walker.landingsAt(insn.getMinAddress()))
					if (land.kind() != 2 && land.target() != null)
						built.computeIfAbsent(land.target(), k -> new ArrayList<>()).add(insn.getMinAddress());
			return built;
		};
		Set<Function> cut = new java.util.TreeSet<>(java.util.Comparator.comparing(Function::getEntryPoint));
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			List<Instruction> rows = new ArrayList<>();
			for (Instruction insn : program.getListing().getInstructions(reach(program, function), true))
				if (!walker.landingsAt(insn.getMinAddress()).isEmpty()) rows.add(insn);
			// A return may land in the code just before a function, another one's last packet.
			Instruction prior = program.getListing().getInstructionBefore(function.getEntryPoint());
			for (int n = 0; n < 16 && prior != null; n++, prior = program.getListing().getInstructionBefore(prior.getMinAddress()))
				if (!walker.landingsAt(prior.getMinAddress()).isEmpty()) { rows.add(prior); break; }
			for (Instruction row : rows) if (settle(program, walker, row, jumps, cut, log)) settled++;
		}
		if (settled > 0) Msg.info(this, getName() + "> " + settled + " return landing(s) with no way on");
		// Code that only such a row fell into is no longer the function's: give the body up, and a
		// switch override there with it, which the decompiler cannot take for a branch it never reaches.
		for (Function function : cut) {
			monitor.checkCancelled();
			CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
		}
		if (!cut.isEmpty()) C6000JumpTableAnalyzer.repairDetachedOverrides(program, monitor, log);
		Confirmation.queue(program);
		return true;
	}

	@Override
	public void analysisEnded(Program program) {
		Confirmation.forget(program);
		super.analysisEnded(program);
	}

	/**
	 * A branch the lifter plans: nested with another transfer, or a predicated call that returns to earlier code, which
	 * needs its return and its fall-through both (issue #66), or a call that returns somewhere other than the end of its
	 * window (issue #155); and where native lifting runs something other than the hardware.
	 */
	private static boolean candidate(C6000CallAnalyzer.Walker walker, Instruction branch) {
		return (walker.nestedTransfer(branch) != null || walker.predicatedBackwardCall(branch) != null || walker.entersFunction(branch)) &&
			walker.nativeMismatch(branch) != null;
	}

	/**
	 * The check that analysis ends with nothing the lifter would latch now, queued behind every analyzer (as
	 * {@link C6000DelayWindowConfirmation}). The lifter plans a function's branches when its code is in the set it is
	 * given; a refusal can rest on code elsewhere (the callee of a call in the nest, say), and a branch native lifting
	 * ran right can stop being so once another branch of the function is latched. Neither brings the function back.
	 * What is still missed when nothing else is left to do keeps its nested-window warning, so only the functions with
	 * one are planned again: where a branch plans now and the plan runs what the hardware does, the function goes back
	 * to the lifter, and then to the warnings, which plan afresh; the lifter queues this check again. A branch goes back
	 * once: if the lifter still does not latch it, its own reasons stand.
	 * <p>
	 * Not named *Analyzer, so Ghidra does not register it as an analyzer of its own.
	 */
	private static final class Confirmation extends AbstractAnalyzer {
		/** After the delay-window confirmation, which can still change windows. */
		private static final AnalysisPriority LAST = new AnalysisPriority("C6000 nested-lift confirmation", Integer.MAX_VALUE / 2 + 1);
		/** The branches each program's functions went back to the lifter for: a branch it latched no better is not sent again. */
		private static final Map<Program, Set<Address>> SENT = java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
		private static final Set<Program> QUEUED = java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));

		private Confirmation() {
			super("C6000 Nested Lift Confirmation", "Plans once more the branches still warned about when analysis is done",
				AnalyzerType.FUNCTION_ANALYZER);
			setPriority(LAST);
		}

		static void queue(Program program) {
			if (!QUEUED.add(program)) return;
			var analysis = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
			if (analysis == null) {
				QUEUED.remove(program);
				return;
			}
			analysis.scheduleOneTimeAnalysis(new Confirmation(), new AddressSet());
		}

		static void forget(Program program) {
			QUEUED.remove(program);
			SENT.remove(program);
		}

		@Override
		public boolean added(Program program, AddressSetView ignored, TaskMonitor monitor, MessageLog log) throws CancelledException {
			QUEUED.remove(program);
			// The warned branches, by function: a warning sits on the branch issued in another's window, and the
			// one whose window that is may be the one that plans.
			Map<Function, Set<Instruction>> warned = new TreeMap<>(java.util.Comparator.comparing(Function::getEntryPoint));
			var walker = new C6000CallAnalyzer.Walker(program);
			var marks = program.getBookmarkManager().getBookmarksIterator(ghidra.program.model.listing.BookmarkType.WARNING);
			while (marks.hasNext()) {
				var mark = marks.next();
				if (!C6000NestedWindowAnalyzer.CATEGORY.equals(mark.getCategory())) continue;
				Function function = program.getFunctionManager().getFunctionContaining(mark.getAddress());
				Instruction branch = program.getListing().getInstructionAt(mark.getAddress());
				if (function == null || branch == null) continue;
				var branches = warned.computeIfAbsent(function, k -> new LinkedHashSet<>());
				branches.add(branch);
				// A window is at most 5 execute packets of 8: the transfers before it whose window holds it.
				Instruction before = program.getListing().getInstructionBefore(branch.getMinAddress());
				for (int n = 0; n < 40 && before != null && function.getBody().contains(before.getMinAddress()); n++,
						before = program.getListing().getInstructionBefore(before.getMinAddress()))
					if (C6000CallAnalyzer.baseName(before).startsWith("B") && walker.nestedTransfer(before) instanceof Instruction inner &&
							inner.getMinAddress().equals(branch.getMinAddress())) branches.add(before);
			}
			Set<Address> sent = SENT.computeIfAbsent(program, k -> java.util.Collections.synchronizedSet(new HashSet<>()));
			AddressSet retry = new AddressSet();
			for (var entry : warned.entrySet()) {
				monitor.checkCancelled();
				Function function = entry.getKey();
				if (C6000ProgramActions.hasActiveReview(program, function)) continue;
				for (Instruction branch : entry.getValue()) {
					if (!candidate(walker, branch)) continue;
					var plan = walker.liftPlan(branch);
					// A plan the lifter checked and dropped (issue #140) stays dropped.
					if (plan != null && walker.liftMismatch(plan, branch) == null && dropped(program, branch.getAddress()) == null &&
							sent.add(branch.getAddress())) {
						retry.add(function.getBody());
						break;
					}
				}
			}
			if (retry.isEmpty()) return true;
			var analysis = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
			if (analysis == null) return true;
			// The lifter runs first (its priority is the lower), then the warnings for the same functions.
			analysis.scheduleOneTimeAnalysis(new C6000NestedLiftAnalyzer(), retry);
			analysis.scheduleOneTimeAnalysis(new C6000NestedWindowAnalyzer(), retry);
			Msg.info(C6000NestedLiftAnalyzer.class, "C6000 Nested Lift Confirmation> " + retry.getNumAddressRanges() +
				" range(s) of functions still warned about plan now: lifting them again");
			return true;
		}
	}

	/** Where the returns land of plans that end before a CALLP: another plan may begin behind it, and land its own there. */
	private static final Map<Program, Set<Address>> CUT = java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/** The category of the note on a stretch latched without every landing. */
	static final String LATE = "C6000 Late Entry";

	private static List<Instruction> rows(Program program, C6000CallAnalyzer.Walker walker, AddressSetView set) {
		List<Instruction> rows = new ArrayList<>();
		for (Instruction insn : program.getListing().getInstructions(set, true))
			if (!walker.landingsAt(insn.getMinAddress()).isEmpty()) rows.add(insn);
		return rows;
	}

	/**
	 * Two returns land on one instruction. Each plan sees only its own branches, so none may know that one
	 * of them always leaves; the decompiler then takes the code behind in, another function's or a stub's,
	 * and loses the value returned. Where every way there issues a branch that lands here, and the
	 * listing so runs what the hardware runs, the last return has no fall-through. Its p-code goes on at
	 * the next instruction all the same if its latch is not set (c6000.sinc Land).
	 */
	private static void leaves(Program program, C6000CallAnalyzer.Walker walker, Instruction row, MessageLog log) {
		var listing = program.getListing();
		Address site = row.getMinAddress();
		if (!CUT.getOrDefault(program, Set.of()).contains(site)) return;
		var held = walker.landingsAt(site);
		var end = held.isEmpty() ? null : held.get(held.size() - 1);
		if (held.size() < 2 || held.get(0).kind() != 3 || end.kind() != 3 || end.sure() || row.getFallThrough() == null) return;
		Set<Integer> slots = new HashSet<>();
		for (var land : held) if (land.kind() == 3) slots.add(land.slot());
		// Every way back ends at a branch that lands here.
		List<Instruction> branches = new ArrayList<>();
		java.util.Deque<Instruction> work = new java.util.ArrayDeque<>(List.of(row));
		Set<Address> seen = new HashSet<>();
		while (!work.isEmpty()) {
			Instruction at = work.pop();
			if (!seen.add(at.getMinAddress())) continue;
			if (seen.size() > 4 * C6000CallAnalyzer.MAX_WINDOW) return;
			if (C6000PacketStagingAnalyzer.inert(at) && slots.contains(C6000PacketStagingAnalyzer.field(at, "c_latch_t"))) {
				branches.add(at);
				continue;
			}
			// A way in the planner knows too: a function or program entry, or an address held as data.
			if (walker.externalEntry(at)) return;
			for (Reference ref : program.getReferenceManager().getReferencesTo(at.getMinAddress())) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isCall()) continue;
				Instruction from = listing.getInstructionContaining(ref.getFromAddress());
				if (from != null) work.add(from);
			}
			Address fell = at.getFallFrom();
			Instruction prior = fell == null ? null : listing.getInstructionContaining(fell);
			if (prior != null) work.add(prior);
		}
		if (branches.isEmpty()) return;
		Map<Register, BigInteger> fields = new HashMap<>();
		put(program, fields, "c_land" + held.size() + "_sure", 1);
		try {
			var undo = C6000DelaySlots.relift(program, site, row.getMaxAddress(), Map.of(site, fields));
			for (Instruction branch : branches) {
				Instruction now = listing.getInstructionAt(branch.getMinAddress());
				if (now != null && walker.nativeMismatch(now) == null) continue;
				undo.putBack();
				return;
			}
			C6000DelaySlots.announce(program, new ghidra.program.model.address.AddressSet(site, row.getMaxAddress()));
		}
		catch (Exception e) {
			log.appendMsg("C6000 Nested Branch Lifting", "left the landing at " + site + " as it was: " + e.getMessage());
		}
	}

	/**
	 * Only returns land behind {@code row}, the code behind it is other code (a function's entry,
	 * another function's body, code no function owns, or code of its own function that no jump
	 * reaches, which {@code cut} then gives up), and every way there either issues a
	 * branch that lands there, or falls in from the window of an unpredicated jump or return of the listing's own whose
	 * last delay cycle {@code row} issues: no way runs on past {@code row}. Each lifting sees only its
	 * own stretch, so it cannot know that; the landing kept its fall-through, and the decompiler took
	 * in the code behind, often another function's, that no run reaches. The last return is made
	 * sure, so {@code row} has no fall-through, and that is kept only where every branch that lands
	 * there still runs what the hardware runs.
	 */
	private static boolean settle(Program program, C6000CallAnalyzer.Walker walker, Instruction row,
			java.util.function.Supplier<Map<Address, List<Address>>> jumps, Set<Function> cut, MessageLog log) {
		var listing = program.getListing();
		Address site = row.getMinAddress();
		var held = walker.landingsAt(site);
		if (held.isEmpty() || held.size() > 2 || row.getFallThrough() == null) return false;
		// Only where what follows is other code: a function's entry, another function's body, code no
		// function owns, or code of its own body that no jump reaches, which only this fall-through
		// entered. Where a jump of the function reaches it, the fall-through is left to the decompiler.
		var functions = program.getFunctionManager();
		Address next = row.getFallThrough();
		Function own = functions.getFunctionContaining(site), behind = functions.getFunctionContaining(next);
		boolean inside = functions.getFunctionAt(next) == null && behind != null && behind.equals(own);
		if (inside && jumpedTo(program, next, row)) return false;
		Set<Integer> slots = new HashSet<>();
		for (var land : held) {
			if (land.kind() != 3 || land.sure()) return false;
			slots.add(land.slot());
		}
		// Each way back carries the latches that would still land here. Latches are reused: a branch
		// beyond a row that lands the same latch lands there, not here. Code that falls through a row
		// has every latch landed there clear; code a landing's jump brings here only that landing's.
		record Way(Instruction at, Set<Integer> live) {}
		List<Instruction> branches = new ArrayList<>();
		java.util.Deque<Way> work = new java.util.ArrayDeque<>(List.of(new Way(row, slots)));
		Set<Way> seen = new HashSet<>();
		while (!work.isEmpty()) {
			Way way = work.pop();
			Instruction at = way.at();
			Set<Integer> live = way.live();
			if (!seen.add(new Way(at, live))) continue;
			if (seen.size() > 4 * C6000CallAnalyzer.MAX_WINDOW) return false;
			if (C6000PacketStagingAnalyzer.inert(at) && live.contains(C6000PacketStagingAnalyzer.field(at, "c_latch_t"))) {
				branches.add(at);
				continue;
			}
			// A way in the planner knows too: a function or program entry, or an address held as data.
			if (walker.externalEntry(at)) return false;
			Set<Address> ways = new java.util.LinkedHashSet<>(jumps.get().getOrDefault(at.getMinAddress(), List.of()));
			for (Reference ref : program.getReferenceManager().getReferencesTo(at.getMinAddress())) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isCall()) continue;
				Instruction from = listing.getInstructionContaining(ref.getFromAddress());
				if (from == null) return false;
				if (ref.getReferenceType().isOverride() || jumpsTo(from, at.getMinAddress())) ways.add(from.getMinAddress());
			}
			for (Address source : ways) {
				Instruction from = listing.getInstructionAt(source);
				Set<Integer> left = new HashSet<>(live);
				for (var land : walker.landingsAt(from.getMinAddress()))
					if (at.getMinAddress().equals(land.target())) left.remove(land.slot());
				// A way on which every such latch is cleared comes in with none of them set.
				if (left.isEmpty()) return false;
				work.add(new Way(from, left));
			}
			Address fell = at.getFallFrom();
			Instruction from = fell == null ? null : listing.getInstructionContaining(fell);
			// What falls in from a window that ends at row leaves there.
			if (from != null && !walker.windowEndsIn(from, row)) {
				Set<Integer> left = new HashSet<>(live);
				for (var land : walker.landingsAt(from.getMinAddress())) left.remove(land.slot());
				if (left.isEmpty()) return false;
				work.add(new Way(from, left));
			}
		}
		if (branches.isEmpty()) return false;
		Map<Register, BigInteger> fields = new HashMap<>();
		put(program, fields, "c_land" + held.size() + "_sure", 1);
		try {
			var undo = C6000DelaySlots.relift(program, site, row.getMaxAddress(), Map.of(site, fields));
			for (Instruction branch : branches) {
				Instruction now = listing.getInstructionAt(branch.getMinAddress());
				if (now != null && walker.nativeMismatch(now) == null) continue;
				undo.putBack();
				return false;
			}
			C6000DelaySlots.announce(program, new ghidra.program.model.address.AddressSet(site, row.getMaxAddress()));
			if (inside) cut.add(own);
			return true;
		}
		catch (Exception e) {
			log.appendMsg("C6000 Nested Branch Lifting", "left the landing at " + site + " as it was: " + e.getMessage());
			return false;
		}
	}

	/**
	 * Whether {@code from} still jumps to {@code at}: its p-code branches there, or it jumps through a
	 * register (a switch, whose cases only the references name).
	 */
	private static boolean jumpsTo(Instruction from, Address at) {
		for (PcodeOp op : from.getPcode()) {
			int code = op.getOpcode();
			if (code == PcodeOp.BRANCHIND) return true;
			if ((code == PcodeOp.BRANCH || code == PcodeOp.CBRANCH) && op.getInput(0).isAddress() &&
				op.getInput(0).getAddress().equals(at)) return true;
		}
		return false;
	}

	/** Whether a jump, a switch case or an override reaches {@code at} other than from {@code row}. */
	private static boolean jumpedTo(Program program, Address at, Instruction row) {
		for (Reference ref : program.getReferenceManager().getReferencesTo(at))
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isCall() && !row.contains(ref.getFromAddress())) return true;
		return false;
	}

	/**
	 * A branch's five delay slots are the execute packets that follow it in address order, and they
	 * always run (SPRUFE8B 4.2.6, Figure 4-18). Delay Slots lays no window that holds another transfer and
	 * leaves it to the lifting; where the nest stays native (refused, dropped, or overridden by the user),
	 * its window would be decoded by nothing and fall out of the function. Decode it as plain code and keep
	 * it in the body (the plugin's reach takes in a branch's delay window); the nest keeps its warning.
	 */
	static int keepNativeWindows(Program program, C6000CallAnalyzer.Walker walker, Function function, TaskMonitor monitor)
			throws CancelledException {
		int kept = 0;
		var listing = program.getListing();
		List<Instruction> branches = new ArrayList<>();
		for (Instruction branch : listing.getInstructions(function.getBody(), true)) branches.add(branch);
		ghidra.program.disassemble.Disassembler disassembler = null;
		var body = new ghidra.program.model.address.AddressSet(function.getBody());
		List<ghidra.program.model.address.AddressSet> windows = new ArrayList<>();
		for (Instruction branch : branches) {
			monitor.checkCancelled();
			String op = C6000CallAnalyzer.baseName(branch);
			if (!op.startsWith("B") || op.startsWith("BITC") || op.startsWith("BITR") || C6000PacketStagingAnalyzer.inert(branch)) continue;
			// A prototype's own delay slots may be just the rest of its execute packet (a BNOP beside other
			// instructions): whether the window is decoded is asked of the window itself. That is asked
			// first: it is the same walk nestedTransfer starts with, and most windows are decoded.
			List<Instruction> window = walker.delayWindow(branch);
			if (window == null || window.isEmpty()) continue;
			Address first = window.get(0).getMinAddress(), last = window.get(window.size() - 1).getMaxAddress();
			boolean missing = false;
			for (Instruction slot : window) missing |= listing.getInstructionAt(slot.getMinAddress()) == null;
			if (!missing || listing.getDefinedDataContaining(first) != null) continue;
			if (walker.nestedTransfer(branch) == null) continue;
			var decode = new ghidra.program.model.address.AddressSet(first, last);
			if (disassembler == null)
				disassembler = ghidra.program.disassemble.Disassembler.getDisassembler(C6000Recording.raw(program), monitor, null);
			// From each slot not yet decoded: the disassembler stops where code already is (the branch's own
			// execute packet, say), so starting at the first slot may decode nothing.
			for (Instruction slot : window)
				if (listing.getInstructionAt(slot.getMinAddress()) == null)
					C6000DelaySlots.announce(program, disassembler.disassemble(slot.getMinAddress(),
						new ghidra.program.model.address.AddressSet(slot.getMinAddress(), last), false));
			var decoded = new ghidra.program.model.address.AddressSet();
			for (Instruction slot : listing.getInstructions(decode, true)) decoded.add(slot.getMinAddress(), slot.getMaxAddress());
			body.add(decoded);
			windows.add(decoded);
			kept++;
		}
		// One body for all the windows: each change of a body queues the function for every function
		// analyzer again.
		if (body.equals(function.getBody())) return kept;
		try {
			function.setBody(body);
		}
		catch (ghidra.program.database.function.OverlappingFunctionException e) {
			// Another function holds some window's code: it stays decoded, in that function. The others
			// are still kept, one at a time.
			for (var decoded : windows) {
				var one = new ghidra.program.model.address.AddressSet(function.getBody());
				one.add(decoded);
				try {
					if (!one.equals(function.getBody())) function.setBody(one);
				}
				catch (ghidra.program.database.function.OverlappingFunctionException again) {
					// As above.
				}
			}
		}
		return kept;
	}

	/**
	 * A jump into another function that is reached with a link of this function in B3 on one way and
	 * the caller's on another (issue #151): each jump that brings the other link becomes a tail call
	 * of that function itself, and the jump is left with the one link, as the call it then is.
	 */
	private static int thread(Program program, C6000CallAnalyzer.Walker walker, Function function, TaskMonitor monitor) throws CancelledException {
		int done = 0;
		var references = program.getReferenceManager();
		List<Instruction> branches = new ArrayList<>();
		for (Instruction branch : program.getListing().getInstructions(reach(program, function), true)) branches.add(branch);
		for (Instruction branch : branches) {
			monitor.checkCancelled();
			if (!C6000CallAnalyzer.baseName(branch).startsWith("B") || branch.getRegister(0) != null || C6000PacketStagingAnalyzer.inert(branch)) continue;
			Address[] to = C6000PacketStagingAnalyzer.hardware(branch).getDefaultFlows();
			Function entered = to.length == 1 ? program.getFunctionManager().getFunctionAt(to[0]) : null;
			if (entered == null || entered.equals(function)) continue;
			List<Instruction> jumps = walker.threadSplit(branch);
			if (jumps == null) continue;
			for (Instruction jump : jumps) {
				for (Reference ref : references.getReferencesFrom(jump.getMinAddress()))
					if (ref.getReferenceType().isFlow() && ref.getToAddress().equals(branch.getMinAddress())) references.delete(ref);
				jump.setFlowOverride(ghidra.program.model.listing.FlowOverride.CALL_RETURN);
				// Ghidra sends an instruction's CALL to the target of its primary call reference.
				Reference call = references.addMemoryReference(jump.getMinAddress(), to[0],
					C6000CallAnalyzer.predicate(jump) == null ? ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL :
						ghidra.program.model.symbol.RefType.CONDITIONAL_CALL,
					ghidra.program.model.symbol.SourceType.ANALYSIS, Reference.MNEMONIC);
				references.setPrimary(call, true);
			}
			// Delayed Calls looks at the jump again, now reached with the one link.
			C6000DelaySlots.announce(program, new ghidra.program.model.address.AddressSet(branch.getMinAddress(), branch.getMaxAddress()));
			done++;
		}
		if (done > 0) ghidra.app.cmd.function.CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
		return done;
	}

	/**
	 * A branch whose native window was released for the decompiler (issue #52) transfers before its
	 * slots, though they run first (SPRUFE8B 3.12 B (Table 3-19), 4.2.6): a call gets none of the
	 * arguments set there. Latched, it lands behind them, and nothing overlaps. Tried last, so the
	 * nests come first. {@code releases}: the released windows' branches in the program.
	 */
	private int released(Program program, C6000CallAnalyzer.Walker walker, Function function, AddressSetView set, List<Address> releases,
			TaskMonitor monitor, MessageLog log) throws CancelledException {
		int count = 0;
		List<Address> sites = new ArrayList<>();
		for (Address at : releases) {
			// Code no function owns goes with the function before it, as where its window was released.
			var before = program.getFunctionManager().getFunctionContaining(at) != null ? null : program.getFunctionManager().getFunctions(at, false);
			if (set.contains(at) || before != null && before.hasNext() && before.next().equals(function)) sites.add(at);
		}
		var bookmarks = program.getBookmarkManager();
		for (Address site : sites) {
			monitor.checkCancelled();
			Instruction branch = program.getListing().getInstructionAt(site);
			if (branch == null) continue;
			var mark = bookmarks.getBookmark(site, ghidra.program.model.listing.BookmarkType.ANALYSIS, C6000DelaySlots.RELEASED);
			String now = mark == null ? null : mark.getComment(), suffix;
			if (C6000PacketStagingAnalyzer.inert(branch)) {
				// A nest latched it; one this latched before keeps its note.
				suffix = now != null && now.contains("; latched: ") ? null : "; latched with the nest it is in";
			}
			else if (branch.isInDelaySlot()) suffix = "; not latched: it is in another branch's delay slot";
			else {
				var plan = walker.liftPlan(branch);
				String why = plan == null ? walker.liftRefusal : walker.liftMismatch(plan, branch);
				if (why == null) try {
					if (lift(program, walker, plan, branch, true)) why = "";
					else why = dropped(program, site);
				}
				catch (Exception e) {
					why = e.getMessage() != null ? e.getMessage() : e.toString();
					log.appendMsg(getName(), "left " + site + " as it was: " + why);
				}
				if (why != null && why.isEmpty()) count++;
				suffix = why != null && why.isEmpty() ? "; latched: it lands behind its slots, which run first" : "; not latched: " + why;
			}
			// The release note says what became of the window.
			if (now != null && suffix != null)
				bookmarks.setBookmark(site, ghidra.program.model.listing.BookmarkType.ANALYSIS, C6000DelaySlots.RELEASED,
					now.replaceFirst("; (not )?latched.*$", "") + suffix);
		}
		return count;
	}

	/**
	 * The function's body, and the code no function owns that its flow runs on into. A body is fitted
	 * to the windows its code had when it was made: a call's return point that was another window's
	 * delay slot then is not entered from outside, and what follows it stays out of the body though
	 * the function, and the decompiler, run it (issue #156).
	 */
	/** {@code insn} is the last delay slot of a native window whose branch has no fall-through. */
	static boolean leftBehind(ghidra.program.model.listing.Listing listing, Instruction insn) {
		if (!insn.isInDelaySlot()) return false;
		Instruction after = listing.getInstructionAt(insn.getFallThrough());
		if (after != null && after.isInDelaySlot()) return false;
		Instruction branch = insn;
		while (branch != null && branch.isInDelaySlot()) branch = listing.getInstructionBefore(branch.getMinAddress());
		if (branch == null || branch.getFlowType().hasFallthrough()) return false;
		// A jump from outside the window into this slot or an earlier one brings no branch in flight
		// with it: on that path the slot falls through as any instruction does. (A pre-empted jump's
		// edge to its target is dropped, C6000DelaySlots.neutralise, so it does not count.)
		for (Instruction slot = listing.getInstructionAfter(branch.getMaxAddress());
				slot != null && slot.getMinAddress().compareTo(insn.getMinAddress()) <= 0;
				slot = listing.getInstructionAfter(slot.getMaxAddress())) {
			for (var ref : slot.getReferenceIteratorTo()) {
				if (!ref.getReferenceType().isJump() || ref.getReferenceType().isFallthrough()) continue;
				Address from = ref.getFromAddress();
				if (from.compareTo(branch.getMinAddress()) < 0 || from.compareTo(insn.getMaxAddress()) > 0) return false;
			}
		}
		return true;
	}

	/** Code {@code function} may take: no function's, or with {@code own} what its body already holds. */
	private static boolean owned(Function holder, Function function, boolean own) {
		return holder == null || own && holder.equals(function);
	}

	static ghidra.program.model.address.AddressSetView reach(Program program, Function function) {
		return reach(program, function, false);
	}

	/** A fetch packet header word: the last word of a 32-byte packet with 1110 in its top bits. */
	private static boolean header(Program program, Address at) {
		try {
			return (at.getOffset() & 31) == 28 && (program.getMemory().getInt(at) >>> 28) == 0xe;
		}
		catch (ghidra.program.model.mem.MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException e) {
			return false;
		}
	}

	/**
	 * Another routine starts here: an external entry point, or another function's entry. Code reached
	 * past it is that routine's, whatever flow runs into it (a fall-through out of a window's last
	 * slot that a jump lands on, before a function exists there).
	 */
	private static boolean otherEntry(Program program, Address at, Function function) {
		if (at.equals(function.getEntryPoint())) return false;
		return program.getSymbolTable().isExternalEntryPoint(at) || program.getFunctionManager().getFunctionAt(at) != null;
	}

	/**
	 * The code the function runs from its entry alone: what {@link #reach} follows, starting at the
	 * entry and not at a body. A body Ghidra computed follows the listing's fall-through out of a
	 * return's last delay slot, through padding, into the next function where that was no function
	 * yet, and a far jump through a register into another routine; this does not.
	 */
	static ghidra.program.model.address.AddressSetView fromEntry(Program program, Function function) {
		return reach(program, function, true);
	}

	private static ghidra.program.model.address.AddressSetView reach(Program program, Function function, boolean entryOnly) {
		var functions = program.getFunctionManager();
		var listing = program.getListing();
		ghidra.program.model.address.AddressSet set = new ghidra.program.model.address.AddressSet();
		java.util.Deque<Instruction> work = new java.util.ArrayDeque<>();
		if (entryOnly) {
			Instruction entry = listing.getInstructionAt(function.getEntryPoint());
			if (entry == null) return function.getBody();
			for (Instruction insn = entry; insn != null; ) {
				set.add(insn.getMinAddress(), insn.getMaxAddress());
				work.add(insn);
				Instruction slot = listing.getInstructionAfter(insn.getMaxAddress());
				insn = slot != null && slot.isInDelaySlot() && slot.getMinAddress().equals(insn.getMaxAddress().next()) ? slot : null;
			}
		}
		else {
			set.add(function.getBody());
			for (Instruction insn : listing.getInstructions(function.getBody(), true)) work.add(insn);
		}
		boolean undecoded = false;
		C6000CallAnalyzer.Walker walker = null;
		var body = function.getBody();
		// ponytail: a bound on the code followed.
		for (int budget = entryOnly ? 65536 : 4096; !work.isEmpty() && budget > 0;) {
			Instruction insn = work.pop();
			List<Address> next = new ArrayList<>();
			// The listing gives a window's last delay slot a fall-through whatever its branch does:
			// behind a branch that always goes, nothing runs on (issue #164).
			if (insn.getFallThrough() != null && !leftBehind(listing, insn)) next.add(insn.getFallThrough());
			List<Address> jumps = new ArrayList<>();
			for (Reference ref : insn.getReferencesFrom())
				if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isCall()) jumps.add(ref.getToAddress());
			// And where its p-code jumps: an instruction a latched branch lands behind may have no
			// reference for that flow.
			if (entryOnly) for (var op : insn.getPcode()) {
				int code = op.getOpcode();
				if ((code == ghidra.program.model.pcode.PcodeOp.BRANCH || code == ghidra.program.model.pcode.PcodeOp.CBRANCH) &&
					op.getInput(0).isAddress() && !jumps.contains(op.getInput(0).getAddress())) jumps.add(op.getInput(0).getAddress());
			}
			// What issues in a jump's delay window runs before the jump takes effect (SPRUFE8B 3.4), also
			// where the listing marks none of it as a delay slot: a branch through a register with a
			// second branch issued in its window, or BNOP with fewer than five NOPs. The instruction's
			// own flow: one a latched branch lands behind has that branch's flow in the listing, and
			// issues no branch, so no window follows it.
			if (entryOnly && C6000PacketStagingAnalyzer.hardware(insn).getFlowType().isJump() && !C6000PacketStagingAnalyzer.inert(insn)) {
				if (walker == null) walker = new C6000CallAnalyzer.Walker(program);
				List<Instruction> window = walker.delayWindow(insn);
				if (window != null) for (Instruction slot : window) next.add(slot.getMinAddress());
			}
			// A latched branch transfers to its target when taken (SPRUFE8B 3.4), wherever its landing
			// is placed, or where the plan placed none: its target is reached too.
			if (entryOnly && C6000PacketStagingAnalyzer.inert(insn) && insn.getRegister(0) == null)
				for (Object o : insn.getOpObjects(0))
					if (o instanceof Address target && !jumps.contains(target)) jumps.add(target);
			// A jump through a register that nothing has resolved goes somewhere in this function
			// as far as anyone knows (a local label held in a register): the code behind it that
			// the body had stays, since no flow can show how it is reached.
			if (entryOnly && jumps.isEmpty() && insn.getFlowType().isJump() && insn.getFlowType().isComputed() && !insn.getFlowType().isTerminal()) {
				Instruction after = listing.getInstructionAfter(insn.getMaxAddress());
				while (after != null && after.isInDelaySlot()) after = listing.getInstructionAfter(after.getMaxAddress());
				if (after != null && function.getBody().contains(after.getMinAddress())) next.add(after.getMinAddress());
			}
			// A branch through a register with one known target is a far jump: to a function, as a
			// trampoline's is, not to more of this one. A switch's has several.
			boolean far = jumps.size() == 1 && insn.getFlowType().isComputed();
			if (!far) for (Address at : jumps) {
				// Code another function also jumps to is a function both tail-call, not part of either.
				// A reference from this function's own body is this function's (bodies do not overlap); the first
				// from another one decides.
				boolean shared = false;
				for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
					if (!ref.getReferenceType().isFlow() || body.contains(ref.getFromAddress())) continue;
					Function from = functions.getFunctionContaining(ref.getFromAddress());
					if (shared = from != null && !from.equals(function)) break;
				}
				// A latched branch that lands here may leave others in flight, which land in the
				// code it goes to: that code runs as part of this function whoever else jumps there.
				if (!shared || C6000PacketStagingAnalyzer.landing(insn)) next.add(at);
			}
			for (Address at : next) {
				Instruction to = listing.getInstructionAt(at);
				// A fetch packet's header issues nothing (SPRUFE8B 3.10.2): a fall-through onto one goes on
				// at the packet after it, as C6000DelaySlots.resume does.
				if (to == null && header(program, at)) {
					at = at.add(4);
					to = listing.getInstructionAt(at);
				}
				// Bytes nothing has decoded (an instruction the listing left undefined, often between two parts
				// of the body): the body's next decoded instruction close behind runs next.
				if (to == null && entryOnly && listing.getDefinedDataContaining(at) == null) {
					Instruction after = listing.getInstructionAfter(at);
					if (after != null && function.getBody().contains(after.getMinAddress()) && after.getMinAddress().subtract(at) < 32) to = after;
				}
				// Code the function goes to that nothing has decoded yet: what it runs is not known.
				undecoded |= to == null && listing.getDefinedDataContaining(at) == null && program.getMemory().contains(at);
				// With its delay slots, which the listing reaches from no flow.
				while (to != null && !set.contains(to.getMinAddress()) && owned(functions.getFunctionContaining(to.getMinAddress()), function, entryOnly) &&
					!otherEntry(program, to.getMinAddress(), function)) {
					set.add(to.getMinAddress(), to.getMaxAddress());
					work.add(to);
					budget--;
					Instruction slot = listing.getInstructionAfter(to.getMaxAddress());
					to = slot != null && slot.isInDelaySlot() && slot.getMinAddress().equals(to.getMaxAddress().next()) ? slot : null;
				}
			}
		}
		// Then the body it has is not cut down to the part that could be followed.
		if (entryOnly && undecoded) set.add(function.getBody());
		return set;
	}

	/** Why the last plan for each branch was dropped though its check passed, for the warning that stays. */
	private static final Map<Program, Map<Address, String>> DROPPED = java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	static String dropped(Program program, Address branch) {
		Map<Address, String> reasons = DROPPED.get(program);
		return reasons == null ? null : reasons.get(branch);
	}

	private static boolean drop(Program program, Instruction outer, String why) {
		DROPPED.computeIfAbsent(program, k -> new java.util.concurrent.ConcurrentHashMap<>()).put(outer.getMinAddress(), why);
		return false;
	}

	/** The first of an instruction's two landings the fields to write do not fill yet. */
	private static String freeLanding(Program program, Map<Register, BigInteger> land) {
		return land.containsKey(program.getRegister("c_land1")) ? "c_land2" : "c_land1";
	}

	/** {@code held}, a landing the instruction at {@code at} carries already, into the fields to write there. */
	private static void putLanding(Program program, Map<Register, BigInteger> land, String slot, Address at,
			C6000CallAnalyzer.Walker.Landing held) {
		put(program, land, slot, held.kind() == 4 ? 3 : held.kind());
		put(program, land, slot + "_t", held.slot());
		put(program, land, slot + "_ind", held.target() == null ? 1 : 0);
		put(program, land, slot + "_sure", held.sure() ? 1 : 0);
		put(program, land, slot + "_disp", held.target() == null ? 0 : (int) ((held.target().getOffset() - (at.getOffset() & ~31L)) / 2));
	}

	private static boolean lift(Program program, C6000CallAnalyzer.Walker walker, final C6000CallAnalyzer.Walker.Lifting planned,
			Instruction outer) throws Exception {
		return lift(program, walker, planned, outer, false);
	}

	/** {@code beside}: the stretch is latched beside others that hold; every landing there but its own stays, and they must go on holding. */
	private static boolean lift(Program program, C6000CallAnalyzer.Walker walker, final C6000CallAnalyzer.Walker.Lifting planned,
			Instruction outer, boolean beside) throws Exception {
		Map<Address, String> reasons = DROPPED.get(program);
		if (reasons != null) reasons.remove(outer.getMinAddress());
		C6000CallAnalyzer.Walker.Lifting plan = planned;
		Address start = plan.first().getMinAddress();
		// A landing some other stretch put on an instruction of this one stays: the instruction
		// carries it beside the plan's own, and the plan keeps off that stretch's latch, which may
		// be set while this stretch runs (issue #140).
		Map<Address, List<C6000CallAnalyzer.Walker.Landing>> foreign = new TreeMap<>();
		Set<Integer> theirs = new HashSet<>();
		for (Instruction insn : program.getListing().getInstructions(new ghidra.program.model.address.AddressSet(start, plan.last()), true))
			for (var held : walker.landingsAt(insn.getMinAddress()))
				if (planned.latches().stream().noneMatch(l -> l.land().getMinAddress().equals(insn.getMinAddress()) &&
						(own(program, l, held) || !beside && l.kind() == held.kind() && java.util.Objects.equals(l.target(), held.target()) &&
							!others(program, planned, held)))) {
					foreign.computeIfAbsent(insn.getMinAddress(), k -> new ArrayList<>()).add(held);
					theirs.add(held.slot());
				}
		// Outside the stretch too: an instruction a latch of the plan lands behind keeps another
		// stretch's landings, unless the plan lands its own branch there again (an earlier lifting of
		// it, issue #139).
		for (var latch : planned.latches()) {
			Address at = latch.land().getMinAddress();
			if (at.compareTo(start) >= 0 && at.compareTo(plan.last()) <= 0 || foreign.containsKey(at)) continue;
			for (var held : walker.landingsAt(at)) {
				if (planned.latches().stream().anyMatch(l -> l.land().getMinAddress().equals(at) && own(program, l, held))) continue;
				foreign.computeIfAbsent(at, k -> new ArrayList<>()).add(held);
				theirs.add(held.slot());
			}
		}
		// And the latches of a stretch the plan's runs go through with one of its own still set.
		theirs.addAll(planned.beside().slots());
		// So does a branch another stretch latched: relifting this one without its fields would make
		// it a native branch again and leave its landing with nothing to land.
		Map<Address, Instruction> latchedBefore = new TreeMap<>();
		for (Instruction insn : program.getListing().getInstructions(new ghidra.program.model.address.AddressSet(start, plan.last()), true))
			if (C6000PacketStagingAnalyzer.inert(insn) && planned.latches().stream().noneMatch(l -> l.branch().getMinAddress().equals(insn.getMinAddress()))) {
				latchedBefore.put(insn.getMinAddress(), insn);
				theirs.add(C6000PacketStagingAnalyzer.field(insn, "c_latch_t"));
			}
		for (var latch : planned.latches()) {
			Address at = latch.land().getMinAddress();
			Instruction site = program.getListing().getInstructionAt(at);
			if ((at.compareTo(start) < 0 || at.compareTo(plan.last()) > 0) && site != null && C6000PacketStagingAnalyzer.inert(site) &&
				planned.latches().stream().noneMatch(l -> l.branch().getMinAddress().equals(at))) {
				latchedBefore.put(at, site);
				theirs.add(C6000PacketStagingAnalyzer.field(site, "c_latch_t"));
			}
		}
		if (!theirs.isEmpty()) {
			Set<Integer> used = new HashSet<>(theirs);
			for (var latch : plan.latches()) used.add(latch.slot());
			Map<Integer, Integer> renumbered = new HashMap<>();
			for (var latch : plan.latches()) {
				if (!theirs.contains(latch.slot()) || renumbered.containsKey(latch.slot())) continue;
				int free = 0;
				while (free < 8 && used.contains(free)) free++;
				if (free == 8) return drop(program, outer, "another stretch's landing inside it leaves no free latch");
				used.add(free);
				renumbered.put(latch.slot(), free);
			}
			if (!renumbered.isEmpty()) {
				List<C6000CallAnalyzer.Walker.Latch> latches = new ArrayList<>();
				for (var latch : plan.latches()) latches.add(new C6000CallAnalyzer.Walker.Latch(latch.branch(),
					renumbered.getOrDefault(latch.slot(), latch.slot()), latch.land(), latch.kind(), latch.target(), latch.sure()));
				plan = new C6000CallAnalyzer.Walker.Lifting(plan.first(), plan.last(), latches, planned.beside());
			}
		}
		Map<Address, Map<Register, BigInteger>> fields = new TreeMap<>();
		Map<Address, Integer> landings = new HashMap<>();
		for (var entry : latchedBefore.entrySet()) {
			var branch = fields.computeIfAbsent(entry.getKey(), k -> new HashMap<>());
			put(program, branch, "c_inert_wrap", entry.getValue().getRegister(0) != null ? 2 : 1);
			put(program, branch, "c_inert", 1);
			put(program, branch, "c_latch_t", C6000PacketStagingAnalyzer.field(entry.getValue(), "c_latch_t"));
			put(program, branch, "c_flow_delay", 0);
		}
		// The other stretch's landings first, as they were; but a jump that always goes last, behind this one's.
		for (var entry : foreign.entrySet()) {
			Address at = entry.getKey();
			var land = fields.computeIfAbsent(at, k -> new HashMap<>());
			Instruction site = program.getListing().getInstructionAt(at);
			if (site != null && C6000PacketStagingAnalyzer.inert(site)) {
				// A latched branch of that stretch: its own fields stay too.
				put(program, land, "c_inert_wrap", site.getRegister(0) != null ? 2 : 1);
				put(program, land, "c_inert", 1);
				put(program, land, "c_latch_t", C6000PacketStagingAnalyzer.field(site, "c_latch_t"));
				put(program, land, "c_flow_delay", 0);
			}
			else put(program, land, "c_staged", 1);
			for (var held : entry.getValue()) {
				if (landings.merge(at, 1, Integer::sum) > 2) return drop(program, outer, "the instruction at " + at + " would carry three landings");
				if (!held.goesLast()) putLanding(program, land, freeLanding(program, land), at, held);
			}
		}
		for (var latch : plan.latches()) {
			var branch = fields.computeIfAbsent(latch.branch().getMinAddress(), k -> new HashMap<>());
			put(program, branch, "c_inert_wrap", latch.branch().getRegister(0) != null ? 2 : 1);
			put(program, branch, "c_inert", 1);
			put(program, branch, "c_latch_t", latch.slot());
			put(program, branch, "c_flow_delay", 0);
		}
		for (var latch : plan.latches()) {
			Address at = latch.land().getMinAddress();
			var land = fields.computeIfAbsent(at, k -> new HashMap<>());
			int count = landings.merge(at, 1, Integer::sum);
			if (count > 2) return drop(program, outer, "the instruction at " + at + " would carry three landings, another stretch's among them");
			String slot = freeLanding(program, land);
			// A plain instruction carries the landing in its wrapper; a latched branch in its own ending.
			if (!land.containsKey(program.getRegister("c_inert"))) put(program, land, "c_staged", 1);
			put(program, land, slot, latch.kind() == 4 ? 3 : latch.kind());
			put(program, land, slot + "_t", latch.slot());
			put(program, land, slot + "_ind", latch.target() == null ? 1 : 0);
			long disp = latch.target() == null ? 0 : (latch.target().getOffset() - (at.getOffset() & ~31L)) / 2;
			put(program, land, slot + "_sure", latch.sure() ? 1 : 0);
			if (disp < -(1 << 19) || disp >= 1 << 19 || (latch.target() != null && (latch.target().getOffset() & 1) != 0))
				return drop(program, outer, "the landing at " + at + " cannot reach " + latch.target());
			put(program, land, slot + "_disp", (int) disp);
		}
		for (var entry : foreign.entrySet())
			for (var held : entry.getValue()) if (held.goesLast())
				putLanding(program, fields.get(entry.getKey()), freeLanding(program, fields.get(entry.getKey())), entry.getKey(), held);
		// A user's own override of a branch stands.
		for (var latch : plan.latches())
			for (Reference ref : latch.branch().getReferencesFrom())
				if (ref.getReferenceType().isOverride() && ref.getSource() == ghidra.program.model.symbol.SourceType.USER_DEFINED)
					return drop(program, outer, "the branch at " + latch.branch().getMinAddress() + " has a user's flow override");
		// The branches latched beside it that run as the hardware does: those around the stretch, and
		// those whose landings are where it writes, its remote landings among them.
		Set<Address> holding = new LinkedHashSet<>();
		if (beside) {
			Instruction at = program.getListing().getInstructionAt(planned.first().getMinAddress());
			for (int n = 0; n < 4 * C6000CallAnalyzer.MAX_WINDOW && at != null; n++) {
				Instruction prior = program.getListing().getInstructionBefore(at.getMinAddress());
				if (prior == null) break;
				at = prior;
			}
			List<Instruction> near = new ArrayList<>();
			for (int n = 0; n < 12 * C6000CallAnalyzer.MAX_WINDOW && at != null; n++, at = program.getListing().getInstructionAfter(at.getMaxAddress()))
				near.add(at);
			for (Address site : fields.keySet()) {
				Instruction land = program.getListing().getInstructionAt(site);
				if (land == null) continue;
				for (var held : walker.landingsAt(site)) {
					Instruction branch = walker.latchedBranch(land, held.slot());
					if (branch != null) near.add(branch);
				}
			}
			for (Instruction insn : near)
				if (!holding.contains(insn.getMinAddress()) && C6000PacketStagingAnalyzer.inert(insn) && walker.nativeMismatch(insn) == null)
					holding.add(insn.getMinAddress());
		}
		// The stretch its runs go on through must go on holding too.
		for (Address at : planned.beside().branches()) {
			Instruction branch = program.getListing().getInstructionAt(at);
			if (branch != null && walker.nativeMismatch(branch) == null) holding.add(at);
		}
		Set<Address> before = new HashSet<>();
		for (Address at : fields.keySet()) {
			Instruction now = program.getListing().getInstructionAt(at);
			if (now != null && (C6000PacketStagingAnalyzer.inert(now) || !walker.landingsAt(at).isEmpty())) before.add(at);
		}
		// The stretch, then each instruction outside it that carries a landing.
		List<C6000DelaySlots.Relifted> undo = new ArrayList<>();
		String failed = null;
		try {
			Map<Address, Map<Register, BigInteger>> inside = new TreeMap<>(fields);
			inside.keySet().removeIf(at -> at.compareTo(start) < 0 || at.compareTo(planned.last()) > 0);
			undo.add(C6000DelaySlots.relift(program, start, plan.last(), inside));
			Set<Address> relifted = new HashSet<>();
			for (var entry : fields.entrySet()) {
				Address at = entry.getKey();
				if (at.compareTo(start) >= 0 && at.compareTo(plan.last()) <= 0 || relifted.contains(at)) continue;
				Instruction site = program.getListing().getInstructionAt(at);
				if (site == null) throw new IllegalStateException("no instruction at " + at);
				// A branch latched outside the stretch takes its native window with it, so those slots become plain code (SPRUFE8B 3.5, 4.2.6).
				Address end = site.getPrototype().hasDelaySlots() ? site.getMaxAddress().add(site.getPrototype().getDelaySlotByteCount()) : site.getMaxAddress();
				Map<Address, Map<Register, BigInteger>> part = new TreeMap<>(fields);
				part.keySet().removeIf(a -> a.compareTo(at) < 0 || a.compareTo(end) > 0);
				relifted.addAll(part.keySet());
				undo.add(C6000DelaySlots.relift(program, at, end, part));
			}
			// A landing into another window's slots is one more entry into it: past the decompiler's
			// limit the function would not decompile at all, so the nest keeps its warning (issue #99).
			// Only a landing whose target is a native delay slot adds such an entry; asking the
			// decompiler about a large function for every lifting would cost minutes.
			Function owner = program.getFunctionManager().getFunctionContaining(outer.getMinAddress());
			boolean enters = false;
			for (var latch : plan.latches()) {
				Instruction target = latch.target() == null ? null : program.getListing().getInstructionContaining(latch.target());
				enters |= target != null && (target.isInDelaySlot() || !target.getMinAddress().equals(latch.target()));
			}
			boolean runs = kept(program, walker, plan, outer, holding);
			boolean over = runs && enters && owner != null && C6000DelaySlots.pastOverlapLimit(program, owner, ghidra.util.task.TaskMonitor.DUMMY);
			failed = !runs ? keptWhy :
				"it adds an entry into a native delay window, past what the decompiler takes in one function (issue #99)";
			if (runs && !over) {
				// Ghidra types every flow of an instruction that also lands a call as a call: give each
				// landed jump's target its own type, or it becomes a function.
				var references = program.getReferenceManager();
				for (var latch : plan.latches()) {
					if ((latch.kind() != 1 && latch.kind() != 4) || latch.target() == null) continue;
					for (Reference ref : references.getReferencesFrom(latch.land().getMinAddress())) {
						if (!ref.getToAddress().equals(latch.target()) || !ref.getReferenceType().isCall()) continue;
						references.delete(ref);
						references.addMemoryReference(ref.getFromAddress(), ref.getToAddress(),
							latch.sure() ? ghidra.program.model.symbol.RefType.UNCONDITIONAL_JUMP : ghidra.program.model.symbol.RefType.CONDITIONAL_JUMP,
							ghidra.program.model.symbol.SourceType.ANALYSIS, ref.getOperandIndex());
					}
				}
				// A switch override belongs to the jump it describes, and a latched register branch's jump now
				// runs where it lands, as its references do (kept): an override left at the branch names an
				// address with no indirect jump, and the decompiler process dies on it.
				for (var latch : plan.latches())
					if (latch.target() == null) moveSwitch(program, latch.branch().getMinAddress(), latch.land().getMinAddress());
				// Ghidra rewrites every CALL of an instruction to the target of its primary call
				// reference. One that lands two calls to different functions must have none, or the
				// decompiler shows the first callee twice (issue #158).
				Map<Address, Set<Address>> called = new HashMap<>();
				for (var latch : plan.latches())
					if (latch.kind() == 2 && latch.target() != null)
						called.computeIfAbsent(latch.land().getMinAddress(), k -> new HashSet<>()).add(latch.target());
				for (var site : called.entrySet()) {
					if (site.getValue().size() < 2) continue;
					for (Reference ref : references.getReferencesFrom(site.getKey()))
						if (ref.getReferenceType().isCall() && ref.isPrimary()) references.setPrimary(ref, false);
				}
				// The landings are new flows: a call among them needs a function at its target, and the
				// code a landed call returns to may never have been decoded (a call lifted as a tail
				// call before, issue #114).
				var analysis = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
				// What follows the stretch may have been decoded only through it: not across the end of a block, nor over data.
				Instruction end = program.getListing().getInstructionContaining(plan.last());
				Address past = end == null ? null : end.getFallThrough();
				var block = past == null ? null : program.getMemory().getBlock(past);
				if (block != null && analysis != null && block.isExecute() && block.equals(program.getMemory().getBlock(plan.last())) &&
					program.getListing().getInstructionContaining(past) == null && program.getListing().getDefinedDataContaining(past) == null)
					analysis.disassemble(past);
				for (Address at : fields.keySet()) {
					Instruction site = program.getListing().getInstructionAt(at);
					if (site == null) continue;
					C6000DelaySlots.announce(program, new ghidra.program.model.address.AddressSet(at, site.getMaxAddress()));
					Address after = site.getFallThrough();
					if (after != null && program.getListing().getInstructionContaining(after) == null && analysis != null) analysis.disassemble(after);
				}
				// A landed jump goes to its target on the runs that set its latch (SPRUFE8B 3.4): code reached
				// only that way, once a sure landing before it leaves no fall-through in, is decoded from there.
				for (var latch : plan.latches()) {
					Address target = latch.target();
					if ((latch.kind() != 1 && latch.kind() != 4) || target == null || analysis == null) continue;
					if (program.getListing().getInstructionContaining(target) == null && program.getListing().getDefinedDataContaining(target) == null)
						analysis.disassemble(target);
				}
				return true;
			}
		}
		catch (Exception e) {
			for (int i = undo.size() - 1; i >= 0; i--) undo.get(i).putBack();
			throw e;
		}
		for (int i = undo.size() - 1; i >= 0; i--) undo.get(i).putBack();
		// Nothing of a lifting taken back may stay in the listing's context.
		for (Address at : fields.keySet()) {
			Instruction now = program.getListing().getInstructionAt(at);
			if (now != null && (C6000PacketStagingAnalyzer.inert(now) || !walker.landingsAt(at).isEmpty()) && !before.contains(at))
				throw new IllegalStateException("the lifting at " + at + " could not be taken back");
		}
		return drop(program, outer, failed);
	}

	/**
	 * Moves the latched branches' flows to where they land; false when the listing does not then run
	 * what the hardware runs. That is checked from the outer branch, and, when a released window is
	 * latched, from each branch latched beside it ({@code beside}) that ran as the hardware does
	 * before: one check, {@link C6000CallAnalyzer.Walker#nativeMismatch}, for all of them. A nest's
	 * lifting passes none and rechecks its own outer branch only.
	 */
	private static boolean kept(Program program, C6000CallAnalyzer.Walker walker, C6000CallAnalyzer.Walker.Lifting plan, Instruction outer,
			Set<Address> beside) {
		Set<Address> done = new HashSet<>();
		for (var latch : plan.latches()) {
			Instruction branch = program.getListing().getInstructionAt(latch.branch().getMinAddress());
			// An encoding with no latched form decodes as it was.
			if (branch == null || !latches(program, branch, latch.slot())) {
				keptWhy = "the branch at " + latch.branch().getMinAddress() + " has no latched form";
				return false;
			}
			if (!done.add(branch.getMinAddress())) continue;
			if (branch.isFallThroughOverridden()) branch.clearFallThroughOverride();
			// Its landing says what it is; an override here would change a landing it carries for another branch.
			branch.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);
			// A landing this row carries for an earlier branch keeps its reference: it is a way in.
			Set<Address> landed = new HashSet<>();
			for (var land : walker.landingsAt(branch.getMinAddress()))
				if (land.target() != null) landed.add(land.target());
			for (Reference ref : branch.getReferencesFrom()) {
				if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) continue;
				if (landed.contains(ref.getToAddress())) continue;
				// Its register target's references go where the transfer now is, as what it lands there:
				// a jump the call landing makes is a call.
				if (latch.target() == null) for (var site : plan.latches())
					if (site.branch().getMinAddress().equals(branch.getMinAddress()))
						program.getReferenceManager().addMemoryReference(site.land().getMinAddress(), ref.getToAddress(),
							site.kind() == 2 && ref.getReferenceType().isJump() ? ghidra.program.model.symbol.RefType.COMPUTED_CALL : ref.getReferenceType(),
							ref.getSource(), 0);
				program.getReferenceManager().delete(ref);
			}
		}
		// So does a landing that is a call now and was a jump in an earlier lifting: an override made of that jump into
		// a function (Ghidra's shared-return tail call) would return behind the call.
		for (var latch : plan.latches()) {
			Instruction land = latch.kind() == 2 ? program.getListing().getInstructionAt(latch.land().getMinAddress()) : null;
			if (land != null && land.getFlowOverride() == ghidra.program.model.listing.FlowOverride.CALL_RETURN)
				land.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);
		}
		Instruction now = program.getListing().getInstructionAt(outer.getMinAddress());
		keptWhy = now == null ? "its outer branch no longer decodes" : walker.nativeMismatch(now);
		if (keptWhy != null) keptWhy = "the listing it gave does not run as the hardware does: " + keptWhy;
		for (Address at : beside) {
			if (keptWhy != null) break;
			Instruction held = program.getListing().getInstructionAt(at);
			String why = held == null ? "it no longer decodes" : walker.nativeMismatch(held);
			if (why != null) keptWhy = "the branch at " + at + ", latched beside it, then does not run as the hardware does: " + why;
		}
		return keptWhy == null;
	}

	/**
	 * Takes out of the body what the entry no longer reaches ({@link #fromEntry}). Only takes out: code the flow reaches but the body did not hold stays out, as another
	 * analyzer or function owns it or it was left out on purpose (a refit that also adds pulled a
	 * neighbour's code into a body, and the neighbour lost its function).
	 */
	static void shrinkToReach(Program program, Function function, TaskMonitor monitor) throws CancelledException {
		// The plugin's own reach (fromEntry): a delayed branch transfers after its delay slots, and
		// Instruction.getFlows() on it is empty, so Ghidra's FollowFlow does not follow it and would cut
		// the code only that branch reaches.
		var reach = fromEntry(program, function);
		if (reach == null || reach.isEmpty()) return;
		var body = function.getBody().intersect(reach);
		if (body.equals(function.getBody()) || !body.contains(function.getEntryPoint())) return;
		var removed = function.getBody().subtract(body);
		try {
			function.setBody(body);
			// The reach stops at another routine's entry (otherEntry). Code it gives up that starts at an
			// external entry point with no function is that routine's: queue its function.
			var symbols = program.getSymbolTable();
			var manager = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
			for (var it = symbols.getExternalEntryPointIterator(); it.hasNext();) {
				Address at = it.next();
				if (removed.contains(at) && program.getFunctionManager().getFunctionAt(at) == null && program.getListing().getInstructionAt(at) != null)
					manager.createFunction(at, false);
			}
		}
		catch (ghidra.program.database.function.OverlappingFunctionException e) {
			Msg.warn(C6000NestedLiftAnalyzer.class, function.getEntryPoint() + ": body not narrowed: " + e.getMessage());
		}
	}

	/**
	 * Moves the switch override written for the register branch at {@code branch} to {@code land}, where the
	 * branch, now latched, lands and its indirect jump runs: the same cases, under the function that holds the
	 * landing, unless that one already has its own. The override at the branch is removed either way.
	 */
	static void moveSwitch(Program program, Address branch, Address land) {
		if (branch.equals(land)) return;
		var symtab = program.getSymbolTable();
		Function owner = program.getFunctionManager().getFunctionContaining(branch);
		Namespace space = owner == null ? null : ghidra.program.model.pcode.HighFunction.findOverrideSpace(owner);
		Namespace jmp = space == null ? null : symtab.getNamespace("jmp_" + branch, space);
		if (jmp == null) return;
		// The cases by their index: an override read back keeps its destinations only in its override, so
		// JumpTable.getCases has none (Ghidra 12.2 JumpTable(Address, ArrayList, boolean, int)).
		java.util.TreeMap<Integer, Address> cases = new java.util.TreeMap<>();
		for (var syms = symtab.getSymbols(jmp); syms.hasNext();) {
			var sym = syms.next();
			if (sym.getName().matches("case_[0-9]+")) cases.put(Integer.parseInt(sym.getName().substring(5)), sym.getAddress());
		}
		Function to = program.getFunctionManager().getFunctionContaining(land);
		try {
			if (!cases.isEmpty() && to != null && !C6000JumpTableAnalyzer.hasOverride(program, to, land))
				new ghidra.program.model.pcode.JumpTable(land, new ArrayList<>(cases.values()), true, 0).writeOverride(to);
		}
		catch (ghidra.util.exception.InvalidInputException e) {
			Msg.warn(C6000NestedLiftAnalyzer.class, "switch at " + branch + " not moved to " + land + ": " + e.getMessage());
		}
		List<ghidra.program.model.symbol.Symbol> labels = new ArrayList<>();
		for (var syms = symtab.getSymbols(jmp); syms.hasNext();) labels.add(syms.next());
		for (var sym : labels) symtab.removeSymbolSpecial(sym);
		symtab.removeSymbolSpecial(jmp.getSymbol());
	}

	/**
	 * A stored jump table belongs to the function whose body holds its branch: Ghidra writes one only
	 * there (JumpTable.getSwitchNamespace: "Switch is not in function body"), and the decompiler is sent
	 * every table in a function's override namespace (HighFunction), whatever its body. A refit that
	 * leaves a branch outside the body moves that table to the function now holding the branch, or
	 * removes it if none does.
	 */
	static void rehomeSwitches(Program program, Function function) {
		var symtab = program.getSymbolTable();
		Namespace space = ghidra.program.model.pcode.HighFunction.findOverrideSpace(function);
		if (space == null) return;
		List<Namespace> stray = new ArrayList<>();
		for (var it = symtab.getChildren(space.getSymbol()); it.hasNext();) {
			var child = it.next();
			if (!(child.getObject() instanceof Namespace jmp) || !child.getName().startsWith("jmp_")) continue;
			Address branch = null;
			for (var syms = symtab.getSymbols(jmp); syms.hasNext();) {
				var sym = syms.next();
				if (sym.getName().equals("switch")) branch = sym.getAddress();
			}
			if (branch != null && !function.getBody().contains(branch)) stray.add(jmp);
		}
		for (Namespace jmp : stray) {
			var table = ghidra.program.model.pcode.JumpTable.readOverride(jmp, symtab);
			Address branch = table == null ? null : table.getSwitchAddress();
			Function owner = branch == null ? null : program.getFunctionManager().getFunctionContaining(branch);
			try {
				if (table != null && owner != null && !owner.equals(function)) table.writeOverride(owner);
			}
			catch (ghidra.util.exception.InvalidInputException e) {
				Msg.warn(C6000NestedLiftAnalyzer.class, "switch at " + branch + " not moved: " + e.getMessage());
			}
			List<ghidra.program.model.symbol.Symbol> labels = new ArrayList<>();
			for (var syms = symtab.getSymbols(jmp); syms.hasNext();) labels.add(syms.next());
			for (var sym : labels) symtab.removeSymbolSpecial(sym);
			symtab.removeSymbolSpecial(jmp.getSymbol());
		}
	}

	/** Why the last {@link #kept} refused. */
	private static String keptWhy;

	/** The instruction's p-code records its predicate in its latch: it is the latched form. */
	private static boolean latches(Program program, Instruction branch, int slot) {
		Register latch = program.getRegister("C6000_LATCH_T" + slot);
		for (PcodeOp op : branch.getPcode())
			if (latch != null && op.getOutput() != null && op.getOutput().isRegister() && op.getOutput().getAddress().equals(latch.getAddress())) return true;
		return false;
	}

	/**
	 * The landing is there for the latch's own branch, from an earlier lifting of it: the branch holds that latch in the
	 * listing now. What it landed as then (a jump, where its target is only now known to be a function) and the latch the
	 * new plan gives it may both differ.
	 */
	private static boolean own(Program program, C6000CallAnalyzer.Walker.Latch latch, C6000CallAnalyzer.Walker.Landing held) {
		Instruction branch = program.getListing().getInstructionAt(latch.branch().getMinAddress());
		return branch != null && C6000PacketStagingAnalyzer.inert(branch) && C6000PacketStagingAnalyzer.field(branch, "c_latch_t") == held.slot();
	}

	/**
	 * A latched branch near the stretch that is none of the plan's holds the landing's latch and goes to its target: the
	 * landing is that branch's, though one of the plan's lands there with the same target.
	 */
	private static boolean others(Program program, C6000CallAnalyzer.Walker.Lifting plan, C6000CallAnalyzer.Walker.Landing held) {
		if (held.target() == null) return false;
		var listing = program.getListing();
		Instruction at = listing.getInstructionAt(plan.first().getMinAddress());
		for (int n = 0; at != null && n < 2 * C6000CallAnalyzer.MAX_WINDOW; n++) {
			Instruction prior = listing.getInstructionBefore(at.getMinAddress());
			if (prior == null) break;
			at = prior;
		}
		for (int n = 0; at != null && n < 6 * C6000CallAnalyzer.MAX_WINDOW; n++, at = listing.getInstructionAfter(at.getMaxAddress())) {
			Address branch = at.getMinAddress();
			if (!C6000PacketStagingAnalyzer.inert(at) || C6000PacketStagingAnalyzer.field(at, "c_latch_t") != held.slot() ||
				plan.latches().stream().anyMatch(l -> l.branch().getMinAddress().equals(branch))) continue;
			Address[] to = C6000PacketStagingAnalyzer.hardware(at).getDefaultFlows();
			if (to.length == 1 && to[0].equals(held.target())) return true;
		}
		return false;
	}

	private static void put(Program program, Map<Register, BigInteger> fields, String name, int value) {
		Register field = program.getRegister(name);
		fields.put(field, BigInteger.valueOf(value).and(BigInteger.ONE.shiftLeft(field.getBitLength()).subtract(BigInteger.ONE)));
	}
}
