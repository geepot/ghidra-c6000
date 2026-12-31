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
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Implied guards (C6000Guards): where an instruction's predicate register was set under another
 * predicate, its predicate implies a test of that other register, which the decompiler does not
 * see. This sets the context fields c_guard, c_guard_reg and c_guard_nz there, and the SLEIGH table
 * Guard puts that test ahead of the instruction's own, so the decompiler places the instruction in
 * the block where both hold. A guard never changes where an instruction runs; it is cleared again
 * where the proof no longer holds.
 */
public final class C6000ImpliedGuardAnalyzer extends AbstractAnalyzer {
	private static final String[] FIELDS = { "c_guard", "c_guard_reg", "c_guard_nz" };
	/** The creg (SPRUFE8B Table 3-9) of each predicate register. */
	private static final Map<String, Integer> CREG = Map.of("B0", 1, "B1", 2, "B2", 3, "A1", 4, "A2", 5, "A0", 6);

	public C6000ImpliedGuardAnalyzer() {
		super("C6000 Implied Guards",
			"Adds the test an instruction's predicate implies where its predicate register was set under " +
				"another predicate, so the decompiler places the instruction where it runs",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		// Last: after the functions, windows, staging, latched branches, software loops and predicate regions are final.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after().after().after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program) && program.getRegister("c_guard") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int guarded = 0;
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			// A reviewed schedule hashes the context it was reviewed with.
			if (C6000ProgramActions.hasActiveReview(program, function)) continue;
			try {
				guarded += guard(program, function, monitor);
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (Exception e) {
				log.appendMsg(getName(), "left " + function.getName() + " unguarded: " + e.getMessage());
			}
		}
		if (guarded > 0) Msg.info(this, getName() + "> guarded " + guarded + " instruction(s)");
		return true;
	}

	/** Set the guard fields of one function's instructions as the proof says; the number guarded. */
	static int guard(Program program, Function function, TaskMonitor monitor) throws Exception {
		Map<Address, Map<Register, BigInteger>> change = new TreeMap<>();
		int guarded = 0;
		for (Instruction ins : program.getListing().getInstructions(function.getBody(), true)) {
			monitor.checkCancelled();
			var guard = C6000Guards.at(program, ins.getAddress());
			int[] want = guard == null ? new int[] { 0, 0, 0 }
				: new int[] { 1, CREG.get(guard.register().getName()), guard.skipIfNonzero() ? 1 : 0 };
			if (guard != null) guarded++;
			Map<Register, BigInteger> fields = new HashMap<>();
			for (int i = 0; i < FIELDS.length; i++) {
				Register field = program.getRegister(FIELDS[i]);
				BigInteger now = C6000PacketStagingAnalyzer.value(ins, field, false);
				if ((now == null ? 0 : now.intValue()) != want[i]) fields.put(field, BigInteger.valueOf(want[i]));
			}
			if (!fields.isEmpty()) change.put(ins.getAddress(), fields);
		}
		// Each instruction is its own unit: a guarded one is never in a delay window (C6000Guards.plain),
		// and one that is to lose its guard was outside one when it got it.
		for (var entry : change.entrySet()) {
			Instruction ins = program.getListing().getInstructionAt(entry.getKey());
			if (ins == null) continue;
			Instruction owner = C6000DelaySlots.unitOwner(program, ins);
			C6000DelaySlots.recontext(program, owner.getAddress(), Map.of(entry.getKey(), entry.getValue()));
		}
		return guarded;
	}
}
