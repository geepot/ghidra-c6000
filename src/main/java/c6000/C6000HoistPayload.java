// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InjectContext;
import ghidra.program.model.lang.InjectPayloadCallother;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/**
 * The decompiler's p-code for {@code c6000_hoist} at a predicate region's anchor (C6000RegionAnalyzer):
 * the hardware p-code of the instructions moved up behind it, in order. Each is unpredicated, or dropped
 * (C6000PredicateDropAnalyzer: its test is left out here too), and has no flow, so the payload has no branch.
 */
public class C6000HoistPayload extends InjectPayloadCallother {
	/** How far past the anchor the moved instructions may lie: instructions before it, 4 * REACH bytes after it. */
	static final int REACH = 32;
	/** A temporary far above the language's own, for a payload with nothing to move. */
	private static final long UNIQUE = 0x0f000000L;

	public C6000HoistPayload(String source) {
		super(source);
	}

	@Override
	public boolean isFallThru() {
		return true;
	}

	@Override
	public PcodeOp[] getPcode(Program program, InjectContext context) throws IOException {
		Instruction head = head(program, context.baseAddr);
		if (head == null) throw new IOException("C6000 predicate region: no region anchor at " + context.baseAddr);
		List<PcodeOp> ops = new ArrayList<>();
		for (Instruction moved : moved(head)) {
			PcodeOp[] own = C6000PacketStagingAnalyzer.hardware(moved).getPcode();
			boolean dropped = C6000PredicateDropAnalyzer.isDropped(moved);
			for (int i = 0; i < own.length; i++) {
				PcodeOp op = own[i];
				// A dropped instruction runs either way: its test is left out, as Cond does.
				if (dropped && op.getOpcode() == PcodeOp.CBRANCH && C6000Guards.skipsToEnd(own, i)) {
					dropped = false;
					continue;
				}
				if (op.isAssignment() || op.getOpcode() == PcodeOp.STORE || op.getOpcode() == PcodeOp.CALLOTHER) {
					ops.add(new PcodeOp(context.baseAddr, ops.size(), op.getOpcode(), op.getInputs(), op.getOutput()));
					continue;
				}
				throw new IOException("C6000 predicate region: " + moved.getAddress() + " has flow (" + op + ")");
			}
		}
		// The decompiler refuses an empty injection.
		if (ops.isEmpty()) ops.add(new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
			new Varnode[] { new Varnode(program.getAddressFactory().getConstantAddress(0), 1) },
			new Varnode(program.getAddressFactory().getUniqueSpace().getAddress(UNIQUE), 1)));
		return ops.toArray(PcodeOp[]::new);
	}

	/** The region anchor at {@code at}: an instruction with c_hoist set (never one in a delay window). */
	static Instruction head(Program program, Address at) {
		Instruction ins = program.getListing().getInstructionAt(at);
		return ins != null && C6000PacketStagingAnalyzer.field(ins, "c_hoist") != 0 ? ins : null;
	}

	/** The instructions moved up behind {@code head}, the anchor: the next c_hoist_n marked moved, in address order. */
	static List<Instruction> moved(Instruction head) {
		Program program = head.getProgram();
		int n = C6000PacketStagingAnalyzer.field(head, "c_hoist_n");
		List<Instruction> moved = new ArrayList<>();
		Instruction cur = head;
		for (int i = 0; i < 2 * REACH && moved.size() < n; i++) {
			cur = program.getListing().getInstructionAfter(cur.getAddress());
			if (cur == null) break;
			if (C6000PacketStagingAnalyzer.field(cur, "c_hoisted") != 0) moved.add(cur);
		}
		return moved;
	}
}
