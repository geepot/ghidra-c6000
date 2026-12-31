// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.lang.InjectContext;
import ghidra.program.model.lang.InjectPayloadCallother;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/**
 * The decompiler's p-code for {@code c6000_sphoist} at the last instruction of a SPLOOP packet
 * (C6000SoftwareLoops.modelLoop): the hardware p-code of the body's SPMASK'd instructions marked moved
 * (c_spmoved), in issue order. They run once, on the first pass (SPRUFE8B 7.11); each was checked to
 * commute with the body issued before it and to have no test or flow, so the payload has no branch.
 */
public class C6000SploopHoistPayload extends InjectPayloadCallother {
	/** At most this many instructions from the anchor to the SPKERNEL packet's end (c_spback_disp < 1024 halfwords). */
	private static final int REACH = 1024;
	private static final long UNIQUE = 0x0f000100L;

	public C6000SploopHoistPayload(String source) {
		super(source);
	}

	@Override
	public boolean isFallThru() {
		return true;
	}

	@Override
	public PcodeOp[] getPcode(Program program, InjectContext context) throws IOException {
		Instruction anchor = program.getListing().getInstructionAt(context.baseAddr);
		if (anchor == null || C6000PacketStagingAnalyzer.field(anchor, "c_sphoist") == 0)
			throw new IOException("C6000 SPLOOP: no loop anchor at " + context.baseAddr);
		List<PcodeOp> ops = new ArrayList<>();
		for (Instruction moved : moved(anchor)) {
			for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(moved).getPcode()) {
				if (!(op.isAssignment() || op.getOpcode() == PcodeOp.STORE) || op.getOpcode() == PcodeOp.CALLOTHER)
					throw new IOException("C6000 SPLOOP: " + moved.getAddress() + " cannot move (" + op + ")");
				ops.add(new PcodeOp(context.baseAddr, ops.size(), op.getOpcode(), op.getInputs(), op.getOutput()));
			}
		}
		// The decompiler refuses an empty injection.
		if (ops.isEmpty()) ops.add(new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
			new Varnode[] { new Varnode(program.getAddressFactory().getConstantAddress(0), 1) },
			new Varnode(program.getAddressFactory().getUniqueSpace().getAddress(UNIQUE), 1)));
		return ops.toArray(PcodeOp[]::new);
	}

	/** The moved instructions after {@code anchor}, up to the loop's back edge (c_spback), in address order. */
	static List<Instruction> moved(Instruction anchor) {
		Program program = anchor.getProgram();
		List<Instruction> moved = new ArrayList<>();
		Instruction cur = anchor;
		for (int i = 0; i < REACH; i++) {
			cur = program.getListing().getInstructionAfter(cur.getAddress());
			if (cur == null) break;
			if (C6000PacketStagingAnalyzer.field(cur, "c_spmoved") != 0) moved.add(cur);
			if (C6000PacketStagingAnalyzer.field(cur, "c_spback") != 0) break;
		}
		return moved;
	}
}
