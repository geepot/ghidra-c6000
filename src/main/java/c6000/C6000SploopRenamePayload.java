// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.lang.InjectContext;
import ghidra.program.model.lang.InjectPayloadCallother;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/**
 * The decompiler's p-code around the one masked reader of a merged masked write (c_spsave 2,
 * C6000SoftwareLoops.renames). {@code c6000_sprename}: the c_spsreg register saved to C6000_SPSAVE, then the
 * write's hardware p-code; {@code c6000_sprestore} (after the reader): the register back from C6000_SPSAVE. All
 * of it in the reader's first-pass block (its SPAGAIN guard): on the hardware the later iterations never see the
 * write (SPRUFE8B 7.7, 7.11), and in the listed pass nothing else touches the register between the two.
 */
public class C6000SploopRenamePayload extends InjectPayloadCallother {
	/** At most this many instructions back from the reader to its write. */
	private static final int REACH = 1024;

	private final boolean restore;

	public C6000SploopRenamePayload(String source, boolean restore) {
		super(source);
		this.restore = restore;
	}

	@Override
	public boolean isFallThru() {
		return true;
	}

	@Override
	public PcodeOp[] getPcode(Program program, InjectContext context) throws IOException {
		Instruction reader = program.getListing().getInstructionAt(context.baseAddr);
		if (reader == null || C6000PacketStagingAnalyzer.field(reader, "c_spsave") != 2)
			throw new IOException("C6000 SPLOOP: no merged reader at " + context.baseAddr);
		int index = C6000PacketStagingAnalyzer.field(reader, "c_spsreg");
		Register reg = program.getRegister((index < 32 ? "A" : "B") + (index % 32));
		Register save = program.getRegister("C6000_SPSAVE");
		if (reg == null || save == null)
			throw new IOException("C6000 SPLOOP: no merged register at " + context.baseAddr);
		Varnode r = new Varnode(reg.getAddress(), reg.getMinimumByteSize());
		Varnode s = new Varnode(save.getAddress(), save.getMinimumByteSize());
		List<PcodeOp> ops = new ArrayList<>();
		if (restore) {
			ops.add(new PcodeOp(context.baseAddr, 0, PcodeOp.COPY, new Varnode[] { s }, r));
			return ops.toArray(PcodeOp[]::new);
		}
		Instruction write = write(reader, index);
		if (write == null)
			throw new IOException("C6000 SPLOOP: no merged write for " + context.baseAddr);
		ops.add(new PcodeOp(context.baseAddr, 0, PcodeOp.COPY, new Varnode[] { r }, s));
		for (PcodeOp op : C6000PacketStagingAnalyzer.hardware(write).getPcode()) {
			if (!(op.isAssignment() || op.getOpcode() == PcodeOp.STORE) || op.getOpcode() == PcodeOp.CALLOTHER)
				throw new IOException("C6000 SPLOOP: cannot merge at " + context.baseAddr + " (" + op + ")");
			ops.add(new PcodeOp(context.baseAddr, ops.size(), op.getOpcode(), op.getInputs().clone(), op.getOutput()));
		}
		return ops.toArray(PcodeOp[]::new);
	}

	/** The nearest instruction before {@code reader} marked as its merged write (c_spsave 1, same c_spsreg). */
	static Instruction write(Instruction reader, int index) {
		Program program = reader.getProgram();
		Instruction cur = reader;
		for (int i = 0; i < REACH; i++) {
			cur = program.getListing().getInstructionBefore(cur.getAddress());
			if (cur == null) return null;
			if (C6000PacketStagingAnalyzer.field(cur, "c_spsave") == 1 && C6000PacketStagingAnalyzer.field(cur, "c_spsreg") == index) return cur;
		}
		return null;
	}
}
