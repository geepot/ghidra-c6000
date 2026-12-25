// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/slot-without-branch.py image: every instruction of f from 1010 to 102c is decoded and in f, h is called at
// 1028, and 1068 is still undecoded. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class C6000SlotWithoutBranchTest extends GhidraScript {
	private final StringBuilder bad = new StringBuilder();

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			// Entry and last address of each function.
			for (long[] f : new long[][] { { 0x1000L, 0x1047L }, { 0x1060L, 0x1063L }, { 0x1080L, 0x1087L } }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(f[0]));
				disassemble(toAddr(f[0]));
				currentProgram.getFunctionManager().createFunction("f_" + Long.toHexString(f[0]), toAddr(f[0]),
					new AddressSet(toAddr(f[0]), toAddr(f[1])), SourceType.USER_DEFINED);
			}
			var before = rows();
			var relift = Class.forName("c6000.C6000DelaySlots").getDeclaredMethod("relift", ghidra.program.model.listing.Program.class,
				ghidra.program.model.address.Address.class, ghidra.program.model.address.Address.class, java.util.Map.class);
			relift.setAccessible(true);
			try {
				relift.invoke(null, currentProgram, toAddr(0x1000L), toAddr(0x1013L), new java.util.HashMap<>());
				throw new AssertionError("slot-without-branch: 1010 decodes without its window");
			}
			catch (java.lang.reflect.InvocationTargetException failed) {
				if (!rows().equals(before)) throw new AssertionError("slot-without-branch: put back as " + rows() + ", was " + before);
			}
			clearListing(toAddr(0x1010L), toAddr(0x103bL));
			clearListing(toAddr(0x1064L), toAddr(0x107fL));
			for (long at : new long[] { 0x1014L, 0x106cL }) {
				var context = new ghidra.program.model.lang.ProcessorContextImpl(currentProgram.getLanguage());
				var stored = currentProgram.getProgramContext().getRegisterValue(currentProgram.getLanguage().getContextBaseRegister(), toAddr(at));
				if (stored != null) context.setRegisterValue(stored);
				var bytes = new ghidra.program.model.mem.DumbMemBufferImpl(currentProgram.getMemory(), toAddr(at));
				var slot = currentProgram.getListing().createInstruction(toAddr(at), currentProgram.getLanguage().parse(bytes, context, true), bytes, context, 0);
				if (!slot.isInDelaySlot()) throw new AssertionError("slot-without-branch: " + at + " is no delay slot");
			}
			return;
		}
		for (long at = 0x1010L; at <= 0x102cL; at += 4) {
			if (getInstructionAt(toAddr(at)) == null) bad.append(" " + Long.toHexString(at) + " is not decoded;");
			var in = getFunctionContaining(toAddr(at));
			if (in == null || in.getEntryPoint().getOffset() != 0x1000L) bad.append(" " + Long.toHexString(at) + " is not in f;");
		}
		flows(0x1028L, 0x1080L, true);
		if (getInstructionAt(toAddr(0x1068L)) != null) bad.append(" 1068 is decoded, though nothing goes to it;");
		if (bad.length() > 0) throw new AssertionError("slot-without-branch:" + bad);
		println("C6000_SLOT_WITHOUT_BRANCH_OK");
	}

	/** f's instructions, delay slots marked. */
	private String rows() {
		var rows = new StringBuilder();
		for (var insn : currentProgram.getListing().getInstructions(new AddressSet(toAddr(0x1000L), toAddr(0x102fL)), true))
			rows.append(insn.getMinAddress()).append(insn.isInDelaySlot() ? "_ " : " ");
		return rows.toString();
	}

	/** The instruction at {@code at} has a flow to {@code to}, a call or a jump. */
	private void flows(long at, long to, boolean call) {
		for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(toAddr(at)))
			if ((call ? ref.getReferenceType().isCall() : ref.getReferenceType().isJump()) && ref.getToAddress().equals(toAddr(to))) return;
		bad.append(" no " + (call ? "call of " : "jump to ") + Long.toHexString(to) + " behind " + Long.toHexString(at) + ";");
	}
}
