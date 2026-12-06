// SPDX-License-Identifier: Apache-2.0
// @category C6000
// A branch's own target, held as data, in a branch-target-pointer.py image: preScript "prepare", then postScript.

import c6000.C6000PacketContext;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class C6000BranchTargetPointerTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var branch = toAddr(0x1020L);
		var target = toAddr(0x1040L);
		if (getScriptArgs().length == 1 && getScriptArgs()[0].equals("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			C6000PacketContext.prime(currentProgram, monitor);
			disassemble(toAddr(0x1000L));
			createFunction(toAddr(0x1000L), "f");
			// As a latched branch is left: issuing nothing of its own (its landing is elsewhere), no flow,
			// its target operand a data reference.
			clearListing(branch, branch.add(0x3f));
			var inert = currentProgram.getRegister("c_inert");
			currentProgram.getProgramContext().setValue(inert, branch, branch.add(3), java.math.BigInteger.ONE);
			disassemble(branch);
			var refs = currentProgram.getReferenceManager();
			for (var ref : getReferencesFrom(branch)) refs.delete(ref);
			refs.addMemoryReference(branch, target, RefType.DATA, SourceType.ANALYSIS, 0);
			disassemble(target);
			return;
		}
		if (getInstructionAt(target) == null) throw new AssertionError("no code at " + target);
		if (getFunctionAt(target) != null) throw new AssertionError("a function at the branch's target " + target);
		println("C6000_BRANCH_TARGET_POINTER_OK");
	}
}
