// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/unreached-call-landing.py image: f's loop ends with an unconditional loop-back and,
// one packet later, a latched call to g; the loop-back always lands first, so the call's address-order
// landing on f's last instruction T is reached by no run. An earlier stretch's conditional return lands
// behind T too. No instruction of f may be left with an INVALID flow, f's C must have no unreachable
// block, and f's high p-code must do what the code does: f(1) returns without a call, f(0) calls g, w,
// g, w, g, w and returns. With "target" (case unreached-call-target), only that f's C holds no block
// at g's entry as unreachable. Run as preScript with "prepare", then as postScript.

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

public class C6000UnreachedCallLandingTest extends GhidraScript {
	private static final long F = 0x1000L, G = 0x1060L, W = 0x1064L;

	@Override
	protected void run() throws Exception {
		boolean target = java.util.Arrays.asList(getScriptArgs()).contains("target");
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			// Compact fetch packets: their headers set each slot's decoding first.
			C6000PacketContext.prime(currentProgram, monitor);
			for (long at : new long[] { F, G, W }) {
				currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(at));
				disassemble(toAddr(at));
			}
			createFunction(toAddr(F), "f");
			createFunction(toAddr(G), "g");
			createFunction(toAddr(W), "w");
			return;
		}
		Function f = getFunctionAt(toAddr(F));
		if (f == null) throw new AssertionError("unreached-call-landing: f missing");
		StringBuilder bad = new StringBuilder();
		if (!target) for (Instruction insn : currentProgram.getListing().getInstructions(f.getBody(), true))
			if (insn.getFlowType() == RefType.INVALID) bad.append(" ").append(insn.getMinAddress()).append(" ").append(insn).append(" has an INVALID flow;");
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
		decompiler.dispose();
		if (!result.decompileCompleted()) throw new AssertionError("unreached-call-landing: decompile failed: " + result.getErrorMessage());
		String c = result.getDecompiledFunction().getC();
		// A block at g's entry, the latched call's target, is checked on its own (case "target"): what
		// pulls it into f's graph is a defect of its own, apart from the landing at T.
		var unreachable = java.util.regex.Pattern.compile("unreachable block \\(ram,0x([0-9a-f]+)\\)").matcher(c);
		while (unreachable.find()) {
			boolean atG = Long.parseLong(unreachable.group(1), 16) == G;
			if (atG == target) bad.append(" f's C has an unreachable block at 0x").append(unreachable.group(1)).append(";");
		}
		if (target) {
			if (bad.length() > 0) throw new AssertionError("unreached-call-target:" + bad + "\n" + c);
			println("C6000_UNREACHED_CALL_TARGET_OK");
			return;
		}
		String[][] paths = { { "0", "g w g w g w" }, { "1", "" } };
		for (String[] p : paths) {
			String got;
			try {
				got = run(result.getHighFunction(), Long.parseLong(p[0]));
				if (got.equals(p[1])) continue;
			}
			catch (IllegalStateException e) {
				got = e.getMessage();
			}
			bad.append(String.format(" f(%s) calls [%s], not [%s];", p[0], got, p[1]));
		}
		if (bad.length() > 0) throw new AssertionError("unreached-call-landing:" + bad + "\n" + c);
		println("C6000_UNREACHED_CALL_LANDING_OK");
	}

	/** Runs f's high p-code with a in A4 to its return: the calls it makes, by name; IllegalStateException
	 * where it reads something other than its input. */
	private String run(HighFunction high, long a) {
		Map<Varnode, Long> value = new HashMap<>();
		List<String> calls = new ArrayList<>();
		PcodeBlockBasic block = (PcodeBlockBasic) high.getBasicBlocks().get(0);
		PcodeBlock from = null;
		for (int steps = 0; steps < 1000; steps++) {
			PcodeBlock next = null;
			// A block's MULTIEQUALs read together, by the edge it was entered on.
			Map<Varnode, Long> phi = new HashMap<>();
			for (Iterator<PcodeOp> ops = block.getIterator(); ops.hasNext();) {
				PcodeOp op = ops.next();
				if (op.getOpcode() == PcodeOp.MULTIEQUAL) {
					for (int k = 0; k < block.getInSize(); k++)
						if (block.getIn(k) == from) phi.put(op.getOutput(), get(value, op.getInput(k), a));
					continue;
				}
				value.putAll(phi);
				phi.clear();
				Varnode out = op.getOutput();
				if (op.getOpcode() == PcodeOp.CALL) {
					// What a callee returns is not read on any path here: g and w only return.
					var callee = getFunctionAt(op.getInput(0).getAddress());
					calls.add(callee == null ? op.getInput(0).getAddress().toString() : callee.getName());
					if (out != null) value.put(out, 0L);
					continue;
				}
				long x, y;
				try {
					// A branch's first input is its target, not a value; an INDIRECT's second is the op it is beside.
					boolean branch = op.getOpcode() == PcodeOp.BRANCH || op.getOpcode() == PcodeOp.CBRANCH;
					x = op.getNumInputs() > 0 && !branch ? get(value, op.getInput(0), a) : 0;
					y = op.getNumInputs() > 1 && op.getOpcode() != PcodeOp.INDIRECT ? get(value, op.getInput(1), a) : 0;
				}
				catch (IllegalStateException e) {
					throw new IllegalStateException(e.getMessage() + " in " + op + " at " + op.getSeqnum().getTarget());
				}
				switch (op.getOpcode()) {
					case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INDIRECT -> value.put(out, x);
					case PcodeOp.INT_EQUAL -> value.put(out, x == y ? 1L : 0L);
					case PcodeOp.INT_NOTEQUAL -> value.put(out, x != y ? 1L : 0L);
					case PcodeOp.INT_ADD -> value.put(out, x + y);
					case PcodeOp.INT_SUB -> value.put(out, x - y);
					case PcodeOp.BOOL_NEGATE -> value.put(out, x == 0 ? 1L : 0L);
					case PcodeOp.CBRANCH -> next = y != 0 ? block.getTrueOut() : block.getFalseOut();
					case PcodeOp.BRANCH -> next = block.getOut(0);
					case PcodeOp.RETURN -> {
						return String.join(" ", calls);
					}
					default -> throw new IllegalStateException("no model for " + op);
				}
				if (out != null && value.containsKey(out) && out.getSize() < 8) value.put(out, value.get(out) & ((1L << (8 * out.getSize())) - 1));
			}
			value.putAll(phi);
			if (next == null) {
				if (block.getOutSize() != 1) throw new IllegalStateException("a block with no way on: " + block.getStart());
				next = block.getOut(0);
			}
			from = block;
			block = (PcodeBlockBasic) next;
		}
		throw new IllegalStateException("no return in 1000 blocks; calls so far " + calls);
	}

	private Long get(Map<Varnode, Long> value, Varnode v, long a) {
		if (v.isConstant()) return v.getOffset();
		if (value.containsKey(v)) return value.get(v);
		if (v.isInput() && v.isRegister() && currentProgram.getRegister(v).getName().equals("A4")) return a;
		throw new IllegalStateException("a read of " + v);
	}
}
