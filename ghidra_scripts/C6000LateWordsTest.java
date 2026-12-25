// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/late-words.py image: pairs and mults store three different products, reuse adds the whole product, accum
// holds its term and its next factor to where they are read, and none of them, nor order and once, has a hazard warning; into has one.
// Run as preScript with "prepare", then as postScript.

import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class C6000LateWordsTest extends GhidraScript {
	private static final long[] AT = { 0x1000L, 0x1034L, 0x1064L, 0x1098L, 0x10e0L, 0x1100L, 0x111cL };
	private static final String[] NAME = { "pairs", "mults", "reuse", "accum", "order", "once", "into" };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < AT.length; i++) {
				Address a = toAddr(AT[i]);
				currentProgram.getSymbolTable().addExternalEntryPoint(a);
				disassemble(a);
				createFunction(a, NAME[i]);
			}
			return;
		}
		StringBuilder bad = new StringBuilder();
		String[] c = new String[AT.length];
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			for (int i = 0; i < AT.length; i++) {
				var result = decompiler.decompileFunction(getFunctionAt(toAddr(AT[i])), 60, monitor);
				c[i] = result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
			}
		}
		finally {
			decompiler.dispose();
		}
		for (int i = 0; i < 2; i++) {
			var stored = new TreeSet<String>();
			Matcher store = Pattern.compile("\\n\\s*(?:\\*param_3|param_3\\[[12]\\]) = ([^;]+);").matcher(c[i]);
			while (store.find()) stored.add(store.group(1).replaceAll("\\s+", " "));
			if (stored.size() != 3) bad.append(" ").append(NAME[i]).append(" stores ").append(stored).append(", want three products;");
		}
		if (c[2].isEmpty() || c[2].contains("CONCAT")) bad.append(" reuse adds part of the product;");
		// The term is seen by the ADDSP (10cc) but not by the next factor (10c0), and that one by neither.
		if (!held(0x10b8L, 0x10c0L, 0x10c8L)) bad.append(" the term of accum is not held between 10c0 and 10cc;");
		if (!held(0x10c0L, 0x10ccL, 0x10ccL)) bad.append(" the next factor of accum is not held to the end of the loop;");
		for (Instruction i = getInstructionAt(toAddr(0x1100L)); i != null && i.getAddress().getOffset() < 0x111c; i = i.getNext())
			for (String name : new String[] { "c_defer", "c_cm1", "c_cm2" }) {
				var value = i.getValue(currentProgram.getRegister(name), false);
				if (value != null && value.signum() != 0) bad.append(" once is held at ").append(i.getAddress()).append(";");
			}
		var warned = new TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator("Warning"); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Same-Packet Hazard")) warned.add(getFunctionContaining(mark.getAddress()).getName());
		}
		if (!warned.equals(java.util.Set.of("into"))) bad.append(" hazard warnings in ").append(warned).append(", want into;");
		if (bad.length() > 0) throw new AssertionError("late-words:" + bad);
		println("C6000_LATE_WORDS_OK");
	}

	/** The result of {@code writer} for A5 is held, and committed behind an instruction from {@code from} to {@code to}. */
	private boolean held(long writer, long from, long to) {
		if (field(writer, "c_defer") != 1 || field(writer, "c_defer_reg") != 5) return false;
		for (Instruction i = getInstructionAt(toAddr(writer)); i != null && i.getAddress().getOffset() <= 0x10cc; i = i.getNext())
			for (String cm : new String[] { "c_cm1", "c_cm2" })
				if (field(i.getAddress().getOffset(), cm) == 1 && field(i.getAddress().getOffset(), cm + "_reg") == 5 &&
					field(i.getAddress().getOffset(), cm + "_slot") == field(writer, "c_defer_slot"))
					return i.getAddress().getOffset() >= from && i.getAddress().getOffset() <= to;
		return false;
	}

	private long field(long at, String name) {
		var register = currentProgram.getRegister(name);
		var value = register == null ? null : getInstructionAt(toAddr(at)).getValue(register, false);
		return value == null ? 0 : value.longValue();
	}
}
