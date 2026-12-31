// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/late-queue.py image: three loads in flight into one register, each stored in the cycle it lands;
// q[i] must get p[i]. The loads of pred and chain are held to their own landings, and only into keeps its loads' hazard warnings. Run as preScript with "prepare", then as postScript.

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import c6000.C6000PacketContext;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class C6000LateQueueTest extends GhidraScript {
	private static final long[] AT = { 0x1000L, 0x1024L, 0x1058L };
	private static final String[] NAME = { "three", "loop", "two" };
	private static final int[] STORES = { 3, 3, 2 };
	/** Each load of pred and chain, and the instruction behind which it is committed: the last one issued by its landing cycle. */
	private static final long[][] HELD = { { 0x10a8L, 0x10b4L }, { 0x10acL, 0x10b8L }, { 0x10b0L, 0x10bcL },
		{ 0x10e4L, 0x10f4L }, { 0x10e8L, 0x10f8L }, { 0x10ecL, 0x10fcL }, { 0x10f4L, 0x1108L } };

	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			C6000PacketContext.prime(currentProgram, monitor);
			for (int i = 0; i < AT.length; i++) declare(AT[i], NAME[i]);
			declare(0x1074L, "into");
			declare(0x10a4L, "pred");
			declare(0x10ccL, "chain");
			return;
		}
		StringBuilder bad = new StringBuilder();
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			for (int i = 0; i < AT.length; i++) {
				Function f = getFunctionAt(toAddr(AT[i]));
				var result = f == null ? null : decompiler.decompileFunction(f, 60, monitor);
				String c = result == null || result.getDecompiledFunction() == null ? "" : result.getDecompiledFunction().getC();
				for (int k = 0; k < STORES[i]; k++) {
					int from = loaded(c, k);
					if (from != k) bad.append(" ").append(NAME[i]).append(" stores ").append(from < 0 ? "?" : "p[" + from + "]")
						.append(" in q[").append(k).append("];");
				}
			}
		}
		finally {
			decompiler.dispose();
		}
		for (long[] pair : HELD) {
			long slot = field(pair[0], "c_defer_slot");
			boolean committed = false;
			for (String cm : new String[] { "c_cm1", "c_cm2" })
				committed |= field(pair[1], cm) == 1 && field(pair[1], cm + "_slot") == slot && field(pair[1], cm + "_reg") == 3;
			if (slot == 0 || !committed) bad.append(" the load at ").append(Long.toHexString(pair[0])).append(" is not held until ").append(Long.toHexString(pair[1])).append(';');
		}
		if (field(0x10acL, "c_defer_ran") != 1) bad.append(" the predicated load at 10ac does not record that it ran;");
		var warned = new java.util.TreeSet<String>();
		for (var marks = currentProgram.getBookmarkManager().getBookmarksIterator("Warning"); marks.hasNext();) {
			var mark = marks.next();
			if (mark.getCategory().equals("C6000 Same-Packet Hazard")) warned.add(getFunctionContaining(mark.getAddress()).getName());
		}
		if (!warned.contains("into")) bad.append(" into has no hazard warning;");
		for (String name : new String[] { "three", "loop", "pred", "chain" }) if (warned.contains(name)) bad.append(" ").append(name).append(" has a hazard warning;");
		if (bad.length() > 0) throw new AssertionError("late-queue:" + bad);
		println("C6000_LATE_QUEUE_OK");
	}

	private void declare(long at, String name) throws Exception {
		Address a = toAddr(at);
		currentProgram.getSymbolTable().addExternalEntryPoint(a);
		disassemble(a);
		createFunction(a, name);
	}

	private long field(long at, String name) {
		var register = currentProgram.getRegister(name);
		var value = register == null ? null : getInstructionAt(toAddr(at)).getValue(register, false);
		return value == null ? 0 : value.longValue();
	}

	/** The index i of the p[i] that c stores in q[k], through the variable it is loaded into; -1 if none is found. */
	private static int loaded(String c, int k) {
		Matcher store = Pattern.compile("\n\\s*" + element("param_3", k) + " = ([^;]+);").matcher(c);
		if (!store.find()) return -1;
		String value = store.group(1);
		if (value.matches("\\w+")) {
			Matcher set = Pattern.compile("\n\\s*" + value + " = ([^;]+);").matcher(c.substring(0, store.start() + 1));
			String last = null;
			while (set.find()) last = set.group(1);
			if (last == null) return -1;
			value = last;
		}
		for (int i = 0; i < 3; i++) if (value.matches(element("param_1", i))) return i;
		return -1;
	}

	/** Element k of the word array at p, however p is typed. */
	private static String element(String p, int k) {
		String cast = "\\*\\(\\w+ \\*\\)";
		return k == 0 ? "(?:\\*" + p + "|" + cast + p + ")" :
			"(?:" + p + "\\[" + k + "\\]|" + cast + "\\(" + p + " \\+ " + 4 * k + "\\))";
	}
}
