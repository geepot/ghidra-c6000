// SPDX-License-Identifier: Apache-2.0
// @category C6000
// fp-status-parity.py cases.tsv, in an analysis variant: each instruction, stepped over special
// operands and all four rounding modes, leaves the same FADCR, FAUCR and FMCR as in the exact
// counterpart language (analysis: default, c67x-analysis: c67x). The analysis variants take
// their status bits from the exact models (SPRUFE8B 2.10.1-2.10.3).

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class C6000FpStatusParityTest extends GhidraScript {
	private static final String[] STATUS = { "FADCR", "FAUCR", "FMCR" };
	// single-precision and double-precision operands: zeros, normal, inexact, extremes,
	// denormal, infinities, quiet and signaling NaN, integer limits and either side of them, halfway cases
	private static final long[] SP = { 0x00000000L, 0x80000000L, 0x3fc00000L, 0xc0300000L, 0x3eaaaaabL,
		0x7f7fffffL, 0xff7fffffL, 0x00800000L, 0x00000001L, 0x807fffffL, 0x7f800000L, 0xff800000L,
		0x7fc00000L, 0x7f800001L, 0x4f000000L, 0xcf000001L, 0x4b000000L, 0x3f000000L,
		0xcf000000L, 0x4effffffL, 0x40200000L, 0xc0200000L, 0x3f400000L };
	private static final long[] DP = { 0x0000000000000000L, 0x8000000000000000L, 0x3ff8000000000000L,
		0xc006000000000000L, 0x3fd5555555555555L, 0x7fefffffffffffffL, 0xffefffffffffffffL,
		0x0010000000000000L, 0x0000000000000001L, 0x800fffffffffffffL, 0x7ff0000000000000L,
		0xfff0000000000000L, 0x7ff8000000000000L, 0x7ff0000000000001L, 0x41e0000000000000L,
		0xc1e0000000200000L, 0x4330000000000000L, 0x3fe0000000000000L, 0x47efffffe0000000L,
		0x36a0000000000000L, 0x41dfffffffc00000L, 0x41dfffffffe00000L, 0xc1dfffffffe00000L, 0xc1e0000000000000L,
		0xc1e0000000100000L, 0x4004000000000000L, 0xc004000000000000L, 0x3ff0000000000000L,
		0x3ff0000000000001L, 0xbff0000000000001L, 0x4340000000000000L };

	@Override
	protected void run() throws Exception {
		String variant = currentProgram.getLanguage().getLanguageDescription().getVariant();
		String exactVariant = switch (variant) {
			case "analysis" -> "default";
			case "c67x-analysis" -> "c67x";
			default -> throw new AssertionError("run in an analysis variant, not " + variant);
		};
		String id = currentProgram.getLanguageID().getIdAsString().replace(":" + variant, ":" + exactVariant);
		Language exactLanguage = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(id));
		ProgramDB exact = new ProgramDB("exact", exactLanguage, exactLanguage.getDefaultCompilerSpec(), this);
		try {
			List<String[]> rows = new ArrayList<>();
			for (String line : Files.readAllLines(Path.of(getScriptArgs()[0]))) rows.add(line.split("\t"));
			long size = 32L * rows.size();
			byte[] bytes = new byte[(int) size];
			currentProgram.getMemory().getBytes(toAddr(0x1000L), bytes);
			int tx = exact.startTransaction("image");
			exact.getMemory().createInitializedBlock("ram", exact.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L),
				new java.io.ByteArrayInputStream(bytes), size, monitor, false);
			exact.endTransaction(tx, true);
			int compared = 0;
			for (String[] row : rows) {
				long at = 0x1000L + 32L * Integer.parseInt(row[0]);
				String name = row[1];
				boolean doubleSource1 = name.endsWith("DP") && !name.equals("MPYSPDP") && !name.equals("MPYSP2DP") && !name.equals("SPDP");
				boolean doubleSource2 = name.endsWith("DP") && !name.equals("SPDP") && !name.equals("MPYSP2DP")
					|| name.equals("DPSP") || name.equals("DPINT") || name.equals("DPTRUNC");
				boolean unary = Set.of("ABSDP", "ABSSP", "SPDP", "DPSP", "INTSP", "INTSPU", "SPINT", "SPTRUNC", "DPINT",
					"DPTRUNC").contains(name);
				long[] first = unary ? new long[] { 0 } : doubleSource1 ? DP : SP;
				long[] second = doubleSource2 ? DP : SP;
				int changed = 0;
				for (int mode = 0; mode < 4; mode++) {
					long control = ((long) mode << 9) | ((long) mode << 25);
					for (long a : first) {
						for (long b : second) {
							long[] analysisStatus = step(currentProgram, at, name, a, b, control);
							long[] exactStatus = step(exact, at, name, a, b, control);
							for (int k = 0; k < STATUS.length; k++) {
								if (analysisStatus[k] != exactStatus[k]) {
									throw new AssertionError(String.format("%s mode %d src1 %x src2 %x: %s %x, exact %x", name, mode, a,
										b, STATUS[k], analysisStatus[k], exactStatus[k]));
								}
								if (exactStatus[k] != control) changed++;
							}
							compared++;
						}
					}
				}
				// the status registers must actually move, or the comparison proves nothing
				if (changed == 0) throw new AssertionError(name + ": no status bit set in any case");
			}
			println("C6000_FP_STATUS_PARITY_OK rows=" + rows.size() + " compared=" + compared);
		}
		finally {
			emulators.values().forEach(EmulatorHelper::dispose);
			exact.release(this);
		}
	}

	private final Map<Program, EmulatorHelper> emulators = new HashMap<>();

	private long[] step(Program program, long at, String name, long a, long b, long control) throws Exception {
		var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(at);
		if (program.getListing().getInstructionAt(address) == null) {
			int tx = program.startTransaction("disassemble");
			new DisassembleCommand(address, null, false).applyTo(program, monitor);
			program.endTransaction(tx, true);
			var insn = program.getListing().getInstructionAt(address);
			if (insn == null || !insn.getMnemonicString().startsWith(name + "."))
				throw new AssertionError(name + ": decoded as " + insn);
		}
		EmulatorHelper emulator = emulators.computeIfAbsent(program, EmulatorHelper::new);
		{
			for (String side : new String[] { "A", "B" }) {
				emulator.writeRegister(side + "2", BigInteger.valueOf(a & 0xffffffffL));
				emulator.writeRegister(side + "3", BigInteger.valueOf(a >>> 32));
				emulator.writeRegister(side + "12", BigInteger.valueOf(b & 0xffffffffL));
				emulator.writeRegister(side + "13", BigInteger.valueOf(b >>> 32));
			}
			for (String status : STATUS) emulator.writeRegister(status, BigInteger.valueOf(control));
			emulator.getEmulator().setExecuteAddress(at);
			if (!emulator.step(monitor)) throw new AssertionError(name + ": " + emulator.getLastError());
			long[] result = new long[STATUS.length];
			for (int k = 0; k < STATUS.length; k++) result[k] = emulator.readRegister(STATUS[k]).longValue() & 0xffffffffL;
			return result;
		}
	}
}
