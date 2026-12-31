// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/upgrade-v3.py program, saved with language version 3.0: after the upgrade every instruction
// decodes as it did, each context field holds what it held, and f's C still has both outcomes of its two branches.

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

public class C6000UpgradeV3Test extends GhidraScript {
	/** The version the program was saved with, 3.0. */
	private static final int SAVED = 3, SAVED_MINOR = 0;

	/** Address, length, mnemonic and context fields of f as saved; big endian also has c_h16, the slot's halfword, without which nothing decodes. */
	private static final String[] ROWS = {
		"1000 2 MV.L1 c_br=1 c_hdrpkt=1 c_is16=1 c_prot=1",
		"1002 2 ADD.L1 c_br=1 c_hdrpkt=1 c_is16=1 c_prot=1",
		"1004 2 LDW.D1 c_br=1 c_hdrpkt=1 c_is16=1 c_prot=1",
		"1006 2 ADD.L1 c_br=1 c_hdrpkt=1 c_is16=1 c_prot=1",
		"1008 2 LDW.D1 c_br=1 c_hdrpkt=1 c_is16=1 c_prot=1",
		"100a 2 [A0]BNOP.S1 c_br=1 c_hdrpkt=1 c_inert=1 c_inert_wrap=1 c_is16=1 c_prot=1",
		"100c 2 MV.L1 c_br=1 c_flow_delay=2 c_hdrpkt=1 c_is16=1 c_pfollow=1 c_prot=1",
		"100e 2 [!A0]BNOP.S1 c_br=1 c_hdrpkt=1 c_inert=1 c_inert_wrap=1 c_is16=1 c_latch_t=1 c_prot=1",
		"1010 2 MVK.S1 c_br=1 c_defer=1 c_defer_reg=5 c_flow_delay=2 c_hdrpkt=1 c_is16=1 c_pfollow=1 c_prot=1 c_staged=1",
		"1012 2 MV.L1 c_br=1 c_cm1=1 c_cm1_reg=5 c_hdrpkt=1 c_is16=1 c_prot=1 c_staged=1",
		"1014 4 ADD.L1 c_br=1 c_hdrpkt=1 c_prot=1",
		"1018 4 NOP c_br=1 c_hdrpkt=1 c_land1=1 c_land1_disp=12 c_land2=1 c_land2_disp=14 c_land2_sure=1 c_land2_t=1 c_prot=1 c_staged=1",
		"101c 4 CPKT c_hdrpkt=1 c_isheader=1",
		"1020 4 MVK.S1 c_hdrpkt=1",
		"1024 2 MV.L1 c_hdrpkt=1 c_is16=1",
		"1026 2 BNOP.S2 c_branch_terminal=1 c_hdrpkt=1 c_is16=1",
		"1028 4 ADD.L1 c_hdrpkt=1",
		"102c 4 BNOP.S2 c_branch_terminal=1 c_hdrpkt=1",
	};

	@Override
	protected void run() throws Exception {
		List<String> failures = new ArrayList<>();
		int version = currentProgram.getLanguage().getVersion(), minor = currentProgram.getLanguage().getMinorVersion();
		if (version < SAVED || version == SAVED && minor <= SAVED_MINOR) failures.add("language version " + version + "." + minor + ": not upgraded");
		// The fields the program has values in; a field added since is no concern of the upgrade.
		TreeSet<String> names = new TreeSet<>();
		for (String row : ROWS)
			for (String word : row.trim().split(" ")) if (word.contains("=")) names.add(word.substring(0, word.indexOf('=')));
		for (String row : ROWS) {
			String at = row.substring(0, row.indexOf(' '));
			Instruction ins = getInstructionAt(toAddr(Long.parseLong(at, 16)));
			if (ins == null) {
				failures.add(at + " not decoded");
				continue;
			}
			TreeMap<String, String> fields = new TreeMap<>();
			for (String name : names) {
				BigInteger value = ins.getValue(currentProgram.getRegister(name), false);
				if (value != null && value.signum() != 0) fields.put(name, value.toString(16));
			}
			String now = at + " " + ins.getLength() + " " + ins.getMnemonicString();
			for (var field : fields.entrySet()) now += " " + field.getKey() + "=" + field.getValue();
			if (!now.equals(row.trim())) failures.add("\"" + row.trim() + "\" is \"" + now + "\"");
		}
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try {
			var result = decompiler.decompileFunction(getFunctionAt(toAddr(0x1000)), 60, monitor);
			String c = result.getDecompiledFunction() == null ? result.getErrorMessage() : result.getDecompiledFunction().getC();
			if (!c.contains("* 4") || !c.contains("* 2") || c.contains("WARNING")) failures.add("C of f: " + c);
		}
		finally {
			decompiler.dispose();
		}
		if (!failures.isEmpty()) throw new AssertionError("upgrade-v3: " + String.join("; ", failures));
		println("C6000_UPGRADE_V3_OK");
	}
}
