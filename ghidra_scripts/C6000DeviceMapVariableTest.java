// SPDX-License-Identifier: Apache-2.0
// @category C6000
// In a tests/fixtures/device-map-variable.py image: "prepare" (preScript) declares the entry 1000, makes 1080.. a
// block that is not executable, and makes the pointers at 1080 and 1084, as
// C6000 Auto-Init Tables types a record. As postScript after auto-analysis: the device map is made (SYSCFG0), the
// word at 1090, SYSCFG0's base, is a pointer, and the word at 1094, an address in no block, is not.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.PointerDataType;

public class C6000DeviceMapVariableTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		if (java.util.Arrays.asList(getScriptArgs()).contains("prepare")) {
			currentProgram.getSymbolTable().addExternalEntryPoint(toAddr(0x1000L));
			// The data behind the code is a block of its own that is not executable, as initialized
			// variables are in a linked image.
			var memory = currentProgram.getMemory();
			memory.split(memory.getBlock(toAddr(0x1000L)), toAddr(0x1080L));
			memory.getBlock(toAddr(0x1080L)).setExecute(false);
			createData(toAddr(0x1080L), PointerDataType.dataType);
			createData(toAddr(0x1084L), PointerDataType.dataType);
			return;
		}
		StringBuilder bad = new StringBuilder();
		if (currentProgram.getMemory().getBlock(toAddr(0x01C14000L)) == null) bad.append(" no SYSCFG0 block;");
		var held = getDataAt(toAddr(0x1090L));
		if (held == null || !held.isPointer()) bad.append(" 1090, SYSCFG0's base, is " + held + ", not a pointer;");
		var none = getDataAt(toAddr(0x1094L));
		if (none != null && none.isPointer()) bad.append(" 1094, an address in no block, is a pointer;");
		if (bad.length() > 0) throw new AssertionError("device-map-variable:" + bad);
		println("C6000_DEVICE_MAP_VARIABLE_OK");
	}
}
