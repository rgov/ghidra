/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.plugin.core.decompile;

import static org.junit.Assert.assertEquals;

import java.util.Collection;

import org.junit.Assume;
import org.junit.Test;

import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.MappedEntry;
import ghidra.program.model.pcode.SymbolEntry;



public class StackReuseAnalysisTest extends AbstractDecompilerTest {
	private static final String FUNC_ADDR = "0x100000";
	private static final String DUMMY_ADDR = "0x100100";

	private Program builtProgram;

	@Override
	protected Program getProgram() throws Exception {
		if (builtProgram != null) {
			return builtProgram;
		}

		ProgramBuilder builder =
			new ProgramBuilder("StackReuseLifetime", ProgramBuilder._X64, "gcc", null);
		Program program = builder.getProgram();
		AddressFactory factory = program.getAddressFactory();
		Assembler assembler = Assemblers.getAssembler(program);

		builder.createMemory("test", FUNC_ADDR, 0x200);
		builder.createLabel(FUNC_ADDR, "test");
		builder.createFunction(FUNC_ADDR);
		builder.createLabel(DUMMY_ADDR, "dummy");
		builder.createFunction(DUMMY_ADDR);
		builder.tx(() -> {
			assembler.assemble(
				factory.getDefaultAddressSpace().getAddress(Long.decode(FUNC_ADDR)),
				"PUSH RBP",
				"MOV RBP, RSP",
				"SUB RSP, 0x10",

				"MOV dword ptr [RBP + -0x4], 0x3",
				"LEA RDI, [RBP + -0x4]",  // pass by reference to avoid constant folding
				"CALL dummy",

				"MOV dword ptr [RBP + -0x4], 0x4",
				"LEA RDI, [RBP + -0x4]",
				"CALL dummy",

				"MOV RSP, RBP",
				"POP RBP",
				"RET"
			);

			// No-op function that we use to force decompiler to synthesize local variables
			assembler.assemble(
				factory.getDefaultAddressSpace().getAddress(Long.decode(DUMMY_ADDR)),
				"RET"
			);
		});
		builder.analyze();

		builtProgram = program;
		return builtProgram;
	}


	// By default, the decompiler should treat the stack slot as being used for
	// a single variable that is live for the entire function. The function is
	// equivalent to:
	//
	// void test() {
	// 	int var = 3;
	// 	dummy(&var);
	// 	var = 4;
	// 	dummy(&var);
	// }
	@Test
	public void singleLifetimeReusesStackLocal() throws Exception {
		decompile(FUNC_ADDR);
		HighFunction highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler not available", highFunction != null);

		int count = countStackLocals(highFunction);
		assertEquals("Baseline should treat the slot as one variable", 1, count);
	}

	private int countStackLocals(HighFunction highFunction) {
		Collection<HighSymbol> symbols = highFunction.getLocalSymbolMap().getNameToSymbolMap().values();
		int count = 0;
		for (HighSymbol symbol : symbols) {
			// Only consider local variables
			if (symbol.isParameter() || symbol.isGlobal()) {
				continue;
			}

			// Get the mapping of this symbol to its underlying storage
			SymbolEntry entry = symbol.getFirstWholeMap();
			if (!(entry instanceof MappedEntry mappedEntry)) {
				continue;
			}

			// Only consider variables with stack storage
			Address minAddress = mappedEntry.getStorage().getMinAddress();
			AddressSpace space = minAddress.getAddressSpace();
			if (space.getType() != AddressSpace.TYPE_STACK) {
				continue;
			}

			count++;
		}
		return count;
	}

}
