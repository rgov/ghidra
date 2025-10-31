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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.util.Iterator;

import org.junit.Assume;
import org.junit.Test;

import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.LocalVariable;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.MappedEntry;
import ghidra.program.model.pcode.SymbolEntry;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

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

			assembler.assemble(
				factory.getDefaultAddressSpace().getAddress(Long.decode(DUMMY_ADDR)),
				"RET"
			);
		});
		builder.analyze();

		builtProgram = program;
		return builtProgram;
	}

	@Test
	public void singleLifetimeReusesStackLocal() throws Exception {
		decompile(FUNC_ADDR);
		HighFunction highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler not available", highFunction != null);

		int count = countStackLocals(highFunction);
		assertEquals("Baseline should treat the slot as one variable: " +
			formatStackLocals(highFunction), 1, count);
	}

	@Test
	public void isolatingSecondStoreCreatesNewStackSymbol() throws Exception {
		decompile(FUNC_ADDR);
		HighFunction highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler not available", highFunction != null);

		int baselineCount = countStackLocals(highFunction);
		assertEquals("Baseline should have one stack local", 1, baselineCount);

		HighSymbol baselineSymbol = findPrimaryStackSymbol(highFunction);
		assertNotNull("Should locate primary stack symbol", baselineSymbol);
		SymbolEntry entry = baselineSymbol.getFirstWholeMap();
		assertNotNull("Stack symbol should have storage information", entry);
		MappedEntry mappedEntry = (entry instanceof MappedEntry) ? (MappedEntry) entry : null;
		assertNotNull("Expected a mapped entry for stack symbol", mappedEntry);
		VariableStorage storage = mappedEntry.getStorage();
		String baseName = baselineSymbol.getName();
		String firstName = "user_" + baseName;
		String secondName = firstName + "_split";

		Function function = getCurrentFunction();
		assertNotNull("Function should exist", function);
		int splitOffset = computeSecondStoreOffset(function);
		DataType lockedType = chooseLockedType(function, baselineSymbol.getDataType());
		splitStackLifetime(function, storage, lockedType, firstName, secondName, splitOffset);

		decompile(DUMMY_ADDR);
		decompile(FUNC_ADDR);
		highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler still available", highFunction != null);

		int splitCount = countStackLocals(highFunction);
		assertEquals(
			"After splitting lifetime, should have two distinct stack locals: " +
				formatStackLocals(highFunction),
			2, splitCount);
		assertStackSplit(getCurrentFunction(), storage, splitOffset);
	}

	private int computeSecondStoreOffset(Function function) {
		Listing listing = function.getProgram().getListing();
		Instruction instruction = listing.getInstructionAt(function.getEntryPoint());
		int occurrences = 0;
		while (instruction != null && function.getBody().contains(instruction.getAddress())) {
			if (writesPrimaryStackSlot(instruction)) {
				occurrences++;
				if (occurrences == 2) {
					return (int) instruction.getAddress().subtract(function.getEntryPoint());
				}
			}
			instruction = instruction.getNext();
		}
		throw new AssertionError("Unable to locate second stack store");
	}

	private boolean writesPrimaryStackSlot(Instruction instruction) {
		if (!"MOV".equals(instruction.getMnemonicString())) {
			return false;
		}
		boolean hasBase = false;
		boolean hasOffset = false;
		for (Object obj : instruction.getOpObjects(0)) {
			if (obj instanceof Register reg && "RBP".equalsIgnoreCase(reg.getName())) {
				hasBase = true;
			}
			if (obj instanceof Scalar scalar && scalar.getSignedValue() == -0x4) {
				hasOffset = true;
			}
		}
		return hasBase && hasOffset;
	}

	private HighSymbol findPrimaryStackSymbol(HighFunction highFunction) {
		Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.isParameter() || symbol.isGlobal()) {
				continue;
			}
			SymbolEntry entry = symbol.getFirstWholeMap();
			if (!(entry instanceof MappedEntry mappedEntry)) {
				continue;
			}
			AddressSpace space = mappedEntry.getStorage().getMinAddress().getAddressSpace();
			if (space.getType() != AddressSpace.TYPE_STACK) {
				continue;
			}
			return symbol;
		}
		return null;
	}

	private int countStackLocals(HighFunction highFunction) {
		Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
		int count = 0;
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.isParameter() || symbol.isGlobal()) {
				continue;
			}
			SymbolEntry entry = symbol.getFirstWholeMap();
			if (!(entry instanceof MappedEntry mappedEntry)) {
				continue;
			}
			AddressSpace space = mappedEntry.getStorage().getMinAddress().getAddressSpace();
			if (space.getType() != AddressSpace.TYPE_STACK) {
				continue;
			}
			count++;
		}
		return count;
	}

	private void splitStackLifetime(Function function, VariableStorage storage, DataType dataType,
			String firstName, String secondName, int newFirstUseOffset) {
		final int canonicalFirstUse = 0;
		modifyProgram(p -> {
			try {
				LocalVariable retained = null;
				for (Variable var : function.getLocalVariables()) {
					if (!var.getVariableStorage().equals(storage)) {
						continue;
					}
					if (retained == null && var instanceof LocalVariable localVar) {
						retained = localVar;
						continue;
					}
					Symbol symbol = var.getSymbol();
					if (symbol != null) {
						symbol.delete();
					}
					else {
						function.removeVariable(var);
					}
				}

				SourceType source = SourceType.USER_DEFINED;
				if (retained == null) {
					LocalVariableImpl first =
						new LocalVariableImpl(firstName, canonicalFirstUse, dataType, storage, p);
					Variable addedFirst = function.addLocalVariable(first, source);
					if (addedFirst instanceof LocalVariable localFirst) {
						retained = localFirst;
					}
				}
				if (retained != null) {
					retained.setName(firstName, source);
					retained.setDataType(dataType, source);
					retained.setFirstUseOffset(canonicalFirstUse);
				}

				LocalVariableImpl second =
					new LocalVariableImpl(secondName, canonicalFirstUse, dataType, storage, p);
				second.setFirstUseOffset(newFirstUseOffset);
				Variable addedSecond = function.addLocalVariable(second, source);
				if (addedSecond instanceof LocalVariable localSecond) {
					localSecond.setFirstUseOffset(newFirstUseOffset);
				}
			}
			catch (DuplicateNameException | InvalidInputException e) {
				throw new AssertionError("Unable to split stack variable: " + e.getMessage(), e);
			}
		});
	}

	private DataType chooseLockedType(Function function, DataType candidate) {
		if (candidate != null && !Undefined.isUndefined(candidate)) {
			return candidate;
		}
		int length = (candidate != null && candidate.getLength() > 0) ? candidate.getLength() : 1;
		var dtm = function.getProgram().getDataTypeManager();
		DataType fallback = AbstractIntegerDataType.getUnsignedDataType(length, dtm);
		if (fallback == null) {
			fallback = AbstractIntegerDataType.getUnsignedDataType(1, dtm);
		}
		return fallback != null ? fallback : Undefined.getUndefinedDataType(1);
	}

	private void assertStackSplit(Function function, VariableStorage storage, int splitOffset) {
		int matches = 0;
		boolean hasZero = false;
		boolean hasSplit = false;
		for (Variable var : function.getLocalVariables()) {
			if (!var.isStackVariable()) {
				continue;
			}
			if (!var.getVariableStorage().equals(storage)) {
				continue;
			}
			matches++;
			int firstUse = var.getFirstUseOffset();
			if (firstUse == 0) {
				hasZero = true;
			}
			if (firstUse == splitOffset) {
				hasSplit = true;
			}
		}
		if (matches != 2 || !hasZero || !hasSplit) {
			throw new AssertionError(
				"Expected split locals with firstUse offsets 0 and " + splitOffset);
		}
	}

	private String formatStackLocals(HighFunction highFunction) {
		StringBuilder buf = new StringBuilder();
		Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.isParameter() || symbol.isGlobal()) {
				continue;
			}
			SymbolEntry entry = symbol.getFirstWholeMap();
			if (!(entry instanceof MappedEntry mappedEntry)) {
				continue;
			}
			AddressSpace space = mappedEntry.getStorage().getMinAddress().getAddressSpace();
			if (space.getType() != AddressSpace.TYPE_STACK) {
				continue;
			}
			if (buf.length() > 0) {
				buf.append(", ");
			}
			buf.append(symbol.getName()).append("@").append(mappedEntry.getPCAdress());
		}
		return buf.length() == 0 ? "<none>" : buf.toString();
	}
}
