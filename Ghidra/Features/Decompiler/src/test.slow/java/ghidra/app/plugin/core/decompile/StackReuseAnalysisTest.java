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

import java.util.Arrays;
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

/**
 * Integration tests for stack variable lifetime splitting functionality.
 *
 * Tests the ability to manually create multiple stack variables at the same storage location
 * with different lifetimes, and verify the decompiler correctly handles them based on whether
 * their lifetimes overlap or are disjoint.
 *
 * NOTE: These tests use x64 architecture and may need adaptation for other architectures.
 */
public class StackReuseAnalysisTest extends AbstractDecompilerTest {
	private static final String FUNC_ADDR = "0x100000";
	private static final String DUMMY_ADDR = "0x100100";
	private static final int STACK_OFFSET = -0x4;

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

	/**
	 * Test that variables with overlapping lifetimes at the same storage location
	 * are correctly merged by the decompiler, even if the user created them as separate
	 * variables in the database.
	 *
	 * If two variables have overlapping lifetimes at the same location, they must
	 * represent the same underlying data, so the decompiler should merge them.
	 */
	@Test
	public void overlappingLifetimesMergeToOneSymbol() throws Exception {
		// Get baseline
		decompile(FUNC_ADDR);
		HighFunction highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler not available", highFunction != null);

		HighSymbol baselineSymbol = findPrimaryStackSymbol(highFunction);
		assertNotNull("Should locate primary stack symbol", baselineSymbol);
		VariableStorage storage = getStorage(baselineSymbol);
		DataType dataType = chooseLockedType(getCurrentFunction(), baselineSymbol.getDataType());

		// Create two variables with OVERLAPPING lifetimes (both start at 0)
		Function function = getCurrentFunction();
		createTwoVariablesAtSameStorage(function, storage, dataType,
			"var_overlap1", "var_overlap2", 0, 0);

		// Re-decompile - should merge back to one symbol since lifetimes overlap
		decompile(FUNC_ADDR);
		highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler still available", highFunction != null);

		int count = countStackLocals(highFunction);
		assertEquals(
			"Overlapping lifetimes should merge to one variable: " +
				formatStackLocals(highFunction),
			1, count);
	}

	/**
	 * Test that when a user manually splits a stack variable into two variables with
	 * disjoint (non-overlapping) lifetimes, the decompiler respects this and produces
	 * two separate symbols in its output.
	 *
	 * This tests the case where:
	 *   var1: lifetime from offset 0 to X (first MOV and CALL)
	 *   var2: lifetime from offset X to end (second MOV and CALL)
	 *
	 * These lifetimes don't overlap, so they should remain as separate variables.
	 */
	@Test
	public void disjointLifetimesProduceSeparateSymbols() throws Exception {
		// Get baseline - should be one variable before split
		decompile(FUNC_ADDR);
		HighFunction highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler not available", highFunction != null);

		int baselineCount = countStackLocals(highFunction);
		assertEquals("Baseline should have one stack local", 1, baselineCount);

		// Extract information about the stack variable
		HighSymbol baselineSymbol = findPrimaryStackSymbol(highFunction);
		assertNotNull("Should locate primary stack symbol", baselineSymbol);
		VariableStorage storage = getStorage(baselineSymbol);
		DataType dataType = chooseLockedType(getCurrentFunction(), baselineSymbol.getDataType());

		// Create two variables with disjoint lifetimes at the same storage location
		Function function = getCurrentFunction();
		int splitOffset = computeSecondStoreOffset(function);
		createTwoVariablesAtSameStorage(function, storage, dataType,
			"var_first", "var_second", 0, splitOffset);

		// Re-decompile and verify we now have two distinct stack locals
		decompile(FUNC_ADDR);
		highFunction = getHighFunction();
		Assume.assumeTrue("Native decompiler still available", highFunction != null);

		int splitCount = countStackLocals(highFunction);
		assertEquals(
			"After splitting lifetime, should have two distinct stack locals: " +
				formatStackLocals(highFunction),
			2, splitCount);
		assertStackSplit(function, storage, 0, splitOffset);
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

	/**
	 * Check if an instruction writes to the primary stack slot used in the test (RBP + STACK_OFFSET)
	 */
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
			if (obj instanceof Scalar scalar && scalar.getSignedValue() == STACK_OFFSET) {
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

	private VariableStorage getStorage(HighSymbol symbol) {
		SymbolEntry entry = symbol.getFirstWholeMap();
		assertNotNull("Stack symbol should have storage information", entry);
		MappedEntry mappedEntry = (entry instanceof MappedEntry) ? (MappedEntry) entry : null;
		assertNotNull("Expected a mapped entry for stack symbol", mappedEntry);
		return mappedEntry.getStorage();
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

	/**
	 * Create two local variables at the same storage location with different first-use offsets.
	 * This simulates a user manually isolating stack slot reuse.
	 */
	private void createTwoVariablesAtSameStorage(Function function, VariableStorage storage,
			DataType dataType, String firstName, String secondName,
			int firstUseOffset1, int firstUseOffset2) {
		modifyProgram(p -> {
			try {
				// Remove any existing variables at this storage
				Arrays.stream(function.getLocalVariables())
					.filter(var -> var.getVariableStorage().equals(storage))
					.forEach(var -> {
						try {
							function.removeVariable(var);
						}
						catch (Exception e) {
							// Ignore
						}
					});

				// Create first variable
				LocalVariableImpl first =
					new LocalVariableImpl(firstName, firstUseOffset1, dataType, storage, p);
				Variable addedFirst = function.addLocalVariable(first, SourceType.USER_DEFINED);
				if (addedFirst instanceof LocalVariable localFirst) {
					localFirst.setFirstUseOffset(firstUseOffset1);
				}

				// Create second variable
				LocalVariableImpl second =
					new LocalVariableImpl(secondName, firstUseOffset2, dataType, storage, p);
				Variable addedSecond = function.addLocalVariable(second, SourceType.USER_DEFINED);
				if (addedSecond instanceof LocalVariable localSecond) {
					localSecond.setFirstUseOffset(firstUseOffset2);
				}
			}
			catch (DuplicateNameException | InvalidInputException e) {
				throw new AssertionError("Unable to create variables: " + e.getMessage(), e);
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

	/**
	 * Assert that the function has exactly two variables at the given storage with the
	 * specified first-use offsets.
	 */
	private void assertStackSplit(Function function, VariableStorage storage,
			int expectedOffset1, int expectedOffset2) {
		int matches = 0;
		boolean hasOffset1 = false;
		boolean hasOffset2 = false;
		for (Variable var : function.getLocalVariables()) {
			if (!var.isStackVariable()) {
				continue;
			}
			if (!var.getVariableStorage().equals(storage)) {
				continue;
			}
			matches++;
			int firstUse = var.getFirstUseOffset();
			if (firstUse == expectedOffset1) {
				hasOffset1 = true;
			}
			if (firstUse == expectedOffset2) {
				hasOffset2 = true;
			}
		}
		if (matches != 2 || !hasOffset1 || !hasOffset2) {
			throw new AssertionError(String.format(
				"Expected 2 locals with firstUse offsets %d and %d, found %d variables",
				expectedOffset1, expectedOffset2, matches));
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
