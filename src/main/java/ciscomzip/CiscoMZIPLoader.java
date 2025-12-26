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
package ciscomzip;

import java.io.IOException;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;

import ciscomzip.format.CiscoMZIP;

/**
 * Provide class-level documentation that describes what this loader does.
 */
public class CiscoMZIPLoader extends AbstractProgramWrapperLoader {
	private static final String CISCO_MZIP = "Cisco MZIP";

	@Override
	public String getName() {
		return CISCO_MZIP;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		// Examine the bytes in 'provider' to determine if this loader can load it. If
		// it can load it, return the appropriate load specifications.
		final var reader = new BinaryReader(provider, false);
		try {
			final var ciscoMZIP = CiscoMZIP.parse(reader);
			loadSpecs.add(new LoadSpec(this, ciscoMZIP.getBaseAddress(), true));
		} catch (IOException e) {
			e.printStackTrace();
		}
		return loadSpecs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings) throws CancelledException, IOException {
		final var reader = new BinaryReader(settings.provider(), false);
		try {
			final var targetFile = CiscoMZIP.parse(reader);
			final var segments = targetFile.getSegments();
			final var memory = program.getMemory();
			
			// Load segments
			for (int i = 0; i < segments.size(); i++) {
				final var segment = segments.get(i);
				final var inputStream = segment.load(reader);
				final var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(segment.getVirtualAddress());
				final var size = segment.getOriginalSize();
				
				// Create memory block with appropriate permissions (read + execute)
				final var block = memory.createInitializedBlock("seg_" + i, start, inputStream, size, settings.monitor(), false);
				block.setRead(true);
				block.setWrite(true);
				block.setExecute(true);
			}
			
			// Set entry point
			final var entryAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(targetFile.getEntryAddress());
			program.getSymbolTable().addExternalEntryPoint(entryAddr);
			program.getSymbolTable().createLabel(entryAddr, "entry", ghidra.program.model.symbol.SourceType.IMPORTED);

		} catch (Exception e) {
			throw new IOException("Failed to load Cisco MZIP file: " + e.getMessage(), e);
		}
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean isLoadIntoProgram, boolean mirrorFsLayout) {
		return super.getDefaultOptions(provider, loadSpec, domainObject,
				isLoadIntoProgram, mirrorFsLayout);
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {

		// If this loader has custom options, validate them here. Not all options
		// require
		// validation.

		return super.validateOptions(provider, loadSpec, options, program);
	}
}
