package ciscomzip.format;

import java.util.ArrayList;
import java.util.Arrays;
import java.io.IOException;
import java.util.Comparator;

import ciscomzip.utils.CRC16;
import ghidra.app.util.bin.BinaryReader;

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
public class CiscoMZIP {
    // header
    private byte[] magic;
    private int version;
    private long entry;
    private int segmentNumber;
    // segments
    private ArrayList<CiscoMZIPSegment> segments;

    private CiscoMZIP() {
        segments = new ArrayList<>();
    }

    public static CiscoMZIP parse(BinaryReader reader) throws IOException {
        // check crc16
        int actualCRC16 = CRC16.crc16Genibus(reader.readByteArray(0, 54));
        int expectedCRC16 = reader.readUnsignedShort(54);
        if (actualCRC16 != expectedCRC16) {
            throw new IllegalArgumentException("CRC16 mismatch");

        }

        final var ciscoMZIP = new CiscoMZIP();
        ciscoMZIP.magic = reader.readByteArray(0, 4);
        if (!Arrays.equals(ciscoMZIP.magic, CiscoMZIPConstants.MAGIC)) {
            throw new IllegalArgumentException("Magic mismatch");
        }

        ciscoMZIP.version = reader.readInt(4);
        if (ciscoMZIP.version != CiscoMZIPConstants.VERSION) {
            throw new IllegalArgumentException("Version mismatch");
        }
        ciscoMZIP.entry = reader.readUnsignedInt(8);
        ciscoMZIP.segmentNumber = reader.readInt(12);

        for (int i = 0; i < ciscoMZIP.segmentNumber; i++) {
            ciscoMZIP.segments.add(CiscoMZIPSegment.parse(reader, i));
        }

        return ciscoMZIP;

    }

    public long getBaseAddress() {
        return segments.stream()
                .min(Comparator.comparingLong(CiscoMZIPSegment::getVirtualAddress))
                .get().getVirtualAddress();
    }

    public long getEntryAddress() {
        return entry;
    }

    public ArrayList<CiscoMZIPSegment> getSegments() {
        return segments;
    }

}
