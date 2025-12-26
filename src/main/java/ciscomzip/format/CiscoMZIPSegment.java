package ciscomzip.format;

import ghidra.app.util.bin.BinaryReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.lzma.LZMACompressorInputStream;

public class CiscoMZIPSegment {

    private long fileOffset;
    private long virtualAddress;
    private int type;
    private long compressedSize;
    private long originalSize;
    private long memorySize;

    private CiscoMZIPSegment() {
    }

    public static CiscoMZIPSegment parse(BinaryReader reader, int index) throws IOException {
        int currentOffset = CiscoMZIPConstants.HEADER_SIZE + index * CiscoMZIPConstants.SEGMENT_HEADER_SIZE;

        final var segment = new CiscoMZIPSegment();
        segment.fileOffset = reader.readUnsignedInt(currentOffset);
        segment.virtualAddress = reader.readUnsignedInt(currentOffset + 4);
        segment.type = reader.readInt(currentOffset + 8);
        segment.compressedSize = reader.readUnsignedInt(currentOffset + 12);
        segment.originalSize = reader.readUnsignedInt(currentOffset + 16);
        segment.memorySize = reader.readUnsignedInt(currentOffset + 20);
        return segment;
    }

    public long getFileOffset() {
        return fileOffset;
    }

    public long getVirtualAddress() {
        return virtualAddress;
    }

    public int getType() {
        return type;
    }

    public long getCompressedSize() {
        return compressedSize;
    }

    public long getOriginalSize() {
        return originalSize;
    }

    public long getMemorySize() {
        return memorySize;
    }

    public InputStream load(BinaryReader reader) throws IOException {
        var compressedData = reader.readByteArray((int) this.fileOffset, (int) this.compressedSize);
        var compressedInputStream = new ByteArrayInputStream(compressedData);
        if (this.type == CompressionType.GZIP.getValue()) {
            return new GzipCompressorInputStream(compressedInputStream);
        } else if (this.type == CompressionType.BZIP2.getValue()) {
            return new BZip2CompressorInputStream(compressedInputStream);
        } else if (this.type == CompressionType.LZMA.getValue()) {
            return new LZMACompressorInputStream(compressedInputStream);
        }
        return null;
    }

    enum CompressionType {
        GZIP(1),
        BZIP2(2),
        LZMA(3);

        private final int value;

        private CompressionType(int value) {
            this.value = value;
        }

        public int getValue() {
            return value;
        }
    }
}
