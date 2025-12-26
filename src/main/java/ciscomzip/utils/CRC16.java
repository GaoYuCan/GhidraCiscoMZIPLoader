package ciscomzip.utils;

/**
 * CRC16 utility class for calculating CRC16-GENIBUS checksums.
 */
public class CRC16 {
    
    private static final int POLY = 0x1021;
    
    /**
     * Calculate CRC16-GENIBUS checksum for the given data.
     * 
     * @param data the byte array to calculate CRC for
     * @return the CRC16-GENIBUS checksum as an integer
     */
    public static int crc16Genibus(byte[] data) {
        return crc16Genibus(data, 0);
    }
    
    /**
     * Calculate CRC16-GENIBUS checksum for the given data with a custom initial value.
     * 
     * @param data the byte array to calculate CRC for
     * @param crcInit the initial CRC value
     * @return the CRC16-GENIBUS checksum as an integer
     */
    public static int crc16Genibus(byte[] data, int crcInit) {
        int crc = crcInit ^ 0xFFFF;
        
        for (byte b : data) {
            // Convert byte to unsigned value and shift left by 8 bits
            crc ^= ((b & 0xFF) << 8);
            
            for (int i = 0; i < 8; i++) {
                if ((crc & 0x8000) != 0) {
                    crc = ((crc << 1) & 0xFFFF) ^ POLY;
                } else {
                    crc = (crc << 1) & 0xFFFF;
                }
            }
        }
        
        crc ^= 0xFFFF;
        return crc & 0xFFFF;
    }
}
