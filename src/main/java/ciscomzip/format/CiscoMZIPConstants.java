package ciscomzip.format;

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
public class CiscoMZIPConstants {
    public static final byte[] MAGIC = { 0x4d, 0x5a, 0x49, 0x50 };
    public static final int VERSION = 0x0001;

    public static final int HEADER_SIZE = 56;
    public static final int SEGMENT_HEADER_SIZE = 56;
    
}