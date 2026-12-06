/*
 * Copyright (C)2016 - SMBJ Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.hierynomus.mssmb2;

import static com.hierynomus.mssmb2.SMB2MessageFlag.SMB2_FLAGS_RELATED_OPERATIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import com.hierynomus.smb.SMBBuffer;

public class SMB2CompoundedPacketTest {
    private static final long SESSION_ID = 0x1234;

    private static class StubPacket extends SMB2Packet {
        private final int payloadSize;

        StubPacket(int payloadSize) {
            this(payloadSize, SESSION_ID);
        }

        StubPacket(int payloadSize, long sessionId) {
            super(SMB2PacketHeader.STRUCTURE_SIZE, SMB2Dialect.SMB_3_0, SMB2MessageCommandCode.SMB2_TREE_CONNECT);
            getHeader().setSessionId(sessionId);
            this.payloadSize = payloadSize;
        }

        @Override
        protected void writeTo(SMBBuffer buffer) {
            buffer.putReserved(payloadSize);
        }
    }

    @Test
    public void shouldChainPacketsWithNextCommandOffsets() throws Exception {
        // First packet: 64 byte header + 5 byte payload = 69 bytes, padded with 3 bytes to an 8-byte boundary.
        SMB2Packet first = new StubPacket(5);
        // Last packet: no padding required.
        SMB2Packet last = new StubPacket(3);

        SMB2CompoundedPacket compounded = new SMB2CompoundedPacket(Arrays.asList(first, last));
        SMBBuffer buffer = new SMBBuffer();
        compounded.write(buffer);

        assertEquals(72, first.getHeader().getNextCommandOffset());
        assertEquals(0, last.getHeader().getNextCommandOffset());
        assertEquals(72 + 64 + 3, buffer.wpos());
        // The alignment padding should be zeroed.
        for (int i = 69; i < 72; i++) {
            assertEquals(0, buffer.array()[i]);
        }

        // The chain should be parseable as a sequence of compounded packets.
        SMBBuffer written = new SMBBuffer(Arrays.copyOf(buffer.array(), buffer.wpos()));
        SMB2PacketData packetData = new SMB2PacketData(written);
        assertTrue(packetData.isCompounded());
        assertEquals(72, packetData.getHeader().getNextCommandOffset());
        assertEquals(SESSION_ID, packetData.getHeader().getSessionId());

        // Emulate a consumer that fully reads each message before the next one is parsed.
        written.rpos(packetData.getHeader().getMessageEndPosition());
        SMB2PacketData secondPacketData = packetData.next();
        assertNotNull(secondPacketData);
        assertFalse(secondPacketData.isCompounded());
        assertEquals(SESSION_ID, secondPacketData.getHeader().getSessionId());
        assertEquals(buffer.wpos(), secondPacketData.getHeader().getMessageEndPosition());
        assertNull(secondPacketData.next());
    }

    @Test
    public void shouldPadEveryNonFinalPacketToEightByteAlignment() throws Exception {
        SMB2Packet first = new StubPacket(1); // 65 bytes
        SMB2Packet second = new StubPacket(1); // 65 bytes
        SMB2Packet last = new StubPacket(2); // 66 bytes, not padded

        SMB2CompoundedPacket compounded = new SMB2CompoundedPacket(Arrays.asList(first, second, last));
        SMBBuffer buffer = new SMBBuffer();
        compounded.write(buffer);

        assertEquals(72, first.getHeader().getNextCommandOffset());
        assertEquals(72, second.getHeader().getNextCommandOffset());
        assertEquals(0, last.getHeader().getNextCommandOffset());
        assertEquals(72 + 72 + 66, buffer.wpos());

        SMB2PacketData packetData = new SMB2PacketData(Arrays.copyOf(buffer.array(), buffer.wpos()));
        assertEquals(0, packetData.getHeader().getHeaderStartPosition());
        packetData.getDataBuffer().rpos(packetData.getHeader().getMessageEndPosition());
        packetData = packetData.next();
        assertNotNull(packetData);
        assertEquals(72, packetData.getHeader().getHeaderStartPosition());
        packetData.getDataBuffer().rpos(packetData.getHeader().getMessageEndPosition());
        packetData = packetData.next();
        assertNotNull(packetData);
        assertEquals(144, packetData.getHeader().getHeaderStartPosition());
        assertFalse(packetData.isCompounded());
        assertNull(packetData.next());
    }

    @Test
    public void shouldSetRelatedOperationsFlagOnAllButTheFirstPacket() {
        SMB2Packet first = new StubPacket(1);
        SMB2Packet second = new StubPacket(1);
        SMB2Packet third = new StubPacket(1);

        SMB2CompoundedPacket related = new SMB2CompoundedPacket(Arrays.asList(first, second, third), true);
        assertTrue(related.isRelatedOperations());
        assertFalse(related.getPackets().get(0).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS));
        assertTrue(related.getPackets().get(1).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS));
        assertTrue(related.getPackets().get(2).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS));
    }

    @Test
    public void shouldNotSetRelatedOperationsFlagByDefault() {
        SMB2Packet first = new StubPacket(1);
        SMB2Packet second = new StubPacket(1);

        SMB2CompoundedPacket unrelated = new SMB2CompoundedPacket(Arrays.asList(first, second));
        assertFalse(unrelated.isRelatedOperations());
        assertFalse(unrelated.getPackets().get(0).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS));
        assertFalse(unrelated.getPackets().get(1).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS));
    }

    @Test
    public void shouldClearStaleRelatedOperationsFlagsOnReusedPackets() {
        SMB2Packet first = new StubPacket(1);
        SMB2Packet second = new StubPacket(1);
        // Simulate reuse of packets that were part of a previous related-operations chain.
        first.getHeader().setFlag(SMB2_FLAGS_RELATED_OPERATIONS);
        second.getHeader().setFlag(SMB2_FLAGS_RELATED_OPERATIONS);

        SMB2CompoundedPacket unrelated = new SMB2CompoundedPacket(Arrays.asList(first, second));
        assertFalse(unrelated.getPackets().get(0).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS),
            "the first packet of an unrelated chain must not carry the flag");
        assertFalse(unrelated.getPackets().get(1).getHeader().isFlagSet(SMB2_FLAGS_RELATED_OPERATIONS),
            "stale flags from a previous chain should be cleared");
    }

    @Test
    public void shouldRejectPacketsFromDifferentSessions() {
        SMB2Packet first = new StubPacket(1);
        SMB2Packet otherSession = new StubPacket(1, 0x5678);

        assertThrows(IllegalArgumentException.class,
            () -> new SMB2CompoundedPacket(Arrays.asList(first, otherSession)));
    }

    @Test
    public void shouldRejectEmptyPacketList() {
        assertThrows(IllegalArgumentException.class, () -> new SMB2CompoundedPacket(Arrays.asList()));
    }

    @Test
    public void shouldUseFirstPacketAsHeader() {
        SMB2Packet first = new StubPacket(1);
        SMB2Packet second = new StubPacket(1);

        SMB2CompoundedPacket compounded = new SMB2CompoundedPacket(Arrays.asList(first, second));
        assertEquals(first.getHeader(), compounded.getHeader());
        assertEquals(first.getMaxPayloadSize() + second.getMaxPayloadSize(), compounded.getMaxPayloadSize());
        assertEquals(SMB2PacketHeader.STRUCTURE_SIZE, compounded.getStructureSize());
        assertSame(compounded, compounded.getPacket());
    }
}