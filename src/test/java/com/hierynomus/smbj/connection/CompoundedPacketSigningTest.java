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
package com.hierynomus.smbj.connection;

import static com.hierynomus.mssmb2.SMB2MessageFlag.SMB2_FLAGS_SIGNED;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import com.hierynomus.mssmb2.SMB2CompoundedPacket;
import com.hierynomus.mssmb2.SMB2Dialect;
import com.hierynomus.mssmb2.SMB2MessageCommandCode;
import com.hierynomus.mssmb2.SMB2Packet;
import com.hierynomus.mssmb2.SMB2PacketData;
import com.hierynomus.mssmb2.SMB2PacketHeader;
import com.hierynomus.security.bc.BCSecurityProvider;
import com.hierynomus.smb.SMBBuffer;

public class CompoundedPacketSigningTest {
    private static final long SESSION_ID = 0x1234;

    private static class StubPacket extends SMB2Packet {
        private final int payloadSize;

        StubPacket(int payloadSize) {
            super(SMB2PacketHeader.STRUCTURE_SIZE, SMB2Dialect.SMB_3_0, SMB2MessageCommandCode.SMB2_TREE_CONNECT);
            getHeader().setSessionId(SESSION_ID);
            this.payloadSize = payloadSize;
        }

        @Override
        protected void writeTo(SMBBuffer buffer) {
            buffer.putReserved(payloadSize);
        }
    }

    private final SecretKey signingKey = new SecretKeySpec(new byte[] {
        (byte) 0x75, (byte) 0xc5, (byte) 0xcb, (byte) 0x91, (byte) 0x41, (byte) 0x9e, (byte) 0x3a,
        (byte) 0x45, (byte) 0xce, (byte) 0x9e, (byte) 0xf8, (byte) 0x69, (byte) 0xdf, (byte) 0xd3,
        (byte) 0xe2, (byte) 0xa8 }, SMBSessionBuilder.HMAC_SHA256_ALGORITHM);
    private final PacketSignatory signatory = new PacketSignatory(new BCSecurityProvider());

    private SMBBuffer writeSigned(SMB2CompoundedPacket compounded) {
        SMB2Packet signed = signatory.sign(compounded, signingKey);
        SMBBuffer buffer = new SMBBuffer();
        signed.write(buffer);
        return new SMBBuffer(Arrays.copyOf(buffer.array(), buffer.wpos()));
    }

    @Test
    public void shouldSignEachPacketInTheChain() throws Exception {
        // The first packet is not a multiple of 8 bytes long, so its signature must cover the padding.
        SMB2Packet first = new StubPacket(5);
        SMB2Packet second = new StubPacket(3);
        SMBBuffer buffer = writeSigned(new SMB2CompoundedPacket(Arrays.asList(first, second)));

        SMB2PacketData packetData = new SMB2PacketData(buffer.array());
        int packets = 0;
        while (packetData != null) {
            assertTrue(packetData.getHeader().isFlagSet(SMB2_FLAGS_SIGNED), "packet should be marked as signed");
            assertTrue(signatory.verify(packetData, signingKey), "signature of packet should verify");
            packetData.getDataBuffer().rpos(packetData.getHeader().getMessageEndPosition());
            packetData = packetData.next();
            packets++;
        }
        assertTrue(packets >= 2);
    }

    @Test
    public void shouldDetectTamperingWithASinglePacketInTheChain() throws Exception {
        SMB2Packet first = new StubPacket(5);
        SMB2Packet second = new StubPacket(3);
        SMBBuffer buffer = writeSigned(new SMB2CompoundedPacket(Arrays.asList(first, second)));

        // Tamper with the payload of the second packet (which starts at offset 72).
        buffer.array()[72 + SMB2PacketHeader.STRUCTURE_SIZE] ^= 0x01;

        SMB2PacketData packetData = new SMB2PacketData(buffer.array());
        assertTrue(signatory.verify(packetData, signingKey), "first packet should still verify");
        packetData.getDataBuffer().rpos(packetData.getHeader().getMessageEndPosition());
        packetData = packetData.next();
        assertNotNull(packetData);
        assertFalse(signatory.verify(packetData, signingKey), "tampered packet should not verify");
    }
}