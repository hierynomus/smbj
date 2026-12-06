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

import static com.hierynomus.smbj.testing.Utils.config;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import com.hierynomus.mssmb2.SMB2CompoundedPacket;
import com.hierynomus.mssmb2.SMB2Dialect;
import com.hierynomus.mssmb2.SMB2MessageCommandCode;
import com.hierynomus.mssmb2.SMB2Packet;
import com.hierynomus.mssmb2.SMB2PacketHeader;
import com.hierynomus.smb.SMBBuffer;
import com.hierynomus.smbj.SMBClient;
import com.hierynomus.smbj.SmbConfig;

public class SendCompoundedTest {
    private static final long SESSION_ID = 1;

    private static class StubPacket extends SMB2Packet {
        StubPacket() {
            super(SMB2PacketHeader.STRUCTURE_SIZE, SMB2Dialect.SMB_2_1, SMB2MessageCommandCode.SMB2_TREE_CONNECT, SESSION_ID);
        }

        @Override
        protected void writeTo(SMBBuffer buffer) {
            buffer.putReserved(1);
        }
    }

    /**
     * A connection whose transport fails on any compounded send, so the failure path of
     * {@link Connection#sendCompounded(SMB2Packet)} can be exercised. Other requests (negotiate,
     * logoff) are answered by the default processor.
     */
    private static Connection connectWithFailingTransport() throws Exception {
        SmbConfig config = config(request -> {
            if (request.getPacket() instanceof SMB2CompoundedPacket) {
                throw new IllegalStateException("Stub transport failure");
            }
            return null;
        });
        SMBClient client = new SMBClient(config);
        return client.connect("foo");
    }

    private static SMB2CompoundedPacket compoundOfTwoPackets() {
        return new SMB2CompoundedPacket(Arrays.asList(new StubPacket(), new StubPacket()));
    }

    @Test
    public void shouldReturnCreditsForAChainThatWasNeverSent() throws Exception {
        Connection conn = connectWithFailingTransport();
        // Ensure enough credits for the whole chain, regardless of what negotiation granted.
        conn.sequenceWindow.creditsGranted(4);
        int availableBefore = conn.sequenceWindow.available();

        IllegalStateException thrown =
            assertThrows(IllegalStateException.class, () -> conn.sendCompounded(compoundOfTwoPackets()));
        assertEquals("Stub transport failure", thrown.getMessage());

        assertEquals(availableBefore, conn.sequenceWindow.available(),
            "the credits consumed for the unsent chain should be returned to the sequence window");

        conn.close();
    }

    @Test
    public void shouldRequestCreditsForTheWholeChainOnTheFirstMessageOnly() throws Exception {
        Connection conn = connectWithFailingTransport();
        conn.sequenceWindow.creditsGranted(4);
        int availableBefore = conn.sequenceWindow.available();

        // The send fails, but the chain is fully prepared before the transport is invoked, so the
        // credit handling can be asserted on the (unsent) packets.
        SMB2CompoundedPacket compound = compoundOfTwoPackets();
        assertThrows(IllegalStateException.class, () -> conn.sendCompounded(compound));

        SMB2Packet first = compound.getPackets().get(0);
        SMB2Packet second = compound.getPackets().get(1);
        // Each stub packet needs a single credit, so the chain consumes two.
        assertEquals(Math.max(SequenceWindow.PREFERRED_MINIMUM_CREDITS - availableBefore - 2, 2),
            first.getHeader().getCreditRequest(),
            "the first message should carry the credit request for the whole chain");
        assertEquals(0, second.getHeader().getCreditRequest(),
            "subsequent messages should not carry a credit request");
        assertNotEquals(first.getHeader().getMessageId(), second.getHeader().getMessageId(),
            "each message in the chain should get its own message id");

        conn.close();
    }
}
