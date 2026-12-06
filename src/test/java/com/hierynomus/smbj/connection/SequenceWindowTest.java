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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

public class SequenceWindowTest {

    @Test
    public void shouldReturnCreditsForRequestsThatWereNeverSent() {
        SequenceWindow window = new SequenceWindow();
        window.creditsGranted(2);
        int available = window.available();

        long[] messageIds = window.get(2);
        assertEquals(available - 2, window.available());

        window.returnCredits(2);
        assertEquals(available, window.available());

        // The returned credits can be handed out again, but the message ids are never reused.
        long[] nextMessageIds = window.get(2);
        assertEquals(available - 2, window.available());
        assertTrue(nextMessageIds[0] > messageIds[1], "message ids must not be reused, was " + nextMessageIds[0] + " and " + messageIds[1]);
    }
}
