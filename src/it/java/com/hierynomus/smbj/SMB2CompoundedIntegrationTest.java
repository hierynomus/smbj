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
package com.hierynomus.smbj;

import static com.hierynomus.smbj.testing.TestingUtils.DEFAULT_AUTHENTICATION_CONTEXT;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.hierynomus.msdtyp.AccessMask;
import com.hierynomus.msfscc.FileInformationClass;
import com.hierynomus.mssmb2.SMB2CompoundedPacket;
import com.hierynomus.mssmb2.SMB2CreateDisposition;
import com.hierynomus.mssmb2.SMB2Dialect;
import com.hierynomus.mssmb2.SMB2FileId;
import com.hierynomus.mssmb2.SMB2ShareAccess;
import com.hierynomus.mssmb2.messages.SMB2QueryInfoRequest;
import com.hierynomus.mssmb2.messages.SMB2QueryInfoResponse;
import com.hierynomus.protocol.commons.concurrent.AFuture;
import com.hierynomus.smbj.share.DiskShare;
import com.hierynomus.smbj.share.File;
import com.hierynomus.smbj.share.TreeConnect;
import com.hierynomus.smbj.testcontainers.SambaContainer;

@Testcontainers
public class SMB2CompoundedIntegrationTest {
    @Container
    private static final SambaContainer samba = SambaContainer.INSTANCE;

    @Test
    public void shouldSendCompoundedQueryInfoRequests() throws Exception {
        samba.withAuthenticatedClient(SmbConfig.builder().build(), DEFAULT_AUTHENTICATION_CONTEXT, session -> {
            try (DiskShare share = (DiskShare) session.connectShare("public")) {
                try (File file = share.openFile("test.txt", EnumSet.of(AccessMask.GENERIC_READ), null,
                        SMB2ShareAccess.ALL, SMB2CreateDisposition.FILE_OPEN, null)) {
                    TreeConnect treeConnect = share.getTreeConnect();
                    SMB2Dialect dialect = treeConnect.getNegotiatedProtocol().getDialect();
                    long treeId = treeConnect.getTreeId();
                    SMB2FileId fileId = file.getFileId();

                    SMB2QueryInfoRequest firstQuery = queryInfoRequest(dialect, session.getSessionId(), treeId, fileId);
                    SMB2QueryInfoRequest secondQuery = queryInfoRequest(dialect, session.getSessionId(), treeId, fileId);
                    SMB2CompoundedPacket compound = new SMB2CompoundedPacket(Arrays.asList(firstQuery, secondQuery));

                    List<AFuture<SMB2QueryInfoResponse>> futures = session.send(compound);
                    assertThat(futures).hasSize(2);
                    for (AFuture<SMB2QueryInfoResponse> future : futures) {
                        SMB2QueryInfoResponse response = future.get(30, TimeUnit.SECONDS);
                        assertThat(response).isNotNull();
                        // SMB_FILE_STANDARD_INFO is 24 bytes
                        assertThat(response.getOutputBuffer()).hasSize(24);
                    }
                }
            }
        });
    }

    private SMB2QueryInfoRequest queryInfoRequest(SMB2Dialect dialect, long sessionId, long treeId, SMB2FileId fileId) {
        return new SMB2QueryInfoRequest(dialect, sessionId, treeId, fileId,
                SMB2QueryInfoRequest.SMB2QueryInfoType.SMB2_0_INFO_FILE,
                FileInformationClass.FileStandardInformation, null, null, null);
    }
}