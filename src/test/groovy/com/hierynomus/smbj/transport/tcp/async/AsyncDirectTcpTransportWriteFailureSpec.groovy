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
package com.hierynomus.smbj.transport.tcp.async

import com.hierynomus.mssmb2.SMB2Packet
import com.hierynomus.mssmb2.SMB2PacketData
import com.hierynomus.protocol.transport.PacketFactory
import com.hierynomus.protocol.transport.PacketHandlers
import com.hierynomus.protocol.transport.PacketReceiver
import com.hierynomus.protocol.transport.PacketSerializer
import com.hierynomus.protocol.transport.TransportException
import com.hierynomus.smb.SMBBuffer
import spock.lang.Specification

import java.nio.channels.AsynchronousChannelGroup
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit

/**
 * A write of the asynchronous transport that fails must not be tried again on the threads of the
 * channel group, where an exception ends the thread (and on Android, the app).
 */
class AsyncDirectTcpTransportWriteFailureSpec extends Specification {

  // More than the socket buffers of both sides take, so the write stays pending
  static final int PACKET_SIZE = 32 * 1024 * 1024

  def "a write that fails while the transport is being disconnected throws nothing on the channel group's threads"() {
    given:
    def env = new WriteFailureEnvironment()
    def transport = env.transport(0)
    transport.connect(env.address)
    def peer = env.serverSocket.accept()
    transport.write(new SMB2Packet()) // stays pending, the peer reads nothing

    when:
    // disconnect() marks the transport as disconnected before it closes the channel. Meanwhile the
    // pending write fails for another reason, here because the peer resets the connection.
    // Depending on timing, the next part of the write starts after the transport was marked as
    // disconnected, or the write fails: either way nothing may be thrown, and nothing is written
    // again.
    transport.@connected.set(false)
    peer.setSoLinger(true, 0)
    peer.close()
    env.await { transport.@writeQueue.isEmpty() }

    then:
    env.uncaught.isEmpty()
    transport.@writeQueue.isEmpty()
    !transport.@writingNow.get()

    cleanup:
    transport?.disconnect()
    env.close()
  }

  def "a write that times out is not tried again and the transport is no longer connected"() {
    given:
    def env = new WriteFailureEnvironment()
    def transport = env.transport(500)
    transport.connect(env.address)
    def peer = env.serverSocket.accept()

    when:
    transport.write(new SMB2Packet()) // times out, the peer reads nothing
    env.await { !env.reported.isEmpty() }

    then:
    env.uncaught.isEmpty()
    !transport.isConnected()
    transport.@writeQueue.isEmpty()

    when:
    transport.write(new SMB2Packet())

    then:
    thrown(TransportException)

    cleanup:
    peer?.close()
    transport?.disconnect()
    env.close()
  }

  static class WriteFailureEnvironment {
    final List<Throwable> uncaught = new CopyOnWriteArrayList<>()
    final List<Throwable> reported = new CopyOnWriteArrayList<>()
    final AsynchronousChannelGroup group
    final ServerSocket serverSocket

    WriteFailureEnvironment() {
      ThreadFactory threads = { Runnable r ->
        def t = new Thread(r, "async-transport-spec")
        t.daemon = true
        t.uncaughtExceptionHandler = { Thread th, Throwable e -> uncaught.add(e) } as Thread.UncaughtExceptionHandler
        t
      } as ThreadFactory
      group = AsynchronousChannelGroup.withThreadPool(Executors.newFixedThreadPool(2, threads))
      serverSocket = new ServerSocket()
      serverSocket.receiveBufferSize = 4096
      serverSocket.bind(new InetSocketAddress("127.0.0.1", 0))
    }

    InetSocketAddress getAddress() {
      (InetSocketAddress) serverSocket.localSocketAddress
    }

    AsyncDirectTcpTransport<SMB2PacketData, SMB2Packet> transport(int soTimeout) {
      def serializer = { SMB2Packet p -> new SMBBuffer(new byte[PACKET_SIZE]) } as PacketSerializer<SMB2Packet, SMBBuffer>
      def receiver = new PacketReceiver<SMB2PacketData>() {
        void handle(SMB2PacketData packet) {}

        void handleError(Throwable t) { reported.add(t) }
      }
      def factory = new PacketFactory<SMB2PacketData>() {
        SMB2PacketData read(byte[] data) { throw new UnsupportedOperationException() }

        boolean canHandle(byte[] data) { false }
      }
      new AsyncDirectTcpTransport<SMB2PacketData, SMB2Packet>(soTimeout, new PacketHandlers<>(serializer, receiver, factory), group)
    }

    void await(Closure<Boolean> condition) {
      long until = System.currentTimeMillis() + 10_000
      while (!condition() && System.currentTimeMillis() < until) {
        Thread.sleep(20)
      }
      Thread.sleep(300) // a write that is tried again runs right after
    }

    void close() {
      serverSocket.close()
      group.shutdownNow()
      group.awaitTermination(5, TimeUnit.SECONDS)
    }
  }
}
