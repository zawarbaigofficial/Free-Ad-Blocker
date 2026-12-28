package com.baig.freeadblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPacketTest {

    @Test
    fun parseDnsQuestionExtractsDomainAndType() {
        val query = DnsPacket.buildDnsQuery("Ads.DoubleClick.NET", 0x1234)
        val (domain, qtype) = DnsPacket.parseDnsQuestion(query)!!
        assertEquals("ads.doubleclick.net", domain)
        assertEquals(1, qtype)
    }

    @Test
    fun blockedAResponseIsZeroAddress() {
        val query = DnsPacket.buildDnsQuery("ads.example.com", 0x4242)
        val response = DnsPacket.buildBlockedDnsResponse(query, 1)!!
        assertTrue(DnsPacket.isSuccessfulResponse(response, response.size, 0x4242))
        // ANCOUNT == 1 and answer RDATA == 0.0.0.0
        assertEquals(1, DnsPacket.u16(response, 6))
        val rdata = response.copyOfRange(response.size - 4, response.size)
        assertTrue(rdata.all { it == 0.toByte() })
    }

    @Test
    fun blockedOtherTypeIsNxdomain() {
        // TXT query (qtype 16) for a blocked domain -> NXDOMAIN, no answer.
        val query = rawQuery(listOf("ads", "example", "com"), qtype = 16)
        val response = DnsPacket.buildBlockedDnsResponse(query, 16)!!
        assertEquals(3, DnsPacket.u16(response, 2) and 0x000F) // RCODE NXDOMAIN
        assertEquals(0, DnsPacket.u16(response, 6)) // ANCOUNT
    }

    @Test
    fun parseIpv4UdpDnsPacketAndBuildResponse() {
        val dns = DnsPacket.buildDnsQuery("tracker.example.org", 99)
        val packet = ByteArray(20 + 8 + dns.size)
        packet[0] = 0x45
        packet[2] = (packet.size ushr 8).toByte()
        packet[3] = packet.size.toByte()
        packet[8] = 64
        packet[9] = 17
        // src 10.8.0.2, dst 10.8.0.1
        byteArrayOf(10, 8, 0, 2).copyInto(packet, 12)
        byteArrayOf(10, 8, 0, 1).copyInto(packet, 16)
        // UDP src 53000, dst 53
        packet[20] = (53000 ushr 8).toByte(); packet[21] = 53000.toByte()
        packet[22] = 0; packet[23] = 53
        val udpLen = 8 + dns.size
        packet[24] = (udpLen ushr 8).toByte(); packet[25] = udpLen.toByte()
        dns.copyInto(packet, 28)

        val parsed = DnsPacket.parse(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("tracker.example.org", parsed!!.domain)
        assertEquals(53000, parsed.sourcePort)

        val blocked = DnsPacket.buildBlockedDnsResponse(parsed.dns, parsed.qtype)!!
        val responsePacket = DnsPacket.buildResponsePacket(parsed, blocked)
        // Addresses and ports are swapped in the response.
        assertEquals(10, responsePacket[12].toInt())
        assertEquals(1, responsePacket[15].toInt())
        assertEquals(2, responsePacket[19].toInt())
        assertEquals(53, DnsPacket.u16(responsePacket, 20))
        assertEquals(53000, DnsPacket.u16(responsePacket, 22))
    }

    @Test
    fun rejectsNonDnsAndTruncatedPackets() {
        assertNull(DnsPacket.parse(ByteArray(0), 0))
        assertNull(DnsPacket.parseDnsQuestion(ByteArray(5)))
        val query = DnsPacket.buildDnsQuery("example.com", 1)
        val truncated = query.copyOf(14)
        assertNull(DnsPacket.parseDnsQuestion(truncated))
    }

    // ---- Hardening regression tests -------------------------------------

    private fun udpV4Packet(dns: ByteArray, srcPort: Int = 53000): ByteArray {
        val packet = ByteArray(20 + 8 + dns.size)
        packet[0] = 0x45
        packet[2] = (packet.size ushr 8).toByte(); packet[3] = packet.size.toByte()
        packet[8] = 64; packet[9] = 17
        byteArrayOf(10, 8, 0, 2).copyInto(packet, 12)
        byteArrayOf(10, 8, 0, 1).copyInto(packet, 16)
        packet[20] = (srcPort ushr 8).toByte(); packet[21] = srcPort.toByte()
        packet[23] = 53
        val udpLen = 8 + dns.size
        packet[24] = (udpLen ushr 8).toByte(); packet[25] = udpLen.toByte()
        dns.copyInto(packet, 28)
        return packet
    }

    private fun rawQuery(labels: List<String>, qtype: Int = 1, qclass: Int = 1): ByteArray {
        var size = 12 + 1 + 4
        for (l in labels) size += 1 + l.length
        val out = ByteArray(size)
        out[3] = 0 // flags low byte; RD set below
        out[2] = 0x01 // RD
        out[5] = 1 // QDCOUNT
        var p = 12
        for (l in labels) {
            out[p++] = l.length.toByte()
            for (c in l) out[p++] = c.code.toByte()
        }
        out[p++] = 0
        out[p++] = (qtype ushr 8).toByte(); out[p++] = qtype.toByte()
        out[p++] = (qclass ushr 8).toByte(); out[p] = qclass.toByte()
        return out
    }

    @Test
    fun parseRejectsLengthOutsideBuffer() {
        val packet = udpV4Packet(DnsPacket.buildDnsQuery("example.com", 1))
        assertNull(DnsPacket.parse(packet, packet.size + 1))
        assertNull(DnsPacket.parse(packet, -1))
        assertNull(DnsPacket.buildTcpRst(packet, packet.size + 10))
    }

    @Test
    fun parseRejectsInconsistentLengthFields() {
        val dns = DnsPacket.buildDnsQuery("example.com", 1)
        // IPv4 total length smaller than header+UDP, buffer has more.
        val shortTotal = udpV4Packet(dns)
        shortTotal[2] = 0; shortTotal[3] = 20
        assertNull(DnsPacket.parse(shortTotal, shortTotal.size))
        // UDP length larger than the IP payload.
        val bigUdp = udpV4Packet(dns)
        bigUdp[24] = 0x7F; bigUdp[25] = 0xFF.toByte()
        assertNull(DnsPacket.parse(bigUdp, bigUdp.size))
        // UDP length header-only (no DNS payload).
        val emptyUdp = udpV4Packet(dns)
        emptyUdp[24] = 0; emptyUdp[25] = 8
        assertNull(DnsPacket.parse(emptyUdp, emptyUdp.size))
        // Source port 0.
        assertNull(DnsPacket.parse(udpV4Packet(dns, srcPort = 0), 20 + 8 + dns.size))
    }

    @Test
    fun parseIpv6ExtensionHeadersAndRejectsFragments() {
        val dns = DnsPacket.buildDnsQuery("example.com", 2)
        fun v6Packet(nextHeader: Int, ext: ByteArray): ByteArray {
            val payload = ext.size + 8 + dns.size
            val packet = ByteArray(40 + payload)
            packet[0] = 0x60
            packet[4] = (payload ushr 8).toByte(); packet[5] = payload.toByte()
            packet[6] = nextHeader.toByte(); packet[7] = 64
            packet[23] = 2 // src fd00:8::2 (low byte)
            packet[39] = 1 // dst fd00:8::1
            ext.copyInto(packet, 40)
            val udp = 40 + ext.size
            packet[udp] = (53000 ushr 8).toByte(); packet[udp + 1] = 53000.toByte()
            packet[udp + 3] = 53
            val udpLen = 8 + dns.size
            packet[udp + 4] = (udpLen ushr 8).toByte(); packet[udp + 5] = udpLen.toByte()
            dns.copyInto(packet, udp + 8)
            return packet
        }
        // Destination Options (60), 8 bytes, next = UDP.
        val destOpts = ByteArray(8); destOpts[0] = 17; destOpts[1] = 0
        val withExt = v6Packet(60, destOpts)
        assertEquals("example.com", DnsPacket.parse(withExt, withExt.size)!!.domain)
        // Fragment header (44) must be dropped.
        val frag = ByteArray(8); frag[0] = 17
        val withFrag = v6Packet(44, frag)
        assertNull(DnsPacket.parse(withFrag, withFrag.size))
        // Oversized payload length.
        val plain = v6Packet(17, ByteArray(0))
        plain[4] = 0xFF.toByte(); plain[5] = 0xFF.toByte()
        assertNull(DnsPacket.parse(plain, plain.size))
        // Zero payload length (jumbogram) rejected.
        val zero = v6Packet(17, ByteArray(0))
        zero[4] = 0; zero[5] = 0
        assertNull(DnsPacket.parse(zero, zero.size))
    }

    @Test
    fun parseDnsQuestionRejectsBadHeaderAndLabels() {
        val base = DnsPacket.buildDnsQuery("example.com", 3)
        val qd2 = base.copyOf(); qd2[5] = 2
        assertNull(DnsPacket.parseDnsQuestion(qd2))
        val opcode = base.copyOf(); opcode[2] = 0x09 // opcode 1 + RD
        assertNull(DnsPacket.parseDnsQuestion(opcode))
        val tc = base.copyOf(); tc[2] = 0x03 // TC + RD
        assertNull(DnsPacket.parseDnsQuestion(tc))
        val ancount = base.copyOf(); ancount[7] = 1
        assertNull(DnsPacket.parseDnsQuestion(ancount))
        // Tab / dot / DEL inside a label: TSV injection + presentation
        // ambiguity must be rejected, not passed to the blocklist/log.
        for (bad in listOf(0x09, 0x0A, 0x2E, 0x7F, 0x20)) {
            val q = DnsPacket.buildDnsQuery("axb.example.com", 3)
            q[14] = bad.toByte()
            assertNull("label byte $bad", DnsPacket.parseDnsQuestion(q))
        }
        // Underscore service labels and punycode still parse.
        assertEquals(
            "_dmarc.example.com",
            DnsPacket.parseDnsQuestion(
                DnsPacket.buildDnsQuery("_dmarc.example.com", 3),
            )!!.first,
        )
        // Presentation length > 253 rejected (4 x 63-char labels + dots).
        val long = rawQuery(List(4) { "a".repeat(63) })
        assertNull(DnsPacket.parseDnsQuestion(long))
        // Compression pointer in the question.
        val pointer = byteArrayOf(
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            0xC0.toByte(), 0x0C, 0, 1, 0, 1,
        )
        assertNull(DnsPacket.parseDnsQuestion(pointer))
    }

    @Test
    fun buildDnsQueryValidatesDomain() {
        for (bad in listOf("", "a..b", "a".repeat(64), "exämple.com", "a b.com")) {
            try {
                DnsPacket.buildDnsQuery(bad, 1)
                org.junit.Assert.fail("expected IllegalArgumentException for '$bad'")
            } catch (expected: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun blockedResponseValidatesQtypeAndQclass() {
        val query = DnsPacket.buildDnsQuery("ads.example.com", 9)
        assertNull(DnsPacket.buildBlockedDnsResponse(query, 28)) // qtype mismatch
        val chaos = rawQuery(listOf("version", "bind"), qtype = 16, qclass = 3)
        val resp = DnsPacket.buildBlockedDnsResponse(chaos, 16)!!
        assertEquals(3, DnsPacket.u16(resp, 2) and 0x000F) // NXDOMAIN, no IN answer
        assertEquals(0, DnsPacket.u16(resp, 6))
    }

    @Test
    fun responseMatchesRequiresSameQuestion() {
        val query = DnsPacket.buildDnsQuery("example.com", 0x1111)
        val good = DnsPacket.buildBlockedDnsResponse(query, 1)!!
        assertTrue(DnsPacket.responseMatches(query, good))
        // Same ID, different QNAME (same length): spoof must fail.
        val other = DnsPacket.buildBlockedDnsResponse(
            DnsPacket.buildDnsQuery("examplf.com", 0x1111), 1,
        )!!
        assertTrue(!DnsPacket.responseMatches(query, other))
        // Different QTYPE.
        val qEnd = 12 + 13 + 4 // "example.com" wire = 13 bytes
        val wrongQtype = good.copyOf(); wrongQtype[qEnd - 3] = 28
        assertTrue(!DnsPacket.responseMatches(query, wrongQtype))
        // Case-flipped QNAME still matches (DNS is case-insensitive).
        val flipped = good.copyOf(); flipped[13] = 'E'.code.toByte()
        assertTrue(DnsPacket.responseMatches(query, flipped))
        // QDCOUNT 0 response does not match.
        val noQuestion = good.copyOf(); noQuestion[5] = 0
        assertTrue(!DnsPacket.responseMatches(query, noQuestion))
    }

    @Test
    fun cnameTargetsExtractsAndSurvivesPointerLoops() {
        fun cnameResponse(rdata: ByteArray): ByteArray {
            val question = rawQuery(listOf("a", "example"))
            val header = question.copyOf(12)
            header[2] = 0x81.toByte(); header[3] = 0x80.toByte()
            header[7] = 1 // ANCOUNT
            val body = question.copyOfRange(12, question.size)
            val answer = ByteArray(2 + 2 + 2 + 4 + 2 + rdata.size)
            answer[0] = 0xC0.toByte(); answer[1] = 0x0C
            answer[3] = 5 // CNAME
            answer[5] = 1 // IN
            answer[9] = 60 // TTL low byte
            answer[10] = (rdata.size ushr 8).toByte(); answer[11] = rdata.size.toByte()
            rdata.copyInto(answer, 12)
            return header + body + answer
        }
        val target = rawQuery(listOf("tracker", "example", "net"))
            .copyOfRange(12, 12 + 22) // QNAME wire bytes only
        assertEquals(
            listOf("tracker.example.net"),
            DnsPacket.cnameTargets(cnameResponse(target)),
        )
        // RDATA is a compression pointer to itself: must terminate empty.
        val questionLen = rawQuery(listOf("a", "example")).size
        val rdataPos = questionLen + 12
        val loop = byteArrayOf(
            (0xC0 or (rdataPos ushr 8)).toByte(), rdataPos.toByte(),
        )
        assertTrue(DnsPacket.cnameTargets(cnameResponse(loop)).isEmpty())
        // A query (QR=0) has no CNAME targets.
        assertTrue(
            DnsPacket.cnameTargets(DnsPacket.buildDnsQuery("a.example", 1)).isEmpty(),
        )
    }

    private fun tcpV4Packet(
        flags: Int,
        ihlWords: Int = 5,
        seq: Long = 1000,
        ack: Long = 0,
        dataOffsetWords: Int = 5,
    ): ByteArray {
        val ipLen = ihlWords * 4
        val packet = ByteArray(ipLen + 20)
        packet[0] = (0x40 or ihlWords).toByte()
        packet[2] = (packet.size ushr 8).toByte(); packet[3] = packet.size.toByte()
        packet[8] = 64; packet[9] = 6
        byteArrayOf(10, 8, 0, 2).copyInto(packet, 12)
        byteArrayOf(10, 8, 0, 1).copyInto(packet, 16)
        val t = ipLen
        packet[t] = (53000 ushr 8).toByte(); packet[t + 1] = 53000.toByte()
        packet[t + 3] = 53
        for (i in 0 until 4) {
            packet[t + 4 + i] = (seq ushr (24 - 8 * i)).toByte()
            packet[t + 8 + i] = (ack ushr (24 - 8 * i)).toByte()
        }
        packet[t + 12] = (dataOffsetWords shl 4).toByte()
        packet[t + 13] = flags.toByte()
        return packet
    }

    @Test
    fun tcpRstSynAckAndMalformedCases() {
        // SYN -> RST+ACK, SEQ=0, ACK=seq+1.
        val syn = tcpV4Packet(flags = 0x02, seq = 1000)
        val rst = DnsPacket.buildTcpRst(syn, syn.size)!!
        assertEquals(40, rst.size)
        assertEquals(0x14, rst[33].toInt() and 0xFF)
        assertEquals(0, DnsPacket.u16(rst, 24)) // SEQ high bytes
        assertEquals(1001, DnsPacket.u16(rst, 30)) // ACK low bytes
        // IP options (IHL=6): RST still uses a plain 20-byte IP header
        // with the TCP header immediately after it.
        val synOpts = tcpV4Packet(flags = 0x02, ihlWords = 6, seq = 7)
        val rstOpts = DnsPacket.buildTcpRst(synOpts, synOpts.size)!!
        assertEquals(40, rstOpts.size)
        assertEquals(0x45, rstOpts[0].toInt() and 0xFF)
        assertEquals(53, DnsPacket.u16(rstOpts, 20))
        // ACK-bearing segment -> RST with SEQ=their ACK, no ACK flag.
        val ackSeg = tcpV4Packet(flags = 0x10, seq = 5, ack = 12345)
        val rstAck = DnsPacket.buildTcpRst(ackSeg, ackSeg.size)!!
        assertEquals(0x04, rstAck[33].toInt() and 0xFF)
        assertEquals(12345, DnsPacket.u16(rstAck, 26))
        // Never answer an RST with an RST.
        val rstIn = tcpV4Packet(flags = 0x04)
        assertNull(DnsPacket.buildTcpRst(rstIn, rstIn.size))
        // Fragmented TCP: payload is not a TCP header.
        val frag = tcpV4Packet(flags = 0x02)
        frag[6] = 0x20 // MF
        assertNull(DnsPacket.buildTcpRst(frag, frag.size))
        // Bogus TCP data offset.
        val badOffset = tcpV4Packet(flags = 0x02, dataOffsetWords = 0)
        assertNull(DnsPacket.buildTcpRst(badOffset, badOffset.size))
    }

    @Test
    fun oversizedResponseIsTruncatedWithTcBit() {
        val dns = DnsPacket.buildDnsQuery("example.com", 5)
        val parsed = DnsPacket.parse(udpV4Packet(dns), 20 + 8 + dns.size)!!
        val huge = ByteArray(70000)
        huge[0] = 0; huge[1] = 5; huge[2] = 0x81.toByte()
        val packet = DnsPacket.buildResponsePacket(parsed, huge)
        assertEquals(65535, packet.size)
        assertEquals(65535, DnsPacket.u16(packet, 2)) // IP total length
        assertTrue(packet[28 + 2].toInt() and 0x02 != 0) // DNS TC bit
    }

    @Test
    fun ipLiteralValidationRejectsHostnames() {
        assertTrue(DnsPacket.isIpLiteral("1.1.1.1"))
        assertTrue(DnsPacket.isIpLiteral("2606:4700:4700::1111"))
        assertTrue(DnsPacket.isIpLiteral("fe80::1%wlan0"))
        assertTrue(!DnsPacket.isIpLiteral("example.com"))
        assertTrue(!DnsPacket.isIpLiteral("999.1.1.1"))
        assertTrue(!DnsPacket.isIpLiteral("01.1.1.1"))
        assertTrue(!DnsPacket.isIpLiteral("1.1.1"))
        assertTrue(!DnsPacket.isIpLiteral("1.1.1.1:53"))
        assertNull(DnsPacket.addressBytes("example.com"))
        assertNotNull(DnsPacket.addressBytes("9.9.9.9"))
    }

    @Test
    fun successfulResponseBoundsChecked() {
        val query = DnsPacket.buildDnsQuery("example.com", 42)
        val resp = DnsPacket.buildBlockedDnsResponse(query, 1)!!
        assertTrue(DnsPacket.isSuccessfulResponse(resp, resp.size, 42))
        assertTrue(!DnsPacket.isSuccessfulResponse(resp, resp.size + 100, 42))
        assertTrue(!DnsPacket.isSuccessfulResponse(resp, 5, 42))
    }
}
