package com.baig.freeadblocker

import java.net.InetAddress

/**
 * Minimal, allocation-conscious IPv4/IPv6 + UDP + DNS packet handling for
 * the local VpnService DNS sinkhole. Only UDP packets to port 53 are
 * expected here, because the TUN interface routes only the virtual DNS
 * server addresses (10.8.0.1/32 and fd00:8::1/128) into the VPN.
 *
 * Hardening notes:
 * - Length fields (IP total/payload length, UDP length) must agree with
 *   the actual buffer; malformed packets are dropped, never "repaired"
 *   by falling back to the buffer length (that would let padding bytes
 *   be interpreted as DNS payload).
 * - Incoming IP/UDP checksums are deliberately NOT verified: packets
 *   arrive from the local TUN, where checksum offload can legitimately
 *   leave them zero/partial, and the kernel generated them locally.
 * - QNAME labels are restricted to [A-Za-z0-9_-] (punycode `xn--…` and
 *   service labels like `_dmarc` included). Bytes such as '.', tab or
 *   newline inside a label would otherwise make the presentation-format
 *   domain ambiguous for the blocklist engine and would inject columns /
 *   fake lines into the TSV query log.
 * - NAT64/DNS64: this layer is address-family agnostic, but it does not
 *   synthesise or translate addresses. On an IPv6-only NAT64 network the
 *   IPv4 provider upstreams may be unreachable; see the limitation note
 *   in BlockerVpnService / UpstreamResolver.
 */
object DnsPacket {

    class Parsed(
        val ipVersion: Int,
        val sourceAddress: ByteArray,
        val destAddress: ByteArray,
        val sourcePort: Int,
        val destPort: Int,
        /** Raw DNS message (UDP payload). */
        val dns: ByteArray,
        val domain: String,
        val qtype: Int,
        val qclass: Int = 1,
    )

    /** Parse an IP packet; returns null for anything that is not a DNS query over UDP. */
    fun parse(packet: ByteArray, length: Int): Parsed? {
        if (length < 1 || length > packet.size) return null
        return when ((packet[0].toInt() ushr 4) and 0xF) {
            4 -> parseV4(packet, length)
            6 -> parseV6(packet, length)
            else -> null
        }
    }

    private fun parseV4(packet: ByteArray, length: Int): Parsed? {
        if (length < 20) return null
        val ihl = (packet[0].toInt() and 0xF) * 4
        if (ihl < 20 || length < ihl + 8) return null
        if (packet[9].toInt() != 17) return null // UDP only
        // Fragmented packets (MF set or offset != 0) are dropped: DNS
        // queries that fragment are vanishingly rare and reassembling
        // them is out of scope; the resolver will retry.
        val fragField = u16(packet, 6)
        if ((fragField and 0x2000) != 0 || (fragField and 0x1FFF) != 0) return null
        val totalLength = u16(packet, 2)
        // Total length must cover header + UDP header and fit the buffer.
        // (0 would mean TSO-style "fill in later", which a TUN read of a
        // locally generated DNS query does not produce.)
        if (totalLength < ihl + 8 || totalLength > length) return null
        val udp = parseUdp(packet, ihl, totalLength) ?: return null
        val question = parseDnsQuestionFull(udp.payload) ?: return null
        return Parsed(
            ipVersion = 4,
            sourceAddress = packet.copyOfRange(12, 16),
            destAddress = packet.copyOfRange(16, 20),
            sourcePort = udp.sourcePort,
            destPort = udp.destPort,
            dns = udp.payload,
            domain = question.first,
            qtype = question.second,
            qclass = question.third,
        )
    }

    private fun parseV6(packet: ByteArray, length: Int): Parsed? {
        if (length < 40 + 8) return null
        val payloadLength = u16(packet, 4)
        // payloadLength == 0 means a jumbogram (RFC 2675); never valid
        // for a DNS query and not handled here.
        if (payloadLength < 8 || 40 + payloadLength > length) return null
        val ipLen = 40 + payloadLength
        val udpOffset = v6UpperLayerOffset(packet, ipLen, expectedProto = 17)
            ?: return null
        val udp = parseUdp(packet, udpOffset, ipLen) ?: return null
        val question = parseDnsQuestionFull(udp.payload) ?: return null
        return Parsed(
            ipVersion = 6,
            sourceAddress = packet.copyOfRange(8, 24),
            destAddress = packet.copyOfRange(24, 40),
            sourcePort = udp.sourcePort,
            destPort = udp.destPort,
            dns = udp.payload,
            domain = question.first,
            qtype = question.second,
            qclass = question.third,
        )
    }

    /**
     * Walk IPv6 extension headers (Hop-by-Hop 0, Routing 43, Destination
     * Options 60, AH 51) to the upper-layer header. Fragment headers (44)
     * and anything unknown are rejected: fragmented DNS is dropped just
     * like IPv4 fragments. Returns the upper-layer offset, or null.
     */
    private fun v6UpperLayerOffset(packet: ByteArray, ipLen: Int, expectedProto: Int): Int? {
        var nextHeader = packet[6].toInt() and 0xFF
        var offset = 40
        var hops = 0
        while (nextHeader != expectedProto) {
            if (++hops > 8) return null
            val headerLen = when (nextHeader) {
                0, 43, 60 -> {
                    if (offset + 2 > ipLen) return null
                    ((packet[offset + 1].toInt() and 0xFF) + 1) * 8
                }
                51 -> { // AH: length in 4-byte units minus 2
                    if (offset + 2 > ipLen) return null
                    ((packet[offset + 1].toInt() and 0xFF) + 2) * 4
                }
                else -> return null // fragment (44), ESP, ICMPv6, unknown…
            }
            if (headerLen < 8 || offset + headerLen > ipLen) return null
            nextHeader = packet[offset].toInt() and 0xFF
            offset += headerLen
        }
        return offset
    }

    private class Udp(val sourcePort: Int, val destPort: Int, val payload: ByteArray)

    private fun parseUdp(packet: ByteArray, offset: Int, ipLen: Int): Udp? {
        if (ipLen < offset + 8) return null
        val sourcePort = u16(packet, offset)
        val destPort = u16(packet, offset + 2)
        if (destPort != 53 || sourcePort == 0) return null
        val udpLength = u16(packet, offset + 4)
        // UDP length must exactly bound the payload inside the IP packet;
        // a larger value means truncation, a smaller one is malformed.
        if (udpLength < 8 + 12 || offset + udpLength > ipLen) return null
        return Udp(
            sourcePort, destPort,
            packet.copyOfRange(offset + 8, offset + udpLength),
        )
    }

    private fun isLabelByte(b: Int): Boolean =
        b in 'a'.code..'z'.code || b in 'A'.code..'Z'.code ||
            b in '0'.code..'9'.code || b == '-'.code || b == '_'.code

    /**
     * Extract (domain, qtype) from a DNS query. Returns null for
     * responses, non-standard opcodes, truncated messages, QDCOUNT != 1,
     * compression pointers in the question (illegal there), or labels
     * containing bytes outside [A-Za-z0-9_-].
     */
    fun parseDnsQuestion(dns: ByteArray): Pair<String, Int>? =
        parseDnsQuestionFull(dns)?.let { it.first to it.second }

    /** (domain, qtype, qclass); see [parseDnsQuestion]. */
    private fun parseDnsQuestionFull(dns: ByteArray): Triple<String, Int, Int>? {
        if (dns.size < 12) return null
        val flags = u16(dns, 2)
        if ((flags and 0x8000) != 0) return null // QR=1: this is a response
        if ((flags and 0x7800) != 0) return null // opcode != QUERY
        if ((flags and 0x0200) != 0) return null // TC set on a query: truncated
        if (u16(dns, 4) != 1) return null // QDCOUNT must be exactly 1
        if (u16(dns, 6) != 0 || u16(dns, 8) != 0) return null // no answers/authorities in a query
        var pos = 12
        val labels = StringBuilder()
        while (true) {
            if (pos >= dns.size) return null
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if (len and 0xC0 != 0) return null // compression pointer / oversized label
            if (pos + 1 + len > dns.size) return null
            if (labels.length + len + 1 > 253) return null // presentation-format cap
            if (labels.isNotEmpty()) labels.append('.')
            for (i in 0 until len) {
                val b = dns[pos + 1 + i].toInt() and 0xFF
                if (!isLabelByte(b)) return null
                labels.append(b.toChar())
            }
            pos += 1 + len
        }
        if (pos + 4 > dns.size) return null
        val qtype = u16(dns, pos)
        val qclass = u16(dns, pos + 2)
        val domain = labels.toString().lowercase()
        if (domain.isEmpty()) return null
        return Triple(domain, qtype, qclass)
    }

    /** Offset just past the single question section, or null if malformed. */
    private fun questionEnd(dns: ByteArray): Int? {
        if (dns.size < 12 || u16(dns, 4) != 1) return null
        var pos = 12
        while (true) {
            if (pos >= dns.size) return null
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if (len and 0xC0 != 0) return null
            if (pos + 1 + len > dns.size) return null
            pos += 1 + len
            if (pos > 12 + 255) return null // wire-format QNAME cap
        }
        return if (pos + 4 <= dns.size) pos + 4 else null
    }

    /**
     * Build the sinkhole DNS response for a blocked query:
     * A -> 0.0.0.0, AAAA -> ::, anything else -> NXDOMAIN. Returning a
     * null address (rather than NXDOMAIN for A/AAAA) makes apps fail
     * fast without retry storms. [qtype] must match the question's
     * actual QTYPE, and address answers are only given for class IN.
     */
    fun buildBlockedDnsResponse(query: ByteArray, qtype: Int): ByteArray? {
        val question = parseDnsQuestionFull(query) ?: return null
        if (question.second != qtype) return null
        val questionEnd = questionEnd(query) ?: return null

        val answerData: ByteArray? = when {
            question.third != 1 -> null // non-IN class: NXDOMAIN, no IN answer
            qtype == 1 -> byteArrayOf(0, 0, 0, 0) // A -> 0.0.0.0
            qtype == 28 -> ByteArray(16) // AAAA -> ::
            else -> null // NXDOMAIN
        }
        val answerLen = if (answerData != null) 2 + 2 + 2 + 4 + 2 + answerData.size else 0
        val out = ByteArray(questionEnd + answerLen)
        System.arraycopy(query, 0, out, 0, questionEnd)
        // Flags: QR=1, copy RD + CD, RA=1, RCODE = 0 or 3 (NXDOMAIN).
        val copied = u16(query, 2) and 0x0110
        val rcode = if (answerData != null) 0 else 3
        put16(out, 2, 0x8000 or copied or 0x0080 or rcode)
        put16(out, 4, 1) // QDCOUNT
        put16(out, 6, if (answerData != null) 1 else 0) // ANCOUNT
        put16(out, 8, 0) // NSCOUNT
        put16(out, 10, 0) // ARCOUNT (drops any EDNS OPT from the query)
        if (answerData != null) {
            var p = questionEnd
            out[p++] = 0xC0.toByte(); out[p++] = 0x0C // name pointer to question
            put16(out, p, qtype); p += 2
            put16(out, p, 1); p += 2 // CLASS IN
            put32(out, p, 60); p += 4 // TTL 60s
            put16(out, p, answerData.size); p += 2
            System.arraycopy(answerData, 0, out, p, answerData.size)
        }
        return out
    }

    /**
     * Wrap a DNS response message in an IP/UDP packet back to the querier.
     * Oversized messages are truncated to the largest payload the 16-bit
     * length fields can describe and marked TC, rather than emitting a
     * packet with wrapped length fields. (Upstream/DoH caps should make
     * this unreachable in practice.)
     */
    fun buildResponsePacket(request: Parsed, dnsResponse: ByteArray): ByteArray {
        val maxDns = if (request.ipVersion == 4) 65535 - 28 else 65535 - 48
        val dns = if (dnsResponse.size > maxDns) {
            dnsResponse.copyOf(maxDns).also {
                if (it.size >= 4) it[2] = (it[2].toInt() or 0x02).toByte() // TC
            }
        } else {
            dnsResponse
        }
        return if (request.ipVersion == 4) {
            buildV4(request, dns)
        } else {
            buildV6(request, dns)
        }
    }

    private fun buildV4(request: Parsed, dns: ByteArray): ByteArray {
        require(request.sourceAddress.size == 4 && request.destAddress.size == 4) {
            "IPv4 Parsed must carry 4-byte addresses"
        }
        val udpLength = 8 + dns.size
        val totalLength = 20 + udpLength
        val out = ByteArray(totalLength)
        out[0] = 0x45 // IPv4, IHL 5
        put16(out, 2, totalLength)
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        System.arraycopy(request.destAddress, 0, out, 12, 4)
        System.arraycopy(request.sourceAddress, 0, out, 16, 4)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, request.destPort)
        put16(out, 22, request.sourcePort)
        put16(out, 24, udpLength)
        System.arraycopy(dns, 0, out, 28, dns.size)
        put16(out, 26, udpChecksumV4(out, udpLength))
        return out
    }

    private fun buildV6(request: Parsed, dns: ByteArray): ByteArray {
        require(request.sourceAddress.size == 16 && request.destAddress.size == 16) {
            "IPv6 Parsed must carry 16-byte addresses"
        }
        val udpLength = 8 + dns.size
        val out = ByteArray(40 + udpLength)
        out[0] = 0x60 // IPv6
        put16(out, 4, udpLength)
        out[6] = 17 // UDP
        out[7] = 64 // hop limit
        System.arraycopy(request.destAddress, 0, out, 8, 16)
        System.arraycopy(request.sourceAddress, 0, out, 24, 16)
        put16(out, 40, request.destPort)
        put16(out, 42, request.sourcePort)
        put16(out, 44, udpLength)
        System.arraycopy(dns, 0, out, 48, dns.size)
        // UDP checksum is mandatory for IPv6.
        put16(out, 46, udpChecksumV6(out, udpLength))
        return out
    }

    private fun udpChecksumV4(packet: ByteArray, udpLength: Int): Int {
        var sum = 0L
        sum += u16(packet, 12).toLong() + u16(packet, 14) // src addr
        sum += u16(packet, 16).toLong() + u16(packet, 18) // dst addr
        sum += 17L + udpLength // protocol + UDP length
        sum += sumWords(packet, 20, udpLength)
        val c = fold(sum)
        return if (c == 0) 0xFFFF else c
    }

    private fun udpChecksumV6(packet: ByteArray, udpLength: Int): Int {
        var sum = 0L
        sum += sumWords(packet, 8, 16) // src addr
        sum += sumWords(packet, 24, 16) // dst addr
        sum += udpLength.toLong() + 17L // length + next header
        sum += sumWords(packet, 40, udpLength)
        val c = fold(sum)
        return if (c == 0) 0xFFFF else c
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int =
        fold(sumWords(data, offset, length))

    private fun sumWords(data: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += u16(data, i).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        return sum
    }

    private fun fold(sumIn: Long): Int {
        var sum = sumIn
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    /**
     * Build a plain A-record DNS query (used by the DNS tester).
     * @throws IllegalArgumentException for empty/oversized/non-LDH domains
     * (previously these silently produced malformed wire format).
     */
    fun buildDnsQuery(domain: String, id: Int): ByteArray {
        val labels = domain.trim().trimEnd('.').split('.')
        require(labels.isNotEmpty() && labels.all { it.isNotEmpty() }) {
            "domain must not be empty or contain empty labels"
        }
        require(domain.trim().trimEnd('.').length <= 253) { "domain too long" }
        for (label in labels) {
            require(label.length <= 63) { "label too long: $label" }
            require(label.all { isLabelByte(it.code) }) {
                "label contains characters outside [A-Za-z0-9_-]: $label"
            }
        }
        var size = 12 + 1 + 4
        for (l in labels) size += 1 + l.length
        val out = ByteArray(size)
        put16(out, 0, id and 0xFFFF)
        put16(out, 2, 0x0100) // RD
        put16(out, 4, 1)
        var p = 12
        for (l in labels) {
            out[p++] = l.length.toByte()
            for (c in l) out[p++] = c.code.toByte()
        }
        out[p++] = 0
        put16(out, p, 1); p += 2 // A
        put16(out, p, 1) // IN
        return out
    }

    /** True if [dns] is a response to query [id] with RCODE 0. */
    fun isSuccessfulResponse(dns: ByteArray, length: Int, id: Int): Boolean {
        if (length < 12 || length > dns.size) return false
        if (u16(dns, 0) != (id and 0xFFFF)) return false
        val flags = u16(dns, 2)
        return (flags and 0x8000) != 0 && (flags and 0x7800) == 0 &&
            (flags and 0x000F) == 0 && u16(dns, 4) == 1
    }

    /**
     * True only for dotted-quad IPv4 / colon IPv6 literals. Hostnames are
     * rejected so callers never trigger a (blocking, unfiltered) DNS
     * lookup via InetAddress.getByName on user-supplied "IP" fields.
     * A trailing %scope on an IPv6 literal is accepted.
     */
    fun isIpLiteral(value: String): Boolean {
        val v = value.trim()
        if (v.isEmpty() || v.length > 45) return false
        if (v.contains(':')) {
            val addr = v.substringBefore('%')
            if (addr.any { it !in "0123456789abcdefABCDEF:." }) return false
            return try {
                InetAddress.getByName(addr).address.size == 16
            } catch (e: Exception) {
                false
            }
        }
        val parts = v.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } &&
                (part.length == 1 || part[0] != '0') && // no octal-looking forms
                part.toInt() <= 255
        }
    }

    /** Address bytes for an IP literal; null for hostnames/invalid input. */
    fun addressBytes(ip: String): ByteArray? {
        if (!isIpLiteral(ip)) return null
        return try {
            InetAddress.getByName(ip.trim().substringBefore('%')).address
        } catch (e: Exception) {
            null
        }
    }

    fun u16(data: ByteArray, offset: Int): Int {
        require(offset >= 0 && offset + 2 <= data.size) { "u16 offset out of bounds" }
        return ((data[offset].toInt() and 0xFF) shl 8) or
            (data[offset + 1].toInt() and 0xFF)
    }

    private fun put16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun put32(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 24).toByte()
        data[offset + 1] = (value ushr 16).toByte()
        data[offset + 2] = (value ushr 8).toByte()
        data[offset + 3] = value.toByte()
    }

    /**
     * True if [response] answers [query]: same ID, QR set, standard
     * opcode, exactly one question, and the question (QNAME compared
     * case-insensitively, QTYPE, QCLASS) echoed unchanged. ID+QR alone
     * is not enough: an off-path spoofer who guesses the 16-bit ID must
     * also guess the exact question.
     */
    fun responseMatches(query: ByteArray, response: ByteArray): Boolean {
        if (query.size < 12 || response.size < 12) return false
        if (u16(query, 0) != u16(response, 0)) return false
        val flags = u16(response, 2)
        if ((flags and 0x8000) == 0) return false // QR
        if ((flags and 0x7800) != 0) return false // opcode
        val qEnd = questionEnd(query) ?: return false
        val rEnd = questionEnd(response) ?: return false
        if (qEnd != rEnd) return false
        // QNAME: ASCII case-insensitive; QTYPE/QCLASS: exact.
        for (i in 12 until qEnd - 4) {
            val a = query[i].toInt() and 0xFF
            val b = response[i].toInt() and 0xFF
            if (lowerAscii(a) != lowerAscii(b)) return false
        }
        for (i in qEnd - 4 until qEnd) {
            if (query[i] != response[i]) return false
        }
        return true
    }

    private fun lowerAscii(b: Int): Int =
        if (b in 'A'.code..'Z'.code) b + 32 else b

    /**
     * All CNAME targets in a DNS response's answer section. Used to
     * catch CNAME cloaking: a first-party name aliasing to a blocked
     * tracker domain.
     */
    fun cnameTargets(dns: ByteArray): List<String> {
        if (dns.size < 12) return emptyList()
        if ((u16(dns, 2) and 0x8000) == 0) return emptyList() // not a response
        val qd = u16(dns, 4)
        val an = u16(dns, 6)
        if (qd > 4) return emptyList()
        var pos = 12
        repeat(qd) {
            pos = skipName(dns, pos) ?: return emptyList()
            pos += 4
            if (pos > dns.size) return emptyList()
        }
        val targets = mutableListOf<String>()
        repeat(an) {
            pos = skipName(dns, pos) ?: return targets
            if (pos + 10 > dns.size) return targets
            val type = u16(dns, pos)
            val rdLength = u16(dns, pos + 8)
            val rdata = pos + 10
            if (rdata + rdLength > dns.size) return targets
            if (type == 5) { // CNAME
                readName(dns, rdata)?.let { targets.add(it) }
            }
            pos = rdata + rdLength
        }
        return targets
    }

    private fun skipName(dns: ByteArray, start: Int): Int? {
        var pos = start
        while (true) {
            if (pos >= dns.size) return null
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if (len and 0xC0 == 0xC0) {
                return if (pos + 2 <= dns.size) pos + 2 else null
            }
            if (len and 0xC0 != 0) return null
            if (pos + 1 + len > dns.size) return null
            pos += 1 + len
        }
    }

    private fun readName(dns: ByteArray, start: Int): String? {
        val labels = StringBuilder()
        var pos = start
        var jumps = 0
        while (true) {
            if (pos >= dns.size) return null
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 == 0xC0) {
                if (pos + 2 > dns.size || ++jumps > 10) return null
                pos = ((len and 0x3F) shl 8) or (dns[pos + 1].toInt() and 0xFF)
                continue
            }
            if (len and 0xC0 != 0 || pos + 1 + len > dns.size) return null
            if (labels.length + len + 1 > 253) return null
            if (labels.isNotEmpty()) labels.append('.')
            for (i in 0 until len) {
                val b = dns[pos + 1 + i].toInt() and 0xFF
                if (!isLabelByte(b)) return null
                labels.append(b.toChar())
            }
            pos += 1 + len
        }
        return labels.toString().lowercase().takeIf { it.isNotEmpty() }
    }

    /**
     * Build a TCP RST for a TCP packet to port 53. The TUN routes by IP,
     * so TCP DNS (TC-bit fallback) enters the tunnel; answering RST
     * makes clients fail fast instead of hanging on a dropped packet.
     * Returns null for non-TCP, non-DNS, fragmented, malformed, or
     * already-RST packets (never answer an RST with an RST).
     */
    fun buildTcpRst(packet: ByteArray, length: Int): ByteArray? {
        if (length < 1 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0xF
        val ipHeaderLen: Int
        val segmentEnd: Int
        val srcAddr: ByteArray
        val dstAddr: ByteArray
        when (version) {
            4 -> {
                if (length < 20 || packet[9].toInt() != 6) return null
                ipHeaderLen = (packet[0].toInt() and 0xF) * 4
                if (ipHeaderLen < 20) return null
                val fragField = u16(packet, 6)
                if ((fragField and 0x2000) != 0 || (fragField and 0x1FFF) != 0) {
                    return null // fragment payload is not a TCP header
                }
                val totalLength = u16(packet, 2)
                if (totalLength < ipHeaderLen + 20 || totalLength > length) return null
                segmentEnd = totalLength
                srcAddr = packet.copyOfRange(12, 16)
                dstAddr = packet.copyOfRange(16, 20)
            }
            6 -> {
                if (length < 40) return null
                val payloadLength = u16(packet, 4)
                if (payloadLength < 20 || 40 + payloadLength > length) return null
                segmentEnd = 40 + payloadLength
                ipHeaderLen = v6UpperLayerOffset(packet, segmentEnd, expectedProto = 6)
                    ?: return null
                srcAddr = packet.copyOfRange(8, 24)
                dstAddr = packet.copyOfRange(24, 40)
            }
            else -> return null
        }
        if (segmentEnd < ipHeaderLen + 20) return null
        val tcp = ipHeaderLen
        val srcPort = u16(packet, tcp)
        val dstPort = u16(packet, tcp + 2)
        if (dstPort != 53 || srcPort == 0) return null
        val seq = u32(packet, tcp + 4)
        val ack = u32(packet, tcp + 8)
        val flags = packet[tcp + 13].toInt() and 0xFF
        if (flags and 0x04 != 0) return null // already RST
        val tcpHeaderLen = ((packet[tcp + 12].toInt() ushr 4) and 0xF) * 4
        if (tcpHeaderLen < 20 || tcp + tcpHeaderLen > segmentEnd) return null
        val payloadLen = segmentEnd - tcp - tcpHeaderLen
        // RFC 793 RST generation: if the incoming segment has ACK, the
        // RST sequence number is that ACK; otherwise SEQ=0 and ACK
        // acknowledges everything received (SYN/FIN count as 1).
        val seqOut: Long
        val ackOut: Long
        if (flags and 0x10 != 0) {
            seqOut = ack
            ackOut = 0
        } else {
            seqOut = 0
            var a = seq + payloadLen
            if (flags and 0x02 != 0) a += 1 // SYN
            if (flags and 0x01 != 0) a += 1 // FIN
            ackOut = a
        }

        // Fixed-size IP header (no options copied): the TCP header must
        // sit immediately after it, regardless of the incoming IHL /
        // extension headers.
        val outIpLen = if (version == 4) 20 else 40
        val out = ByteArray(outIpLen + 20)
        if (version == 4) {
            out[0] = 0x45
            put16(out, 2, out.size)
            out[8] = 64
            out[9] = 6
            System.arraycopy(dstAddr, 0, out, 12, 4)
            System.arraycopy(srcAddr, 0, out, 16, 4)
            put16(out, 10, checksum(out, 0, 20))
        } else {
            out[0] = 0x60
            put16(out, 4, 20)
            out[6] = 6
            out[7] = 64
            System.arraycopy(dstAddr, 0, out, 8, 16)
            System.arraycopy(srcAddr, 0, out, 24, 16)
        }
        val t = outIpLen
        put16(out, t, dstPort)
        put16(out, t + 2, srcPort)
        put32(out, t + 4, seqOut.toInt())
        put32(out, t + 8, ackOut.toInt())
        out[t + 12] = 0x50 // data offset 5
        out[t + 13] = if (flags and 0x10 != 0) 0x04 else 0x14 // RST (+ACK if ackOut set)
        // TCP checksum over pseudo-header + segment.
        var sum = 0L
        if (version == 4) {
            sum += u16(out, 12).toLong() + u16(out, 14)
            sum += u16(out, 16).toLong() + u16(out, 18)
            sum += 6L + 20L
        } else {
            sum += sumWords(out, 8, 16) + sumWords(out, 24, 16)
            sum += 20L + 6L
        }
        sum += sumWords(out, t, 20)
        put16(out, t + 16, fold(sum))
        return out
    }

    private fun u32(data: ByteArray, offset: Int): Long =
        ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)
}
