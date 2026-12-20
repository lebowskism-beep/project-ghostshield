package com.projectghostshield.app

/**
 * Minimal, defensive IP/UDP/DNS packet handling for the local VPN.
 * Pure functions over byte arrays — no Android APIs — so the parsing
 * logic is easy to reason about and test.
 *
 * Design choices:
 * - Blocked queries get NXDOMAIN, not a 0.0.0.0/:: sinkhole answer.
 *   NXDOMAIN is unambiguous ("this name does not exist"), apps fail
 *   fast instead of trying to connect to 0.0.0.0, and it works the
 *   same for A and AAAA queries. The tradeoff: a few apps retry
 *   NXDOMAIN more aggressively than a sinkhole; acceptable.
 * - Malformed packets are dropped, never crash the filter. A dropped
 *   DNS query just times out and the resolver retries.
 * - Multiple questions: all QNAMEs are checked; if any is blocked the
 *   whole query is answered NXDOMAIN (real resolvers almost always
 *   send exactly one question; this is defensive).
 * - EDNS: queries may carry an OPT record in the additional section.
 *   Allowed queries are forwarded verbatim (OPT included); blocked
 *   responses omit OPT, which resolvers accept.
 * - TCP DNS (port 53/TCP) is NOT intercepted: only UDP DNS is routed
 *   into the TUN. Truncated UDP answers normally make resolvers retry
 *   over TCP directly to the upstream, bypassing the filter for that
 *   one query — a documented limitation. Apps using their own
 *   encrypted DNS (DoH/DoT) likewise bypass; see README.
 */
object DnsPacket {

    /** Parsed view of one TUN packet that carries a UDP DNS query. */
    class Query(
        val ipVersion: Int,
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        /** The DNS message bytes (UDP payload). */
        val dns: ByteArray,
        val transactionId: Int,
        /** All question names, lowercased, dot-joined. */
        val qnames: List<String>,
        /** Offset in [dns] just past the question section. */
        val questionsEnd: Int
    )

    /**
     * Parse a raw IP packet from the TUN. Returns null for anything
     * that is not a well-formed IPv4/IPv6 UDP packet to port 53 with a
     * parseable DNS question section. Never throws.
     */
    fun parse(packet: ByteArray, length: Int): Query? {
        return try {
            if (length < 1) return null
            when (packet[0].toInt() ushr 4) {
                4 -> parseIpv4(packet, length)
                6 -> parseIpv6(packet, length)
                else -> null
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): Query? {
        if (length < 20) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        if (packet[9].toInt() != 17) return null // UDP only
        // Fragmented packets (MF flag or non-zero offset) are dropped:
        // DNS queries are small and unfragmented in practice.
        val fragField = u16(packet, 6)
        if (fragField and 0x3FFF != 0) return null
        val totalLength = u16(packet, 2)
        val effective = if (totalLength in ihl..length) totalLength else length
        val src = packet.copyOfRange(12, 16)
        val dst = packet.copyOfRange(16, 20)
        return parseUdpDns(4, src, dst, packet, ihl, effective)
    }

    private fun parseIpv6(packet: ByteArray, length: Int): Query? {
        if (length < 40 + 8) return null
        // Only plain UDP next-header; extension headers are dropped
        // (Android's resolver does not add them for DNS).
        if (packet[6].toInt() != 17) return null
        val payloadLength = u16(packet, 4)
        val effective = if (payloadLength > 0 && 40 + payloadLength <= length) {
            40 + payloadLength
        } else {
            length
        }
        val src = packet.copyOfRange(8, 24)
        val dst = packet.copyOfRange(24, 40)
        return parseUdpDns(6, src, dst, packet, 40, effective)
    }

    private fun parseUdpDns(
        ipVersion: Int,
        src: ByteArray,
        dst: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        end: Int
    ): Query? {
        if (end < udpOffset + 8) return null
        val srcPort = u16(packet, udpOffset)
        val dstPort = u16(packet, udpOffset + 2)
        if (dstPort != 53) return null
        val udpLength = u16(packet, udpOffset + 4)
        val dnsStart = udpOffset + 8
        val dnsEnd = if (udpLength >= 8 && udpOffset + udpLength <= end) {
            udpOffset + udpLength
        } else {
            end
        }
        if (dnsEnd - dnsStart < 12) return null
        val dns = packet.copyOfRange(dnsStart, dnsEnd)
        return parseDnsMessage(ipVersion, src, dst, srcPort, dstPort, dns)
    }

    private fun parseDnsMessage(
        ipVersion: Int,
        src: ByteArray,
        dst: ByteArray,
        srcPort: Int,
        dstPort: Int,
        dns: ByteArray
    ): Query? {
        val flags = u16(dns, 2)
        if (flags and 0x8000 != 0) return null // a response, not a query
        val qdCount = u16(dns, 4)
        if (qdCount < 1 || qdCount > 8) return null
        var offset = 12
        val qnames = mutableListOf<String>()
        repeat(qdCount) {
            val name = readName(dns, offset) ?: return null
            qnames += name.first
            offset = name.second
            if (offset + 4 > dns.size) return null
            offset += 4 // QTYPE + QCLASS
        }
        return Query(
            ipVersion = ipVersion,
            sourceAddress = src,
            destinationAddress = dst,
            sourcePort = srcPort,
            destinationPort = dstPort,
            dns = dns,
            transactionId = u16(dns, 0),
            qnames = qnames,
            questionsEnd = offset
        )
    }

    /**
     * Read a (possibly label-compressed) DNS name. Returns the
     * lowercased dot-joined name and the offset just past it in the
     * original stream, or null if malformed. Compression pointers are
     * followed with a jump cap so pointer loops cannot hang us.
     */
    private fun readName(dns: ByteArray, start: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = start
        var endOffset = -1
        var jumps = 0
        while (true) {
            if (offset >= dns.size) return null
            val len = dns[offset].toInt() and 0xFF
            when {
                len == 0 -> {
                    if (endOffset < 0) endOffset = offset + 1
                    break
                }
                len and 0xC0 == 0xC0 -> {
                    if (offset + 1 >= dns.size) return null
                    if (endOffset < 0) endOffset = offset + 2
                    offset = ((len and 0x3F) shl 8) or
                        (dns[offset + 1].toInt() and 0xFF)
                    if (++jumps > 8) return null
                }
                len and 0xC0 != 0 -> return null // reserved label types
                else -> {
                    if (offset + 1 + len > dns.size) return null
                    // Label bytes must be hostname-safe. A crafted
                    // label containing '.' or control bytes would
                    // otherwise create fake subdomain boundaries for
                    // suffix matching and pollute stats/UI strings.
                    for (i in offset + 1 until offset + 1 + len) {
                        val c = dns[i].toInt() and 0xFF
                        val ok = c in 'a'.code..'z'.code ||
                            c in 'A'.code..'Z'.code ||
                            c in '0'.code..'9'.code ||
                            c == '-'.code || c == '_'.code
                        if (!ok) return null
                    }
                    labels += String(
                        dns, offset + 1, len, Charsets.US_ASCII
                    ).lowercase()
                    offset += 1 + len
                    if (labels.size > 32) return null
                    // DNS names are at most 255 octets on the wire.
                    if (labels.sumOf { it.length + 1 } > 255) return null
                }
            }
        }
        if (labels.isEmpty()) return null
        return labels.joinToString(".") to endOffset
    }

    /**
     * Validate an upstream response before relaying it: matching
     * transaction id, QR bit set, and the first question name echoes
     * the query. (Source-address validation is done by connecting
     * the forwarding socket; this stops a same-id response for a
     * different name being relayed.) Never throws.
     */
    fun isValidResponse(query: Query, response: ByteArray): Boolean {
        return try {
            if (response.size < 12) return false
            if (u16(response, 0) != query.transactionId) return false
            if (u16(response, 2) and 0x8000 == 0) return false
            if (u16(response, 4) < 1) return false
            val name = readName(response, 12) ?: return false
            name.first == query.qnames.firstOrNull()
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Build a minimal A-record query message (RD set, one question).
     * Used by the watchdog health check, which resolves a known-good
     * domain through the upstream to prove DNS still works. Returns
     * null for a name that cannot be encoded.
     */
    fun buildQuery(qname: String, transactionId: Int): ByteArray? {
        val labels = qname.lowercase().trimEnd('.').split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return null
        var size = 12 + 1 + 4
        for (label in labels) size += 1 + label.length
        if (size > 512) return null
        val out = ByteArray(size)
        putU16(out, 0, transactionId and 0xFFFF)
        putU16(out, 2, 0x0100) // RD
        putU16(out, 4, 1) // QDCOUNT
        var offset = 12
        for (label in labels) {
            out[offset++] = label.length.toByte()
            for (c in label) {
                if (c.code > 127) return null
                out[offset++] = c.code.toByte()
            }
        }
        out[offset++] = 0
        putU16(out, offset, 1) // QTYPE A
        putU16(out, offset + 2, 1) // QCLASS IN
        return out
    }

    /** RCODE of a DNS message (low 4 bits of flags), or -1. */
    fun responseCode(message: ByteArray): Int =
        if (message.size < 12) -1 else message[3].toInt() and 0x0F

    /** Answer count of a DNS message, or -1. */
    fun answerCount(message: ByteArray): Int =
        if (message.size < 12) -1 else u16(message, 6)

    /** NXDOMAIN response DNS message echoing the question section. */
    fun nxdomainResponse(query: Query): ByteArray {
        val out = ByteArray(query.questionsEnd)
        System.arraycopy(query.dns, 0, out, 0, query.questionsEnd)
        // Flags: QR=1, opcode copied, AA=0, TC=0, RD copied, RA=1,
        // RCODE=3 (NXDOMAIN).
        val queryFlags = u16(query.dns, 2)
        val flags = 0x8000 or (queryFlags and 0x7800) or
            (queryFlags and 0x0100) or 0x0080 or 3
        putU16(out, 2, flags)
        // QDCOUNT already copied; AN/NS/AR = 0 (drops any EDNS OPT).
        putU16(out, 6, 0)
        putU16(out, 8, 0)
        putU16(out, 10, 0)
        return out
    }

    /**
     * Wrap a DNS response message in an IP/UDP packet addressed back
     * to the original querier (source/destination swapped), ready to
     * write to the TUN. Checksums are computed properly (UDP checksum
     * included for IPv6 where it is mandatory, and for IPv4 too).
     */
    fun wrapResponse(query: Query, dnsResponse: ByteArray): ByteArray {
        return if (query.ipVersion == 4) {
            wrapIpv4(query, dnsResponse)
        } else {
            wrapIpv6(query, dnsResponse)
        }
    }

    private fun wrapIpv4(query: Query, dns: ByteArray): ByteArray {
        val udpLength = 8 + dns.size
        val totalLength = 20 + udpLength
        val out = ByteArray(totalLength)
        out[0] = 0x45
        putU16(out, 2, totalLength)
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        System.arraycopy(query.destinationAddress, 0, out, 12, 4)
        System.arraycopy(query.sourceAddress, 0, out, 16, 4)
        putU16(out, 10, checksum(out, 0, 20))
        putU16(out, 20, query.destinationPort)
        putU16(out, 22, query.sourcePort)
        putU16(out, 24, udpLength)
        System.arraycopy(dns, 0, out, 28, dns.size)
        putU16(
            out, 26,
            udpChecksum(
                query.destinationAddress, query.sourceAddress,
                out, 20, udpLength, ipv6 = false
            )
        )
        return out
    }

    private fun wrapIpv6(query: Query, dns: ByteArray): ByteArray {
        val udpLength = 8 + dns.size
        val out = ByteArray(40 + udpLength)
        out[0] = 0x60
        putU16(out, 4, udpLength)
        out[6] = 17 // next header: UDP
        out[7] = 64 // hop limit
        System.arraycopy(query.destinationAddress, 0, out, 8, 16)
        System.arraycopy(query.sourceAddress, 0, out, 24, 16)
        putU16(out, 40, query.destinationPort)
        putU16(out, 42, query.sourcePort)
        putU16(out, 44, udpLength)
        System.arraycopy(dns, 0, out, 48, dns.size)
        putU16(
            out, 46,
            udpChecksum(
                query.destinationAddress, query.sourceAddress,
                out, 40, udpLength, ipv6 = true
            )
        )
        return out
    }

    private fun udpChecksum(
        src: ByteArray,
        dst: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLength: Int,
        ipv6: Boolean
    ): Int {
        var sum = 0L
        sum += wordsSum(src, 0, src.size)
        sum += wordsSum(dst, 0, dst.size)
        sum += if (ipv6) {
            udpLength.toLong() + 17
        } else {
            (17L shl 8) + udpLength
        }
        sum += wordsSum(packet, udpOffset, udpLength)
        var folded = sum
        while (folded shr 16 != 0L) {
            folded = (folded and 0xFFFF) + (folded shr 16)
        }
        val result = folded.inv().toInt() and 0xFFFF
        // UDP checksum 0 means "no checksum" in IPv4; transmit 0xFFFF.
        return if (result == 0) 0xFFFF else result
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = wordsSum(data, offset, length)
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun wordsSum(data: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or
                (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        return sum
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or
            (data[offset + 1].toInt() and 0xFF)

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }
}
