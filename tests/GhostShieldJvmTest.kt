package com.projectghostshield.app

import com.projectghostshield.app.intel.DefinitionsManager
import com.projectghostshield.app.intel.ReleaseChecker

/**
 * Plain-JVM tests (no JUnit — zero-dependency rule). Run:
 *   kotlinc -classpath <android.jar> -d /tmp/gs-test \
 *     app/src/main/java/com/projectghostshield/app/DnsPacket.kt \
 *     app/src/main/java/com/projectghostshield/app/Models.kt \
 *     app/src/main/java/com/projectghostshield/app/Recovery.kt \
 *     app/src/main/java/com/projectghostshield/app/intel/Definitions.kt \
 *     app/src/main/java/com/projectghostshield/app/intel/UpdateCheck.kt \
 *     tests/GhostShieldJvmTest.kt
 *   java -classpath /tmp/gs-test:<android.jar>:<kotlin-stdlib.jar> \
 *     com.projectghostshield.app.GhostShieldJvmTestKt
 * Exits non-zero on the first failure count > 0.
 */
private var failures = 0
private var checks = 0

private fun check(name: String, condition: Boolean) {
    checks++
    if (!condition) {
        failures++
        println("FAIL: $name")
    }
}

private fun dnsQuery(id: Int, qname: String, qtype: Int = 1): ByteArray {
    val labels = qname.split('.')
    var size = 12 + 4
    for (label in labels) size += 1 + label.length
    size += 1
    val out = ByteArray(size)
    out[0] = (id ushr 8).toByte(); out[1] = id.toByte()
    out[2] = 0x01; out[3] = 0x00 // RD
    out[5] = 1 // QDCOUNT
    var offset = 12
    for (label in labels) {
        out[offset++] = label.length.toByte()
        for (c in label) out[offset++] = c.code.toByte()
    }
    out[offset++] = 0
    out[offset++] = (qtype ushr 8).toByte(); out[offset++] = qtype.toByte()
    out[offset++] = 0; out[offset] = 1 // IN
    return out
}

private fun ipv4UdpPacket(dns: ByteArray, dstPort: Int = 53): ByteArray {
    val out = ByteArray(20 + 8 + dns.size)
    out[0] = 0x45
    val total = out.size
    out[2] = (total ushr 8).toByte(); out[3] = total.toByte()
    out[8] = 64; out[9] = 17
    out[12] = 10; out[15] = 1 // src 10.0.0.1
    out[16] = 10; out[19] = 2 // dst 10.0.0.2
    out[20] = 0xC0.toByte(); out[21] = 0x01 // src port 49153
    out[22] = (dstPort ushr 8).toByte(); out[23] = dstPort.toByte()
    val udpLen = 8 + dns.size
    out[24] = (udpLen ushr 8).toByte(); out[25] = udpLen.toByte()
    System.arraycopy(dns, 0, out, 28, dns.size)
    return out
}

private fun ipv6UdpPacket(dns: ByteArray): ByteArray {
    val out = ByteArray(40 + 8 + dns.size)
    out[0] = 0x60
    val payload = 8 + dns.size
    out[4] = (payload ushr 8).toByte(); out[5] = payload.toByte()
    out[6] = 17; out[7] = 64
    out[8 + 15] = 1 // src fd00::1-ish (last byte)
    out[8] = 0xFD.toByte()
    out[24] = 0xFD.toByte(); out[24 + 15] = 2 // dst fd00::2
    out[40] = 0xC0.toByte(); out[41] = 0x02
    out[43] = 53
    out[44] = (payload ushr 8).toByte(); out[45] = payload.toByte()
    System.arraycopy(dns, 0, out, 48, dns.size)
    return out
}

/** Independent one's-complement checksum verification (sum == 0xFFFF). */
private fun checksumValid(data: ByteArray, offset: Int, length: Int): Boolean {
    var sum = 0L
    var i = offset
    while (i + 1 < offset + length) {
        sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
        i += 2
    }
    if (i < offset + length) sum += (data[i].toInt() and 0xFF) shl 8
    while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
    return sum == 0xFFFFL
}

fun main() {
    // --- parse + NXDOMAIN + wrap (IPv4) ---
    val dns = dnsQuery(0x1234, "ads.doubleclick.net")
    val packet = ipv4UdpPacket(dns)
    val query = DnsPacket.parse(packet, packet.size)
    check("ipv4 parse", query != null)
    check("qname", query?.qnames == listOf("ads.doubleclick.net"))
    check("txid", query?.transactionId == 0x1234)
    val nx = DnsPacket.nxdomainResponse(query!!)
    check("nxdomain QR+rcode", (nx[2].toInt() and 0x80) != 0 && (nx[3].toInt() and 0x0F) == 3)
    check("nxdomain RA", (nx[3].toInt() and 0x80) != 0)
    check("nxdomain counts", nx[7].toInt() == 0 && nx[9].toInt() == 0 && nx[11].toInt() == 0)
    val wrapped = DnsPacket.wrapResponse(query, nx)
    check("wrap src is virtual dns", wrapped[16].toInt() == 10 && wrapped[19].toInt() == 1)
    check("wrap dst port", ((wrapped[22].toInt() and 0xFF) shl 8 or (wrapped[23].toInt() and 0xFF)) == 49153)
    check("ipv4 header checksum", checksumValid(wrapped, 0, 20))

    // --- IPv6 ---
    val dns6 = dnsQuery(0xABCD, "connect.facebook.net", 28)
    val packet6 = ipv6UdpPacket(dns6)
    val query6 = DnsPacket.parse(packet6, packet6.size)
    check("ipv6 parse", query6?.qnames == listOf("connect.facebook.net"))
    val wrapped6 = DnsPacket.wrapResponse(query6!!, DnsPacket.nxdomainResponse(query6))
    check("ipv6 wrap length", wrapped6.size == 40 + 8 + DnsPacket.nxdomainResponse(query6).size)

    // --- malformed inputs never crash, always null ---
    check("empty", DnsPacket.parse(ByteArray(0), 0) == null)
    check("garbage", DnsPacket.parse(ByteArray(64) { 0xFF.toByte() }, 64) == null)
    check("wrong dst port", DnsPacket.parse(ipv4UdpPacket(dns, 5353), 28 + dns.size) == null)
    check("truncated", DnsPacket.parse(packet, 20) == null)
    // compression pointer loop: qname is a pointer to itself
    val loop = dnsQuery(1, "a.com")
    loop[12] = 0xC0.toByte(); loop[13] = 12
    val loopPacket = ipv4UdpPacket(loop)
    check("compression loop", DnsPacket.parse(loopPacket, loopPacket.size) == null)
    // label containing '.' byte (fake subdomain boundary)
    val dotLabel = dnsQuery(2, "evilxcom")
    dotLabel[12] = 8
    val dotPacket = ipv4UdpPacket(dotLabel)
    check("dot in label rejected or single label",
        DnsPacket.parse(dotPacket, dotPacket.size)?.qnames?.none { it.contains("..") } != false)
    val dotDns = ByteArray(12 + 1 + 8 + 1 + 4)
    System.arraycopy(dnsQuery(3, "a.com"), 0, dotDns, 0, 12)
    dotDns[5] = 1; dotDns[12] = 8
    "evil.com".forEachIndexed { i, c -> dotDns[13 + i] = c.code.toByte() }
    dotDns[21] = 0; dotDns[23] = 1; dotDns[25] = 1
    val dotPkt = ipv4UdpPacket(dotDns)
    check("embedded dot label rejected", DnsPacket.parse(dotPkt, dotPkt.size) == null)
    // response packet (QR set) is not a query
    val resp = dnsQuery(4, "a.com"); resp[2] = 0x81.toByte()
    val respPkt = ipv4UdpPacket(resp)
    check("QR packet rejected", DnsPacket.parse(respPkt, respPkt.size) == null)
    // QDCOUNT 0 / huge
    val noQ = dnsQuery(5, "a.com"); noQ[5] = 0
    check("qdcount 0", DnsPacket.parse(ipv4UdpPacket(noQ), 28 + noQ.size) == null)
    val manyQ = dnsQuery(6, "a.com"); manyQ[4] = 0xFF.toByte(); manyQ[5] = 0xFF.toByte()
    check("qdcount huge", DnsPacket.parse(ipv4UdpPacket(manyQ), 28 + manyQ.size) == null)

    // --- upstream response validation ---
    val goodResp = nx.copyOf()
    check("valid response", DnsPacket.isValidResponse(query, goodResp))
    val wrongId = nx.copyOf(); wrongId[0] = 0x99.toByte()
    check("wrong txid response", !DnsPacket.isValidResponse(query, wrongId))
    val notQr = dns.copyOf()
    check("non-QR response", !DnsPacket.isValidResponse(query, notQr))
    val otherName = DnsPacket.nxdomainResponse(
        DnsPacket.parse(ipv4UdpPacket(dnsQuery(0x1234, "example.com")), 28 + dnsQuery(0x1234, "example.com").size)!!
    )
    check("wrong qname response", !DnsPacket.isValidResponse(query, otherName))
    check("tiny response", !DnsPacket.isValidResponse(query, ByteArray(4)))

    // --- suffixes / validation ---
    check("suffixes", DefinitionsManager.domainSuffixes("a.b.example.com") ==
        listOf("a.b.example.com", "b.example.com", "example.com"))
    check("suffixes single", DefinitionsManager.domainSuffixes("localhost") == listOf("localhost"))
    check("validated ok", DefinitionsManager.validatedDomain("https://Ads.Example.com:443/x") == "ads.example.com")
    check("validated idn", DefinitionsManager.validatedDomain("münchen.de")?.startsWith("xn--") == true)
    check("validated rejects underscore", DefinitionsManager.validatedDomain("a_b.example.com") == null)
    check("validated rejects single label", DefinitionsManager.validatedDomain("localhost") == null)
    check("validated rejects ip", DefinitionsManager.validatedDomain("1.2.3.4") == null)
    check("validated rejects wildcard", DefinitionsManager.validatedDomain("*.example.com") == null)

    // --- protected first-party apexes (the Disconnect trap) ---
    for (domain in listOf(
        "facebook.com", "tiktok.com", "snapchat.com", "x.com",
        "twitter.com", "linkedin.com", "gmail.com", "google.com",
        "google.com.af", "youtube.com", "amazon.com", "amazon.co.uk",
        "instagram.com", "microsoft.com", "bing.com", "mail.yahoo.com"
    )) {
        check("protected $domain", DefinitionsManager.isProtectedServiceDomain(domain))
    }
    for (domain in listOf(
        "doubleclick.net", "facebook.net", "connect.facebook.net",
        "google-analytics.com", "googlesyndication.com",
        "ads.twitter.com", "pixel.facebook.com", "hotjar.com"
    )) {
        check("not protected $domain", !DefinitionsManager.isProtectedServiceDomain(domain))
    }
    check("starter has no graph.facebook.com",
        "graph.facebook.com" !in DefinitionsManager.STARTER_DOMAINS)
    check("starter has no protected apex",
        DefinitionsManager.STARTER_DOMAINS.none {
            DefinitionsManager.isProtectedServiceDomain(it)
        })

    // --- feed domain plausibility ---
    check("feed ok", DefinitionsManager.isPlausibleFeedDomain("ads.example.com"))
    check("feed underscore ok", DefinitionsManager.isPlausibleFeedDomain("_dmarc.example.com"))
    check("feed rejects path", !DefinitionsManager.isPlausibleFeedDomain("google.com/pagead"))
    check("feed rejects wildcard", !DefinitionsManager.isPlausibleFeedDomain("*.example.com"))
    check("feed rejects co.uk", !DefinitionsManager.isPlausibleFeedDomain("co.uk"))
    check("feed rejects empty label", !DefinitionsManager.isPlausibleFeedDomain("a..com"))
    check("feed rejects ip", !DefinitionsManager.isPlausibleFeedDomain("1.2.3.4"))
    check("feed rejects single", !DefinitionsManager.isPlausibleFeedDomain("localhost"))

    // --- version compare ---
    check("isNewer", ReleaseChecker.isNewer("0.2.1", "0.2.0"))
    check("not newer equal", !ReleaseChecker.isNewer("0.2.0", "0.2.0"))
    check("not newer older", !ReleaseChecker.isNewer("0.1.9", "0.2.0"))

    // --- watchdog state machine ---
    run {
        val w = Watchdog()
        check("watchdog healthy none",
            w.onCheckResult(true).action == WatchdogAction.NONE)
        check("watchdog fail1 none",
            w.onCheckResult(false).action == WatchdogAction.NONE)
        check("watchdog fail2 none",
            w.onCheckResult(false).action == WatchdogAction.NONE)
        val heal1 = w.onCheckResult(false)
        check("watchdog fail3 heal",
            heal1.action == WatchdogAction.SELF_HEAL &&
                heal1.backoffMillis == 30_000L)
        // success after heal resets everything
        check("watchdog heal success resets",
            w.onCheckResult(true).healAttemptsUsed == 0)
        // exhaust: 3 fails -> heal, 3 fails -> heal, 3 fails -> pause
        repeat(2) { w.onCheckResult(false) }
        check("watchdog heal again",
            w.onCheckResult(false).action == WatchdogAction.SELF_HEAL)
        repeat(2) { w.onCheckResult(false) }
        val heal2 = w.onCheckResult(false)
        check("watchdog heal2 backoff",
            heal2.action == WatchdogAction.SELF_HEAL &&
                heal2.backoffMillis == 120_000L)
        repeat(2) { w.onCheckResult(false) }
        check("watchdog exhausted pauses",
            w.onCheckResult(false).action == WatchdogAction.PAUSE)
        w.reset()
        check("watchdog reset",
            w.onCheckResult(false).consecutiveFailures == 1)
        check("watchdog backoff cap",
            Watchdog.backoffFor(9) == 300_000L)
    }

    // --- crash-loop detection ---
    run {
        val now = 1_000_000_000L
        check("crashloop empty", !CrashLoop.isLooping(emptyList(), now))
        check("crashloop one", !CrashLoop.isLooping(listOf(now), now))
        check("crashloop two",
            !CrashLoop.isLooping(listOf(now - 60_000, now), now))
        check("crashloop three in window",
            CrashLoop.isLooping(
                listOf(now - 9 * 60_000, now - 60_000, now), now
            ))
        check("crashloop old ones pruned",
            !CrashLoop.isLooping(
                listOf(now - 60 * 60_000, now - 30 * 60_000, now), now
            ))
        check("crashloop future ignored",
            CrashLoop.prune(listOf(now + 60_000), now).isEmpty())
    }

    // --- blocked-rate spike monitor ---
    run {
        val t0 = 1_700_000_040_000L // minute-aligned-ish
        val normal = SpikeMonitor()
        // 400 queries, 25% blocked, many distinct: normal blocking.
        for (i in 0 until 400) {
            normal.record(i % 4 == 0, "tracker$i.example.com", t0 + i)
        }
        check("spike normal ratio no trigger", !normal.isSpiking(t0 + 400))

        val small = SpikeMonitor()
        for (i in 0 until 100) {
            small.record(true, "bad$i.example.com", t0 + i)
        }
        check("spike small sample no trigger", !small.isSpiking(t0 + 100))

        val single = SpikeMonitor()
        for (i in 0 until 1000) {
            single.record(true, "one-tracker.example.com", t0 + i)
        }
        check("spike single domain no trigger",
            !single.isSpiking(t0 + 1000))

        val bad = SpikeMonitor()
        for (i in 0 until 400) {
            // 90% blocked across 100 distinct domains: bad list.
            bad.record(i % 10 != 0, "domain${i % 100}.example.com", t0 + i)
        }
        check("spike bad list triggers", bad.isSpiking(t0 + 400))
        val snap = bad.snapshot(t0 + 400)
        check("spike snapshot", snap.first == 400 && snap.second == 360)
        // Window expiry: 6 minutes later nothing counts.
        check("spike window expires",
            !bad.isSpiking(t0 + 6 * 60_000L))
        bad.reset()
        check("spike reset", bad.snapshot(t0).first == 0)
    }

    // --- watchdog query builder ---
    run {
        val q = DnsPacket.buildQuery("example.com", 0x4242)
        check("buildQuery non-null", q != null)
        val parsed = DnsPacket.parse(
            ipv4UdpPacket(q!!), 28 + q.size
        )
        check("buildQuery roundtrip",
            parsed?.qnames == listOf("example.com") &&
                parsed.transactionId == 0x4242)
        check("buildQuery rejects empty label",
            DnsPacket.buildQuery("a..com", 1) == null)
        check("responseCode nxdomain", DnsPacket.responseCode(nx) == 3)
        check("answerCount nxdomain", DnsPacket.answerCount(nx) == 0)
    }

    // --- animated binary strip frames ---
    run {
        val f0 = BinaryStrip.frame(0)
        val f1 = BinaryStrip.frame(1)
        check("binary frame length stable", f0.length == f1.length)
        check("binary frame shifts", f0 != f1)
        check("binary frame deterministic", BinaryStrip.frame(5) == BinaryStrip.frame(5))
        check("binary frame negative tick safe",
            BinaryStrip.frame(-3).length == f0.length)
        check("binary frame only bits/shades/spaces",
            f0.all { it in "01 \u2591\u2592\u2593" })
    }

    println("$checks checks, $failures failures")
    if (failures > 0) kotlin.system.exitProcess(1)
}
