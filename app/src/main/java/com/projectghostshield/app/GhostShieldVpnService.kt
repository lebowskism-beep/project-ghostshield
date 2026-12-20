package com.projectghostshield.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Local VPN DNS filter — GhostShield's blocking mechanism.
 *
 * How it works, plainly: Android routes DNS queries to two virtual
 * addresses (10.0.0.2 and fd00::2) that exist only inside this app.
 * ONLY those two /32 and /128 routes enter the TUN interface — no
 * other traffic is captured, inspected, or slowed down. Each query is
 * checked on-device against the blocklists: blocked names get an
 * NXDOMAIN answer immediately; allowed queries are forwarded to the
 * user's chosen upstream resolver over a protect()-ed socket (so they
 * bypass the VPN itself) and the answer is relayed back.
 *
 * Privacy: this is a local-only VPN. There is no GhostShield server.
 * The only DNS traffic leaving the phone is the allowed queries going
 * to the upstream resolver the user picked — the resolver sees those
 * queries, exactly as it would without GhostShield. Blocked queries
 * never leave the phone at all.
 *
 * Fail-open: if the filter loop dies for any reason, the VPN is torn
 * down so DNS returns to normal instead of being blackholed, and the
 * status shows the failure loudly. GhostShield must never silently
 * break the phone's connectivity.
 *
 * Known bypasses (documented in-app + README): Android Private DNS
 * (DoT) must be Off or queries never reach this filter; apps with
 * built-in encrypted DNS (DoH) bypass it; TCP DNS is not intercepted.
 */
class GhostShieldVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null
    @Volatile private var running = false
    /** Incremented on every start/stop so a dying worker from a
     *  previous session can never fail-open (kill) a newer session
     *  when its TUN read finally unblocks. */
    @Volatile private var generation = 0
    @Volatile private var upstreamDescription: String = ""
    @Volatile private var engine: FilterEngine? = null
    @Volatile private var upstreamAddress: InetAddress? = null
    private val writeLock = Any()
    private var tunOut: FileOutputStream? = null
    private var lastNotificationMillis = 0L
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    // ---- automated recovery state (see Recovery.kt) ----
    private val watchdog = Watchdog()
    private val spikeMonitor = SpikeMonitor()
    private val spikeLock = Any()
    @Volatile private var nextHealthCheckAt = 0L
    @Volatile private var testDeadlineMillis = 0L
    /** True once this process has done the crash-marker check, so
     *  repeat onStartCommand calls don't recount the same crash. */
    private var crashCheckDoneInProcess = false

    // Bounded: a query flood (one misbehaving app can generate
    // thousands of lookups) must not exhaust threads/sockets.
    // Excess queries are dropped; resolvers retry, and blocked
    // queries never enter this pool at all.
    private val forwardPool =
        java.util.concurrent.ThreadPoolExecutor(
            8, MAX_FORWARD_THREADS, 30,
            java.util.concurrent.TimeUnit.SECONDS,
            java.util.concurrent.ArrayBlockingQueue(MAX_QUEUED_QUERIES),
            { runnable ->
                Thread(runnable, "ghostshield-dns-forward").apply {
                    isDaemon = true
                }
            },
            java.util.concurrent.ThreadPoolExecutor.DiscardPolicy()
        )

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopBlocking(userInitiated = true)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_ALLOW_LAST) {
            allowLastBlocked()
            return if (running) START_STICKY else START_NOT_STICKY
        }
        val userInitiated =
            intent?.getBooleanExtra(EXTRA_USER_INITIATED, false) == true
        val testMinutes =
            intent?.getIntExtra(EXTRA_TEST_MINUTES, 0) ?: 0
        val store = Store(this)

        // Crash-loop / safe-mode gate. An explicit user start always
        // wins (one-tap re-enable); automatic starts (boot, sticky
        // restart, Always-on) must respect safe mode.
        if (!crashCheckDoneInProcess) {
            crashCheckDoneInProcess = true
            if (store.sessionRunning) {
                // Previous session never stopped cleanly.
                store.sessionRunning = false
                if (store.automatedRecoveryEnabled && !userInitiated) {
                    val crashes = store.recordCrash(
                        System.currentTimeMillis()
                    )
                    if (CrashLoop.isLooping(
                            crashes, System.currentTimeMillis()
                        )
                    ) {
                        enterSafeMode(store)
                        return START_NOT_STICKY
                    }
                }
            }
        }
        if (store.safeMode && !userInitiated) {
            VpnState.update(
                VpnStatus.PAUSED,
                "Safe mode: GhostShield crashed repeatedly, so " +
                    "blocking stayed off. Open the app to turn it " +
                    "back on when you're ready."
            )
            stopSelf()
            return START_NOT_STICKY
        }
        if (userInitiated) {
            // The user decided; clear the slate.
            store.safeMode = false
            store.clearCrashHistory()
        }
        testDeadlineMillis = if (testMinutes > 0) {
            System.currentTimeMillis() + testMinutes * 60_000L
        } else {
            0L
        }
        // Null intent = START_STICKY restart or Always-on VPN start:
        // (re)start blocking, which is what the user left configured.
        startForegroundWithNotification()
        if (!running) {
            running = true
            val gen = ++generation
            VpnState.update(VpnStatus.STARTING, null)
            workerThread = Thread({ runFilter(gen) }, "ghostshield-vpn")
                .apply { isDaemon = true; start() }
        }
        return START_STICKY
    }

    /** Repeated abnormal terminations: stay off, say why, notify.
     *  Never auto-restart into a loop. */
    private fun enterSafeMode(store: Store) {
        store.safeMode = true
        store.wasBlocking = false
        val note = "Safe mode: GhostShield stopped unexpectedly " +
            "several times in a row, so blocking stayed off to " +
            "protect your connection. Open GhostShield to turn " +
            "blocking back on when you're ready — nothing else " +
            "on your phone was changed."
        store.lastStatusNote = note
        store.logRecoveryEvent(
            RecoveryEvent(
                RecoveryEventType.SAFE_MODE,
                System.currentTimeMillis(), note
            )
        )
        VpnState.update(VpnStatus.PAUSED, note)
        notifyRecovery(
            "GhostShield safe mode",
            "Blocking stayed off after repeated crashes. " +
                "Tap to review and re-enable."
        )
        stopSelf()
    }

    /** Notification quick action: allowlist the most recent block
     *  (the usual culprit when something just broke). */
    private fun allowLastBlocked() {
        val store = Store(this)
        val domain = store.recentBlockedDomains().firstOrNull()
            ?: store.stats().lastBlockedDomain ?: return
        if (store.addToAllowlist(domain) != null) {
            reloadEngine()
        }
        updateNotification(force = true)
    }

    override fun onRevoke() {
        // Another VPN took over (Android allows only one). Say so
        // honestly; do not fight it or auto-restart.
        Store(this).wasBlocking = false
        Store(this).lastStatusNote =
            "Another VPN took over, so GhostShield blocking is off."
        VpnState.update(
            VpnStatus.REVOKED,
            "Another VPN took over, so GhostShield blocking is off."
        )
        stopBlocking(userInitiated = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        generation++
        Store(this).flushStats()
        closeTun()
        forwardPool.shutdownNow()
        unregisterNetworkCallback()
        if (instance === this) instance = null
        super.onDestroy()
    }

    // ------------------------------------------------------------ lifecycle

    private fun runFilter(gen: Int) {
        val store = Store(this)
        // Crash marker first: if this process dies anywhere below
        // without a clean stop, the next start counts it.
        store.sessionRunning = true
        try {
            if (prepare(this) != null) {
                failOpen(gen,
                    "VPN permission was not granted, so blocking " +
                        "could not start."
                )
                return
            }
            engine = FilterEngine.build(this)
            val (upstream, description) = resolveUpstream()
            upstreamAddress = upstream
            upstreamDescription = description
            registerNetworkCallback()

            val builder = Builder()
                .setSession("GhostShield tracker/ad blocking")
                .setMtu(1500)
                .addAddress(VIRTUAL_DNS_V4, 32)
                .addAddress(VIRTUAL_DNS_V6, 128)
                .addDnsServer(VIRTUAL_DNS_V4)
                .addDnsServer(VIRTUAL_DNS_V6)
                // DNS-only: route nothing but the virtual DNS servers.
                .addRoute(VIRTUAL_DNS_V4, 32)
                .addRoute(VIRTUAL_DNS_V6, 128)
                .setBlocking(true)
            try {
                // Our own feed downloads / update checks bypass the
                // filter (they would loop otherwise). Disclosed in
                // the README; upstream sockets are also protect()-ed.
                builder.addDisallowedApplication(packageName)
            } catch (e: Exception) {
                // Non-fatal: protect() still prevents forwarding loops.
            }
            val established = builder.establish()
            if (established == null) {
                failOpen(gen,
                    "Android refused to start the local VPN, so " +
                        "blocking is off and DNS is normal."
                )
                return
            }
            tun = established
            tunOut = FileOutputStream(established.fileDescriptor)
            store.wasBlocking = true
            store.hasEverEnabledBlocking = true
            store.lastStatusNote = null
            watchdog.reset()
            synchronized(spikeLock) { spikeMonitor.reset() }
            nextHealthCheckAt =
                System.currentTimeMillis() + HEALTH_CHECK_INTERVAL_MS
            VpnState.update(VpnStatus.ON, statusNote())
            updateNotification(force = true)
            Thread({ recoveryLoop(gen) }, "ghostshield-recovery")
                .apply { isDaemon = true; start() }

            val input = FileInputStream(established.fileDescriptor)
            val buffer = ByteArray(32767)
            while (running && gen == generation) {
                val length = input.read(buffer)
                if (length <= 0) {
                    if (running && gen == generation) {
                        failOpen(gen,
                            "The filter stopped unexpectedly, so " +
                                "blocking is off and DNS is normal " +
                                "(fail-open)."
                        )
                    }
                    break
                }
                val packet = buffer.copyOf(length)
                try {
                    handlePacket(packet, length)
                } catch (e: Exception) {
                    // One bad packet must never kill the filter.
                }
            }
        } catch (e: Throwable) {
            // Throwable, not just Exception: an OutOfMemoryError while
            // building a huge list must still fail open (VPN down, DNS
            // normal) rather than crash-loop with DNS blackholed.
            if (running && gen == generation) {
                failOpen(gen,
                    "The filter hit an error (${e.javaClass.simpleName}) " +
                        "and stopped, so blocking is off and DNS is " +
                        "normal (fail-open)."
                )
            }
        }
    }

    private fun handlePacket(packet: ByteArray, length: Int) {
        val query = DnsPacket.parse(packet, length) ?: return
        val currentEngine = engine ?: return
        // Honest traffic counter: every query the filter handles,
        // allowed or blocked (see Store.recordQuery).
        Store(this).recordQuery()
        for (qname in query.qnames) {
            val decision = currentEngine.decide(qname)
            synchronized(spikeLock) {
                spikeMonitor.record(
                    decision.blocked,
                    if (decision.blocked) qname else null,
                    System.currentTimeMillis()
                )
            }
            if (decision.blocked) {
                Store(this).recordBlock(
                    qname,
                    decision.source ?: BlockSource.CORE,
                    decision.owner
                )
                writeToTun(
                    DnsPacket.wrapResponse(
                        query, DnsPacket.nxdomainResponse(query)
                    )
                )
                updateNotification(force = false)
                return
            }
        }
        forwardPool.execute { forwardQuery(query) }
    }

    private fun forwardQuery(query: DnsPacket.Query) {
        val upstream = upstreamAddress ?: resolveUpstream().also {
            upstreamAddress = it.first
            upstreamDescription = it.second
        }.first
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            // Bypass our own VPN so the query reaches the real network.
            protect(socket)
            // connect() makes the kernel drop datagrams from any other
            // source: a spoofed response must now also spoof the
            // upstream's address AND guess our ephemeral port AND the
            // transaction id, and still pass isValidResponse below.
            socket.connect(upstream, 53)
            socket.send(
                DatagramPacket(
                    query.dns, query.dns.size, upstream, 53
                )
            )
            val responseBuffer = ByteArray(8192)
            val deadline =
                System.currentTimeMillis() + UPSTREAM_TIMEOUT_MS
            while (true) {
                val remaining =
                    deadline - System.currentTimeMillis()
                if (remaining <= 0) break
                socket.soTimeout = remaining.toInt().coerceAtLeast(1)
                val response = DatagramPacket(
                    responseBuffer, responseBuffer.size
                )
                socket.receive(response)
                val data = response.data.copyOf(response.length)
                if (!DnsPacket.isValidResponse(query, data)) continue
                writeToTun(DnsPacket.wrapResponse(query, data))
                return
            }
        } catch (e: Exception) {
            // Upstream timeout/failure: drop. The resolver retries;
            // failing one query open beats inventing an answer.
        } finally {
            socket?.close()
        }
    }

    private fun writeToTun(packet: ByteArray) {
        synchronized(writeLock) {
            try {
                tunOut?.write(packet)
            } catch (e: Exception) {
                // TUN closing during shutdown; loop will notice.
            }
        }
    }

    private fun statusNote(): String =
        listOfNotNull(engine?.summary, upstreamDescription.ifEmpty { null })
            .joinToString(" · ")

    /** Fail-open teardown with a loud, honest status. A stale worker
     *  (older generation) must not tear down a newer session. */
    private fun failOpen(gen: Int, note: String) {
        if (gen != generation) return
        val store = Store(this)
        store.wasBlocking = false
        store.lastStatusNote = note
        VpnState.update(VpnStatus.ERROR, note)
        stopBlocking(userInitiated = false)
    }

    private fun stopBlocking(userInitiated: Boolean) {
        if (userInitiated) {
            Store(this).wasBlocking = false
            VpnState.update(VpnStatus.OFF, null)
        }
        running = false
        generation++
        testDeadlineMillis = 0L
        // Clean stop: not a crash. (A process kill never reaches
        // here, which is exactly what the marker detects.)
        Store(this).sessionRunning = false
        Store(this).flushStats()
        closeTun()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTun() {
        synchronized(writeLock) {
            try {
                tun?.close()
            } catch (e: Exception) {
                // Already closed.
            }
            tun = null
            tunOut = null
        }
    }

    // ------------------------------------------------- automated recovery

    /**
     * Recovery loop, one tick every [RECOVERY_TICK_MS] while this
     * session runs: test-mode deadline, blocked-rate spike check,
     * and the DNS watchdog. All guards respect the user's automated
     * recovery toggle (test-mode auto-off is the user's own choice,
     * so it always applies). Decisions come from Recovery.kt's pure
     * state machines; this loop only does the Android parts.
     */
    private fun recoveryLoop(gen: Int) {
        while (running && gen == generation) {
            try {
                Thread.sleep(RECOVERY_TICK_MS)
            } catch (e: InterruptedException) {
                return
            }
            if (!running || gen != generation) return
            try {
                recoveryTick(gen)
            } catch (e: Throwable) {
                // A recovery hiccup must never kill blocking; the
                // fail-open path in runFilter still guards the TUN.
            }
        }
    }

    private fun recoveryTick(gen: Int) {
        val now = System.currentTimeMillis()
        val store = Store(this)

        // Test mode: auto-off at the deadline the user picked.
        val deadline = testDeadlineMillis
        if (deadline > 0 && now >= deadline) {
            testDeadlineMillis = 0L
            val note = "Test mode finished — blocking turned " +
                "itself off as planned. If nothing broke, turn " +
                "blocking on for real from the app."
            store.wasBlocking = false
            store.lastStatusNote = note
            store.logRecoveryEvent(
                RecoveryEvent(
                    RecoveryEventType.TEST_MODE_ENDED, now, note
                )
            )
            VpnState.update(VpnStatus.OFF, note)
            notifyRecovery("GhostShield test finished", note)
            stopBlocking(userInitiated = false)
            return
        }

        if (!store.automatedRecoveryEnabled) return

        // Blocked-rate spike: bad list / too-aggressive profile.
        val spiking = synchronized(spikeLock) {
            spikeMonitor.isSpiking(now)
        }
        if (spiking) {
            synchronized(spikeLock) { spikeMonitor.reset() }
            onBlockedSpike(gen, store, now)
            return
        }

        // DNS watchdog.
        if (now < nextHealthCheckAt) return
        val healthy = dnsHealthCheck() ?: run {
            // Network itself is down/unvalidated (airplane mode,
            // no signal, captive portal): not GhostShield's fault,
            // never count it. Check again next interval.
            nextHealthCheckAt = now + HEALTH_CHECK_INTERVAL_MS
            return
        }
        val decision = watchdog.onCheckResult(healthy)
        when (decision.action) {
            WatchdogAction.NONE -> {
                nextHealthCheckAt = now + HEALTH_CHECK_INTERVAL_MS
            }
            WatchdogAction.SELF_HEAL -> {
                // Re-resolve upstream + rebuild filter in place.
                val (upstream, description) = resolveUpstream()
                upstreamAddress = upstream
                upstreamDescription = description
                reloadEngine()
                nextHealthCheckAt = now + decision.backoffMillis +
                    HEALTH_CHECK_INTERVAL_MS
            }
            WatchdogAction.PAUSE -> pauseForRecovery(
                gen, store,
                RecoveryEventType.WATCHDOG_PAUSED,
                "Protection paused itself — connection problem. " +
                    "DNS checks kept failing even after automatic " +
                    "retries, so GhostShield turned blocking off " +
                    "and your connection is back to normal. Turn " +
                    "blocking back on in the app when you're ready."
            )
        }
    }

    /** Spike fallback: drop to Balanced, or pause if already there.
     *  Protecting Andrew's apps beats protecting the profile. */
    private fun onBlockedSpike(gen: Int, store: Store, now: Long) {
        if (store.profile != Profile.BALANCED) {
            store.profile = Profile.BALANCED
            store.applyProfileDefaults(Profile.BALANCED)
            val note = "GhostShield dropped itself to Balanced: " +
                "an unusual share of lookups was being blocked " +
                "(possible bad list update or too-aggressive " +
                "profile). Blocking continues on Balanced; " +
                "change profile in Lists if you want it back."
            store.lastStatusNote = note
            store.logRecoveryEvent(
                RecoveryEvent(
                    RecoveryEventType.SPIKE_DROPPED_TO_BALANCED,
                    now, note
                )
            )
            reloadEngine()
            VpnState.update(VpnStatus.ON, note)
            notifyRecovery("GhostShield eased off to Balanced", note)
        } else {
            pauseForRecovery(
                gen, store,
                RecoveryEventType.SPIKE_PAUSED,
                "Protection paused itself — unusual blocking. " +
                    "Even on Balanced, an abnormal share of " +
                    "lookups was being blocked (possible bad " +
                    "list update), so GhostShield turned " +
                    "blocking off to protect your apps. Your " +
                    "connection is normal; turn blocking back " +
                    "on in the app when you're ready."
            )
        }
    }

    /** Fail-open pause by automated recovery: loud status, log,
     *  notification, and stays off until the user re-enables. */
    private fun pauseForRecovery(
        gen: Int,
        store: Store,
        type: RecoveryEventType,
        note: String
    ) {
        if (gen != generation) return
        store.wasBlocking = false
        store.lastStatusNote = note
        store.logRecoveryEvent(
            RecoveryEvent(type, System.currentTimeMillis(), note)
        )
        VpnState.update(VpnStatus.PAUSED, note)
        notifyRecovery("GhostShield paused itself", note)
        stopBlocking(userInitiated = false)
    }

    /**
     * One DNS health check: resolve a known-good domain through the
     * chosen upstream (protect()-ed, bypassing our own TUN) and
     * confirm a real answer, and confirm our own filter would not
     * block that domain. Returns null when the underlying network
     * is not validated — offline is not a GhostShield failure.
     * The check query (example.com, ~once a minute) goes to the
     * user's chosen upstream like any allowed query; disclosed in
     * the network-transparency list and README.
     */
    private fun dnsHealthCheck(): Boolean? {
        if (!hasValidatedNetwork()) return null
        val currentEngine = engine ?: return false
        if (currentEngine.decide(HEALTH_CHECK_DOMAIN).blocked) {
            return false
        }
        val upstream = upstreamAddress ?: return false
        val txid = (System.nanoTime() and 0xFFFF).toInt()
        val queryBytes = DnsPacket.buildQuery(
            HEALTH_CHECK_DOMAIN, txid
        ) ?: return false
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.connect(upstream, 53)
            socket.soTimeout = HEALTH_CHECK_TIMEOUT_MS
            socket.send(
                DatagramPacket(
                    queryBytes, queryBytes.size, upstream, 53
                )
            )
            val buffer = ByteArray(2048)
            val response = DatagramPacket(buffer, buffer.size)
            socket.receive(response)
            val data = response.data.copyOf(response.length)
            // QR set, txid echoes, NOERROR, at least one answer.
            data.size >= 12 &&
                ((data[0].toInt() and 0xFF) shl 8 or
                    (data[1].toInt() and 0xFF)) == txid &&
                (data[2].toInt() and 0x80) != 0 &&
                DnsPacket.responseCode(data) == 0 &&
                DnsPacket.answerCount(data) >= 1
        } catch (e: Exception) {
            false
        } finally {
            socket?.close()
        }
    }

    private fun hasValidatedNetwork(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
                ?: return false
            @Suppress("DEPRECATION")
            cm.allNetworks.any { network ->
                val caps = cm.getNetworkCapabilities(network)
                caps != null &&
                    !caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_VPN
                    ) &&
                    caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_INTERNET
                    ) &&
                    caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_VALIDATED
                    )
            }
        } catch (e: Exception) {
            false
        }
    }

    /** Heads-up notification for recovery events (separate from the
     *  ongoing blocking notification, which goes away on pause). */
    private fun notifyRecovery(title: String, text: String) {
        try {
            val manager =
                getSystemService(NotificationManager::class.java)
                    ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                manager.createNotificationChannel(
                    NotificationChannel(
                        RECOVERY_CHANNEL_ID,
                        "GhostShield automated recovery",
                        NotificationManager.IMPORTANCE_DEFAULT
                    ).apply {
                        description =
                            "Tells you when GhostShield pauses or " +
                                "eases off by itself to protect " +
                                "your connection or apps."
                        setShowBadge(false)
                    }
                )
            }
            val openIntent = PendingIntent.getActivity(
                this, 2,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE
            )
            val builder =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    Notification.Builder(this, RECOVERY_CHANNEL_ID)
                } else {
                    @Suppress("DEPRECATION")
                    Notification.Builder(this)
                }
            manager.notify(
                RECOVERY_NOTIFICATION_ID,
                builder
                    .setContentTitle(title)
                    .setContentText(text)
                    .setStyle(
                        Notification.BigTextStyle().bigText(text)
                    )
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentIntent(openIntent)
                    .setAutoCancel(true)
                    .setVisibility(Notification.VISIBILITY_PRIVATE)
                    .build()
            )
        } catch (e: Exception) {
            // Notification is informational; status/log already set.
        }
    }

    /** Rebuild the filter set in place (profile/category/list change
     *  or fresh downloads) without restarting the VPN. Coalesced:
     *  rapid toggles queue at most one extra rebuild, and a stale
     *  build can never overwrite a newer one. */
    private val reloadLock = Any()
    private var reloadRunning = false
    private var reloadQueued = false

    fun reloadEngine() {
        synchronized(reloadLock) {
            if (reloadRunning) {
                reloadQueued = true
                return
            }
            reloadRunning = true
        }
        Thread({
            while (true) {
                try {
                    engine = FilterEngine.build(this)
                    val (upstream, description) = resolveUpstream()
                    upstreamAddress = upstream
                    upstreamDescription = description
                    if (VpnState.status == VpnStatus.ON) {
                        VpnState.update(VpnStatus.ON, statusNote())
                    }
                } catch (e: Throwable) {
                    // Keep the previous engine; never empty the filter
                    // because a rebuild hiccuped.
                }
                val again = synchronized(reloadLock) {
                    if (reloadQueued) {
                        reloadQueued = false
                        true
                    } else {
                        reloadRunning = false
                        false
                    }
                }
                if (!again) break
            }
        }, "ghostshield-reload").apply { isDaemon = true; start() }
    }

    // ------------------------------------------------------------- upstream

    /**
     * The upstream resolver plus an honest description of it for the
     * status line — including when "system default" could not be read
     * and the documented 1.1.1.1 fallback is in use. Silently sending
     * queries to a resolver the user did not pick would break the
     * privacy contract; failing every query would blackhole DNS.
     * Disclosed fallback is the honest middle.
     */
    private fun resolveUpstream(): Pair<InetAddress, String> {
        val chosen = Store(this).upstream
        chosen.address?.let {
            return InetAddress.getByName(it) to
                "upstream ${chosen.label}"
        }
        systemDnsServers().firstOrNull()?.let {
            return it to "upstream system DNS (${it.hostAddress})"
        }
        return InetAddress.getByName(FALLBACK_UPSTREAM) to
            "upstream $FALLBACK_UPSTREAM (fallback: system DNS " +
            "could not be read)"
    }

    @Suppress("DEPRECATION") // allNetworks: need every underlying network's DNS
    private fun systemDnsServers(): List<InetAddress> {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
                ?: return emptyList()
            // Prefer the active network's DNS when it is not our VPN;
            // otherwise any underlying (non-VPN) network's servers.
            val ordered = mutableListOf<Network>()
            cm.activeNetwork?.let { ordered += it }
            ordered += cm.allNetworks.filter { it !in ordered }
            val servers = mutableListOf<InetAddress>()
            for (network in ordered) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue
                }
                val props = cm.getLinkProperties(network) ?: continue
                for (server in props.dnsServers) {
                    val host = server.hostAddress ?: continue
                    if (host != VIRTUAL_DNS_V4 && host != VIRTUAL_DNS_V6 &&
                        server !in servers
                    ) {
                        servers += server
                    }
                }
                if (servers.isNotEmpty()) break
            }
            servers
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** Keep the system upstream current across Wi-Fi/mobile switches. */
    private fun registerNetworkCallback() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
                ?: return
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (Store(this@GhostShieldVpnService).upstream ==
                        Upstream.SYSTEM
                    ) {
                        val (upstream, description) = resolveUpstream()
                        upstreamAddress = upstream
                        upstreamDescription = description
                    }
                }

                override fun onLost(network: Network) {
                    if (Store(this@GhostShieldVpnService).upstream ==
                        Upstream.SYSTEM
                    ) {
                        val (upstream, description) = resolveUpstream()
                        upstreamAddress = upstream
                        upstreamDescription = description
                    }
                }
            }
            networkCallback = callback
            cm.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(
                        NetworkCapabilities.NET_CAPABILITY_INTERNET
                    )
                    .build(),
                callback
            )
        } catch (e: Exception) {
            // Non-fatal: upstream stays as resolved at start.
        }
    }

    private fun unregisterNetworkCallback() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            networkCallback?.let { cm?.unregisterNetworkCallback(it) }
        } catch (e: Exception) {
            // Already unregistered.
        }
        networkCallback = null
    }

    // ---------------------------------------------------------- notification

    private fun startForegroundWithNotification() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // specialUse FGS type exists from Android 14; passing it
            // on Android 10-13 is undefined.
            startForeground(
                NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastNotificationMillis < 1000) return
        lastNotificationMillis = now
        try {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification())
        } catch (e: Exception) {
            // Notification is informational; blocking continues.
        }
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "GhostShield blocking status",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description =
                        "Shows while GhostShield is blocking trackers."
                    setShowBadge(false)
                }
            )
        }
        val blockedToday = try {
            Store(this).stats().blockedToday
        } catch (e: Exception) {
            0
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, GhostShieldVpnService::class.java)
                .setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val allowLastIntent = PendingIntent.getService(
            this, 3,
            Intent(this, GhostShieldVpnService::class.java)
                .setAction(ACTION_ALLOW_LAST),
            PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("GhostShield is blocking trackers")
            .setContentText(
                "$blockedToday blocked today · local VPN, DNS only"
            )
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            // Panic/off always reachable without opening the app,
            // plus one-tap allowlist for the most recent block —
            // the usual culprit when something just broke.
            .addAction(
                Notification.Action.Builder(
                    null, "Turn off", stopIntent
                ).build()
            )
            .addAction(
                Notification.Action.Builder(
                    null, "Allow last blocked", allowLastIntent
                ).build()
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.projectghostshield.app.START"
        const val ACTION_STOP = "com.projectghostshield.app.STOP"
        const val ACTION_ALLOW_LAST =
            "com.projectghostshield.app.ALLOW_LAST"
        private const val EXTRA_USER_INITIATED = "user_initiated"
        private const val EXTRA_TEST_MINUTES = "test_minutes"
        private const val VIRTUAL_DNS_V4 = "10.0.0.2"
        private const val VIRTUAL_DNS_V6 = "fd00::2"
        private const val FALLBACK_UPSTREAM = "1.1.1.1"
        private const val UPSTREAM_TIMEOUT_MS = 4000
        private const val MAX_FORWARD_THREADS = 64
        private const val MAX_QUEUED_QUERIES = 512
        private const val NOTIFICATION_ID = 1001
        private const val CHANNEL_ID = "ghostshield_blocking"
        private const val RECOVERY_NOTIFICATION_ID = 1002
        private const val RECOVERY_CHANNEL_ID = "ghostshield_recovery"
        private const val RECOVERY_TICK_MS = 15_000L
        private const val HEALTH_CHECK_INTERVAL_MS = 60_000L
        private const val HEALTH_CHECK_TIMEOUT_MS = 3_000
        private const val HEALTH_CHECK_DOMAIN = "example.com"

        @Volatile
        private var instance: GhostShieldVpnService? = null

        /**
         * Start blocking. [userInitiated] must be true only for an
         * explicit tap in the app — it clears safe mode. Boot/sticky
         * restarts pass false and respect automated recovery.
         * [testMinutes] > 0 = test mode: auto-off after that long.
         */
        fun start(
            context: Context,
            userInitiated: Boolean = false,
            testMinutes: Int = 0
        ) {
            val intent = Intent(context, GhostShieldVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_USER_INITIATED, userInitiated)
                .putExtra(EXTRA_TEST_MINUTES, testMinutes)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, GhostShieldVpnService::class.java)
                .setAction(ACTION_STOP)
            context.startService(intent)
        }

        /** Live-reload the filter set if the VPN is running. */
        fun reloadIfRunning() {
            instance?.reloadEngine()
        }

        val isRunning: Boolean
            get() = instance?.running == true
    }
}

/** Observable VPN status for the UI. Set only by the service (or by
 *  explicit prepare() checks in the UI), never inferred. */
object VpnState {
    @Volatile var status: VpnStatus = VpnStatus.OFF
        private set
    @Volatile var note: String? = null
        private set
    @Volatile var listener: (() -> Unit)? = null

    fun update(newStatus: VpnStatus, newNote: String?) {
        status = newStatus
        note = newNote
        listener?.invoke()
    }
}
