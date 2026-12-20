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
            store.lastStatusNote = null
            VpnState.update(VpnStatus.ON, statusNote())
            updateNotification(force = true)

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
        for (qname in query.qnames) {
            val decision = currentEngine.decide(qname)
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
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .addAction(
                Notification.Action.Builder(
                    null, "Stop", stopIntent
                ).build()
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.projectghostshield.app.START"
        const val ACTION_STOP = "com.projectghostshield.app.STOP"
        private const val VIRTUAL_DNS_V4 = "10.0.0.2"
        private const val VIRTUAL_DNS_V6 = "fd00::2"
        private const val FALLBACK_UPSTREAM = "1.1.1.1"
        private const val UPSTREAM_TIMEOUT_MS = 4000
        private const val MAX_FORWARD_THREADS = 64
        private const val MAX_QUEUED_QUERIES = 512
        private const val NOTIFICATION_ID = 1001
        private const val CHANNEL_ID = "ghostshield_blocking"

        @Volatile
        private var instance: GhostShieldVpnService? = null

        fun start(context: Context) {
            val intent = Intent(context, GhostShieldVpnService::class.java)
                .setAction(ACTION_START)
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
