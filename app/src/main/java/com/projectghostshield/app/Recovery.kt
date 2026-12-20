package com.projectghostshield.app

/**
 * Automated recovery — pure decision logic, no Android imports, so
 * every threshold is JVM-testable (tests/GhostShieldJvmTest.kt).
 *
 * Andrew's rule: GhostShield must not break his apps, and if it ever
 * might, it should get out of the way by itself. Three guards:
 *
 * 1. Watchdog: periodic DNS health checks while blocking. Repeated
 *    failure -> limited self-heal attempts (re-resolve upstream,
 *    rebuild filter) with backoff -> then pause blocking entirely
 *    (fail-open) and tell the user. Never a silent restart loop.
 * 2. Crash-loop safe mode: if the service keeps dying abnormally,
 *    stop auto-restarting; next launch is OFF with a plain
 *    explanation and one-tap re-enable.
 * 3. Blocked-rate spike fallback: if an abnormal share of queries is
 *    suddenly blocked (the signature of a bad list update), drop to
 *    Balanced, or pause if already on Balanced.
 *
 * Honest limits: these guards see DNS health, crash markers, and
 * aggregate block rates. They cannot see inside an app, so they
 * cannot detect every breakage (e.g. one app feature depending on
 * one blocked endpoint). The user's off switch — in-app, in the
 * notification, and in Android's VPN settings — remains the ultimate
 * recovery, and uninstalling removes GhostShield completely.
 */

/** What the watchdog decided after one health check. */
enum class WatchdogAction {
    /** Healthy, or failures below threshold: keep blocking. */
    NONE,

    /** Try to fix it in place (re-resolve upstream, rebuild filter),
     *  then wait [WatchdogDecision.backoffMillis] before re-checking. */
    SELF_HEAL,

    /** Give up: tear the VPN down (fail-open), stay off until the
     *  user turns blocking back on. */
    PAUSE
}

data class WatchdogDecision(
    val action: WatchdogAction,
    val consecutiveFailures: Int,
    val healAttemptsUsed: Int,
    val backoffMillis: Long = 0L
)

/**
 * Watchdog state machine. Feed it one health-check result at a time.
 *
 * Defaults are deliberately patient: a check runs about once a
 * minute, [failureThreshold] consecutive failures (so ~3 minutes of
 * genuinely broken DNS on a validated network) trigger a self-heal,
 * and only after [maxHealAttempts] heals also fail does it pause.
 * A single success resets everything. Worst case from "DNS breaks"
 * to "GhostShield paused itself" is roughly 3 + 0.5 + 3 + 2 + 3
 * minutes; the common transient (Wi-Fi handover, captive portal)
 * never gets near pausing. Checks are skipped entirely when the
 * network itself is not validated (airplane mode, no signal) — the
 * service handles that, this machine only sees real results.
 */
class Watchdog(
    private val failureThreshold: Int = DEFAULT_FAILURE_THRESHOLD,
    private val maxHealAttempts: Int = DEFAULT_MAX_HEAL_ATTEMPTS
) {
    private var consecutiveFailures = 0
    private var healAttemptsUsed = 0

    fun onCheckResult(healthy: Boolean): WatchdogDecision {
        if (healthy) {
            consecutiveFailures = 0
            healAttemptsUsed = 0
            return WatchdogDecision(WatchdogAction.NONE, 0, 0)
        }
        consecutiveFailures++
        if (consecutiveFailures < failureThreshold) {
            return WatchdogDecision(
                WatchdogAction.NONE, consecutiveFailures, healAttemptsUsed
            )
        }
        // Threshold reached. Heal if attempts remain, else pause.
        return if (healAttemptsUsed < maxHealAttempts) {
            healAttemptsUsed++
            consecutiveFailures = 0
            WatchdogDecision(
                WatchdogAction.SELF_HEAL,
                consecutiveFailures,
                healAttemptsUsed,
                backoffMillis = backoffFor(healAttemptsUsed)
            )
        } else {
            WatchdogDecision(
                WatchdogAction.PAUSE, consecutiveFailures, healAttemptsUsed
            )
        }
    }

    fun reset() {
        consecutiveFailures = 0
        healAttemptsUsed = 0
    }

    companion object {
        const val DEFAULT_FAILURE_THRESHOLD = 3
        const val DEFAULT_MAX_HEAL_ATTEMPTS = 2

        /** Backoff before the next check after heal attempt [attempt]
         *  (1-based): 30s, then 2min, capped. */
        fun backoffFor(attempt: Int): Long = when {
            attempt <= 1 -> 30_000L
            attempt == 2 -> 120_000L
            else -> 300_000L
        }
    }
}

/**
 * Crash-loop detection over abnormal-termination timestamps.
 *
 * The service persists a "session running" marker (committed to disk)
 * when blocking starts and clears it on every clean stop. If a new
 * process finds the marker still set, the previous session ended
 * abnormally — crash, OEM kill, or force-stop while running. Three
 * of those inside [windowMillis] is a loop, not bad luck: safe mode.
 * (A single OEM battery-kill must never punish the user, hence 3.)
 */
object CrashLoop {
    const val DEFAULT_WINDOW_MS = 10 * 60_000L
    const val DEFAULT_THRESHOLD = 3

    /** Timestamps inside the window ending at [now], oldest first. */
    fun prune(
        timestamps: List<Long>,
        now: Long,
        windowMillis: Long = DEFAULT_WINDOW_MS
    ): List<Long> = timestamps.filter { now - it in 0..windowMillis }
        .sorted()

    fun isLooping(
        timestamps: List<Long>,
        now: Long,
        windowMillis: Long = DEFAULT_WINDOW_MS,
        threshold: Int = DEFAULT_THRESHOLD
    ): Boolean = prune(timestamps, now, windowMillis).size >= threshold
}

/**
 * Blocked-rate spike detection: the signature of a bad list update
 * (or a profile far too aggressive for this phone) is a large share
 * of ALL queries suddenly being blocked across many distinct domains.
 *
 * Conservative by design, because Andrew does not want false alarms
 * pausing his protection — or worse, training him to ignore it:
 * - at least [minQueries] queries in the window (no small-sample noise),
 * - at least [blockedRatioThreshold] of them blocked (normal tracker
 *   blocking is far below this; even Maximum rarely exceeds ~60%),
 * - at least [minDistinctBlockedDomains] distinct blocked domains
 *   (one tracker-heavy app retrying one domain is not breakage).
 *
 * Queries are aggregated into one-minute buckets so memory is bounded
 * regardless of query volume. Not thread-safe: the service feeds it
 * from the single TUN read thread and evaluates on the watchdog
 * thread under the same lock — see GhostShieldVpnService.
 */
class SpikeMonitor(
    private val windowMillis: Long = DEFAULT_WINDOW_MS,
    private val minQueries: Int = DEFAULT_MIN_QUERIES,
    private val blockedRatioThreshold: Double = DEFAULT_RATIO,
    private val minDistinctBlockedDomains: Int = DEFAULT_MIN_DISTINCT
) {
    private class Bucket(val minuteStart: Long) {
        var total = 0
        var blocked = 0
        val distinctBlocked = HashSet<String>()
    }

    private val buckets = ArrayDeque<Bucket>()

    fun record(blocked: Boolean, domain: String?, now: Long) {
        val minuteStart = now - (now % BUCKET_MS)
        val bucket = buckets.lastOrNull()?.takeIf {
            it.minuteStart == minuteStart
        } ?: Bucket(minuteStart).also { buckets.addLast(it) }
        bucket.total++
        if (blocked) {
            bucket.blocked++
            if (domain != null &&
                bucket.distinctBlocked.size < MAX_DISTINCT_TRACKED
            ) {
                bucket.distinctBlocked += domain
            }
        }
        prune(now)
    }

    /** Snapshot for tests/diagnostics: (total, blocked, distinct). */
    fun snapshot(now: Long): Triple<Int, Int, Int> {
        prune(now)
        var total = 0
        var blocked = 0
        val distinct = HashSet<String>()
        for (bucket in buckets) {
            total += bucket.total
            blocked += bucket.blocked
            distinct += bucket.distinctBlocked
        }
        return Triple(total, blocked, distinct.size)
    }

    fun isSpiking(now: Long): Boolean {
        val (total, blocked, distinct) = snapshot(now)
        if (total < minQueries) return false
        if (distinct < minDistinctBlockedDomains) return false
        return blocked.toDouble() / total.toDouble() >=
            blockedRatioThreshold
    }

    fun reset() = buckets.clear()

    private fun prune(now: Long) {
        while (buckets.isNotEmpty() &&
            now - buckets.first().minuteStart > windowMillis
        ) {
            buckets.removeFirst()
        }
    }

    companion object {
        const val DEFAULT_WINDOW_MS = 5 * 60_000L
        const val DEFAULT_MIN_QUERIES = 300
        const val DEFAULT_RATIO = 0.85
        const val DEFAULT_MIN_DISTINCT = 20
        private const val BUCKET_MS = 60_000L
        private const val MAX_DISTINCT_TRACKED = 500
    }
}

/** What automated recovery did, for the log + Recovery screen. */
enum class RecoveryEventType(val label: String) {
    WATCHDOG_PAUSED("Protection paused itself — connection problem"),
    WATCHDOG_HEALED("Connection problem fixed automatically"),
    SAFE_MODE("Safe mode — repeated crashes"),
    SPIKE_DROPPED_TO_BALANCED("Dropped to Balanced — unusual blocking"),
    SPIKE_PAUSED("Protection paused itself — unusual blocking"),
    TEST_MODE_ENDED("Test mode finished")
}

data class RecoveryEvent(
    val type: RecoveryEventType,
    val atMillis: Long,
    val detail: String
)
