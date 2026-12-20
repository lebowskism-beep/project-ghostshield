package com.projectghostshield.app

/**
 * Slim model for the tracker/ad blocker. GhostShield's one job now:
 * block known tracker, ad, social-tracking and phone-telemetry domains
 * at DNS level via a local (on-device) VPN. No scanner, no audit,
 * no spam screening — those were removed on Andrew's direction.
 *
 * Honesty rules that survive the slimming:
 * - Language is always "blocks known X tracking endpoints", never
 *   "stops X spying". DNS filtering cannot see inside an app or stop
 *   first-party collection sent to the app's own servers.
 * - Stats are real counters only; unknown owner is "Other".
 * - Stale lists are labeled stale; bundled starter data is date-labeled.
 */

/** Blocking strength. Profiles differ by real list composition (see
 *  DefinitionsManager.coreFeedIdsFor) and set category defaults;
 *  category toggles then override until the profile is re-picked. */
enum class Profile(val label: String, val blurb: String) {
    BALANCED(
        "Balanced",
        "StevenBlack core list + ads, analytics and social-tracking " +
            "categories. Good default; rarely breaks apps."
    ),
    STRICT(
        "Strict",
        "HaGeZi Pro core list + every category, including phone-maker " +
            "telemetry. May break some social-app features."
    ),
    MAXIMUM(
        "Maximum",
        "HaGeZi Ultimate core list + every category + extended TikTok " +
            "list. Aggressive: expect to allowlist things that break."
    ),
    CUSTOM(
        "Custom",
        "You pick which core lists are active; category toggles below " +
            "still apply."
    )
}

/** Plain-language blocking categories. Each maps to real, maintained
 *  list data (Disconnect categories / HaGeZi native-tracker lists) and
 *  toggling one measurably changes the active filter set. Note the core
 *  lists already contain many ad/analytics domains, so turning a
 *  category off removes its dedicated coverage but does not unblock
 *  domains the core list also contains — the allowlist does that. */
enum class Category(val label: String, val blurb: String) {
    ADS(
        "Block ads",
        "Known advertising endpoints (Disconnect Advertising category)."
    ),
    ANALYTICS(
        "Block analytics & fingerprinting",
        "Usage-analytics and device-fingerprinting endpoints " +
            "(Disconnect Analytics + Fingerprinting categories)."
    ),
    SOCIAL(
        "Block social media tracking",
        "Known Meta/Facebook/Instagram, TikTok/ByteDance, Snap, X and " +
            "similar tracking endpoints (Disconnect Social category + " +
            "HaGeZi TikTok native list). May break social-app features; " +
            "it cannot stop what an app collects inside itself and " +
            "sends to its own servers."
    ),
    PHONE_TELEMETRY(
        "Block phone maker telemetry",
        "Samsung, Xiaomi, Huawei, OPPO/Realme and Vivo built-in " +
            "telemetry endpoints (HaGeZi native-tracker lists). May " +
            "affect OEM cloud/store features."
    )
}

/** Where allowed DNS queries are forwarded. Plain DNS (port 53):
 *  the chosen resolver sees the queries — that is how DNS works, and
 *  the UI says so. GhostShield itself sends them nowhere else. */
enum class Upstream(val label: String, val address: String?) {
    SYSTEM("System / network default", null),
    CLOUDFLARE("Cloudflare (1.1.1.1)", "1.1.1.1"),
    QUAD9("Quad9 (9.9.9.9)", "9.9.9.9"),
    GOOGLE("Google (8.8.8.8)", "8.8.8.8")
}

/** Why a domain was blocked, for honest stats attribution. */
enum class BlockSource(val label: String) {
    ADS("Ads"),
    ANALYTICS("Analytics & fingerprinting"),
    SOCIAL("Social media tracking"),
    PHONE_TELEMETRY("Phone maker telemetry"),
    CORE("Core blocklist"),
    CUSTOM("Your custom block list")
}

data class BlockDecision(
    val blocked: Boolean,
    val matchedDomain: String? = null,
    val source: BlockSource? = null,
    /** Owning company from Disconnect/native-list data, else "Other". */
    val owner: String = "Other",
    val allowlisted: Boolean = false
)

data class BlockStats(
    val blockedToday: Int,
    /** DNS queries handled today (allowed + blocked). Stays 0 while
     *  browsing = DNS is bypassing the filter. */
    val queriesToday: Int,
    val blockedTotal: Int,
    val topDomains: List<Pair<String, Int>>,
    val todayByOwner: List<Pair<String, Int>>,
    val todayBySource: List<Pair<String, Int>>,
    val lastBlockedDomain: String?,
    val lastBlockedMillis: Long
)

/** Live VPN status, shared between service and UI. Never guessed:
 *  every state is set by the service itself or by prepare() checks. */
enum class VpnStatus(val label: String) {
    OFF("Off"),
    STARTING("Starting…"),
    ON("Blocking"),
    REVOKED("Off — another VPN took over"),
    ERROR("Off — filter stopped (fail-open)"),

    /** Automated recovery paused blocking to protect connectivity /
     *  apps. Stays off until the user re-enables it. */
    PAUSED("Paused itself — tap to turn back on")
}

/** Animated ones-and-zeros strip under the header ("GHOST" in
 *  binary, rotating with a deterministic bit-flip shimmer).
 *  Pure logic so it is JVM-testable; the UI just sets text. */
object BinaryStrip {
    const val BASE = "0100011101001000010011110101001101010100"
    fun frame(tick: Int): String {
        val shift = ((tick % BASE.length) + BASE.length) % BASE.length
        val rotated = BASE.substring(shift) + BASE.substring(0, shift)
        val chars = rotated.toCharArray()
        // Deterministic shimmer: flip one bit per frame.
        val flip = ((tick * 7) % BASE.length + BASE.length) % BASE.length
        chars[flip] = if (chars[flip] == '0') '1' else '0'
        val grouped = String(chars).chunked(8).joinToString(" ")
        return "\u2591\u2592\u2593 $grouped \u2593\u2592\u2591"
    }
}
