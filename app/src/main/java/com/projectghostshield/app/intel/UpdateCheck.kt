package com.projectghostshield.app.intel

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Keep in sync with versionName in app/build.gradle.kts. */
const val APP_VERSION = "0.2.3"

data class ReleaseCheckResult(
    val state: State,
    val latestVersion: String? = null,
    val releaseUrl: String? = null,
    val message: String
) {
    enum class State { UPDATE_AVAILABLE, UP_TO_DATE, NO_RELEASES, FAILED }
}

/**
 * Checks GitHub Releases for a newer GhostShield build. Plain GET of a
 * public API endpoint; nothing about the device or user is sent beyond
 * the request itself. Never auto-installs — it only surfaces a link.
 * A 404 (repo or releases do not exist yet) is reported honestly.
 *
 * (The Have I Been Pwned checker that used to live here was removed
 * in the slimming: GhostShield blocks trackers and ads, nothing else.)
 */
object ReleaseChecker {

    const val REPO = "lebowskism-beep/project-ghostshield"
    const val ENDPOINT = "https://api.github.com/repos/$REPO/releases/latest"

    fun check(): ReleaseCheckResult {
        return try {
            val connection = URL(ENDPOINT).openConnection() as HttpURLConnection
            connection.connectTimeout = 15_000
            connection.readTimeout = 20_000
            connection.setRequestProperty("User-Agent", DefinitionsManager.USER_AGENT)
            connection.setRequestProperty("Accept", "application/vnd.github+json")
            try {
                when (val code = connection.responseCode) {
                    404 -> ReleaseCheckResult(
                        ReleaseCheckResult.State.NO_RELEASES,
                        message = "No GitHub release found yet for $REPO " +
                            "(the repository may not exist yet, or has no " +
                            "published releases). Nothing to update to."
                    )
                    in 200..299 -> {
                        val body = readCapped(connection, MAX_RESPONSE_BYTES)
                            ?: return ReleaseCheckResult(
                                ReleaseCheckResult.State.FAILED,
                                message = "Release check failed: response " +
                                    "larger than safety cap. Installed " +
                                    "version: $APP_VERSION."
                            )
                        val json = JSONObject(body)
                        val tag = json.optString("tag_name").removePrefix("v")
                        // Only ever open a URL on this repo; anything
                        // else from the API falls back to the hardcoded
                        // releases page.
                        val rawUrl = json.optString("html_url")
                        val url = if (rawUrl.startsWith(
                                "https://github.com/$REPO/"
                            )
                        ) {
                            rawUrl
                        } else {
                            "https://github.com/$REPO/releases"
                        }
                        if (tag.isEmpty()) {
                            ReleaseCheckResult(
                                ReleaseCheckResult.State.FAILED,
                                releaseUrl = url,
                                message = "The latest GitHub release has " +
                                    "no version tag, so GhostShield can't " +
                                    "tell whether it's newer. Installed " +
                                    "version: $APP_VERSION."
                            )
                        } else if (isNewer(tag, APP_VERSION)) {
                            ReleaseCheckResult(
                                ReleaseCheckResult.State.UPDATE_AVAILABLE,
                                latestVersion = tag,
                                releaseUrl = url,
                                message = "GhostShield $tag is available " +
                                    "(you have $APP_VERSION). Download and " +
                                    "install it yourself from the release page " +
                                    "— GhostShield never auto-installs."
                            )
                        } else {
                            ReleaseCheckResult(
                                ReleaseCheckResult.State.UP_TO_DATE,
                                latestVersion = tag,
                                releaseUrl = url,
                                message = if (tag == APP_VERSION) {
                                    "You have the latest release " +
                                        "($APP_VERSION)."
                                } else {
                                    "Latest published release is $tag, " +
                                        "which is older than your " +
                                        "installed $APP_VERSION — nothing " +
                                        "to update to."
                                }
                            )
                        }
                    }
                    else -> ReleaseCheckResult(
                        ReleaseCheckResult.State.FAILED,
                        message = "Release check failed (HTTP $code). " +
                            "Your installed version is $APP_VERSION."
                    )
                }
            } finally {
                connection.disconnect()
            }
        } catch (e: Exception) {
            ReleaseCheckResult(
                ReleaseCheckResult.State.FAILED,
                message = "Release check failed (${e.message ?: "network error"}). " +
                    "You may be offline. Installed version: $APP_VERSION."
            )
        }
    }

    private const val MAX_RESPONSE_BYTES = 256 * 1024

    /** Reads at most [cap] bytes; null if the response exceeds the cap. */
    private fun readCapped(
        connection: HttpURLConnection,
        cap: Int
    ): String? {
        connection.inputStream.use { input ->
            val buffer = ByteArray(16 * 1024)
            val out = java.io.ByteArrayOutputStream()
            var total = 0
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > cap) return null
                out.write(buffer, 0, read)
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }
    }

    /** Numeric dotted-version comparison; non-numeric parts count as 0. */
    fun isNewer(candidate: String, current: String): Boolean {
        val a = candidate.split('.').map { it.takeWhile { c -> c.isDigit() }.toIntOrNull() ?: 0 }
        val b = current.split('.').map { it.takeWhile { c -> c.isDigit() }.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(a.size, b.size)) {
            val x = a.getOrElse(i) { 0 }
            val y = b.getOrElse(i) { 0 }
            if (x != y) return x > y
        }
        return false
    }
}
