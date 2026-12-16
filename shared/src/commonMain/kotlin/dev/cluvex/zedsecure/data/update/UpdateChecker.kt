package dev.cluvex.zedsecure.data.update

import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.httpGetViaSocks
import dev.cluvex.zedsecure.platform.httpJson
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

object PlayStore {
    const val PACKAGE = "com.rdx.vpn"

    const val MARKET_URL = "market://details?id=$PACKAGE"
    const val WEB_URL = "https://play.google.com/store/apps/details?id=$PACKAGE"

    fun listingUrl(lang: String): String = "$WEB_URL&hl=$lang"

    const val SIGNING_CERT_SHA256 = "4a54234609158a2cbb07b30f024751c236dbcf55242aed7b0fd1cd3a7d0d98ec"
}

enum class Distribution { PlayStore, GitHub }

object GitHubReleases {
    const val REPO = "Hosin-rd-x/RdxVpn"

    const val PROJECT_URL = "https://github.com/$REPO"

    const val LATEST_URL = "$PROJECT_URL/releases/latest"

    private const val RELEASES_API = "https://api.github.com/repos/$REPO/releases"
    const val LATEST_API = "$RELEASES_API/latest"

    fun apiFor(version: String): String = if (AppInfo.isBeta(version)) RELEASES_API else LATEST_API
}

data class UpdateInfo(
    val versionName: String,
    val releaseNotes: String,
    val downloadUrl: String? = null,
    val versionCode: Int? = null,
    val sha256: String? = null,
    val isApk: Boolean = false,
) {
    fun isNewerThan(installedName: String, installedCode: Int?): Boolean {
        val order = UpdateChecker.compareVersions(versionName, installedName)
        if (versionCode == null || installedCode == null) return order > 0
        return order >= 0 && versionCode > installedCode
    }

    val reminderKey: String get() = versionCode?.let { "$versionName#$it" } ?: versionName

    fun snoozed(key: String, dismissedAt: Long, now: Long): Boolean =
        key == reminderKey && dismissedAt > 0 && now - dismissedAt in 0L until NudgePolicy.UPDATE_CHECK_INTERVAL_MS
}

object UpdateChecker {
    private const val BROWSER_UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
            "Chrome/124.0.0.0 Safari/537.36"

    private val VERSION_ANCHOR = Regex("""\[\[\["([0-9][0-9A-Za-z._\- ]{0,31})"]],\[\[\[""")

    private const val NOTES_ANCHOR = "[null,[null,\""

    private const val NOTES_WINDOW = 8_000

    suspend fun fetchLatest(
        distribution: Distribution,
        abis: List<String>,
        socksPort: Int?,
        lang: String,
        installedCode: Int? = null,
    ): UpdateInfo? = when (distribution) {
        Distribution.PlayStore -> fetchFromPlay(socksPort, lang)
        Distribution.GitHub -> fetchFromGitHub(abis, socksPort, installedCode)
    }

    private suspend fun fetchFromGitHub(abis: List<String>, socksPort: Int?, installedCode: Int?): UpdateInfo? = runCatching {
        val response = httpJson(
            method = "GET",
            url = GitHubReleases.apiFor(AppInfo.versionName),
            headers = mapOf(
                "Accept" to "application/vnd.github+json",
                "User-Agent" to AppInfo.userAgent,
                "X-GitHub-Api-Version" to "2022-11-28",
            ),
            body = null,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
            socksPort = socksPort,
        )
        if (response.code !in 200..299) return@runCatching null
        selectGitHubRelease(response.body, abis, AppInfo.versionName, installedCode)
    }.getOrNull()

    private val releaseJson = Json { ignoreUnknownKeys = true; isLenient = true }

    private val releaseTag = Regex("""[vV]?(\d+(?:\.\d+)+(?:-beta\.\d+)?)""")
    private val codeMarker = Regex("""<!--\s*rdx-version-code:\s*(\d+)\s*-->""")
    private val digest = Regex("""sha256:([0-9a-fA-F]{64})""")

    private fun JsonObject.text(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.flag(key: String) = (this[key] as? JsonPrimitive)?.booleanOrNull == true

    fun selectGitHubRelease(
        body: String,
        abis: List<String>,
        installedName: String,
        installedCode: Int?,
    ): UpdateInfo? {
        val root = releaseJson.parseToJsonElement(body)
        if (!AppInfo.isBeta(installedName)) {
            val latest = root as? JsonObject ?: return null
            return parseRelease(latest, abis)?.takeUnless { AppInfo.isBeta(it.versionName) }
        }
        // The releases feed can include drafts, other channels, and builds for other devices.
        val releases = root as? JsonArray ?: return null
        val candidates = releases.filterIsInstance<JsonObject>().mapNotNull { parseRelease(it, abis) }
            .filter { abis.isEmpty() || it.isApk }
        // Return a current/older build when up to date, not a network failure.
        val updates = candidates.filter { it.isNewerThan(installedName, installedCode) }
        return updates.ifEmpty { candidates }.maxWithOrNull { a, b ->
            val order = compareVersions(a.versionName, b.versionName)
            if (order != 0) order else compareValues(a.versionCode, b.versionCode)
        }
    }

    fun parseGitHubRelease(body: String, abis: List<String>): UpdateInfo? {
        val root = releaseJson.parseToJsonElement(body) as? JsonObject ?: return null
        return parseRelease(root, abis)
    }

    private fun parseRelease(root: JsonObject, abis: List<String>): UpdateInfo? {
        if (root.flag("draft")) return null
        val version = releaseTag.matchEntire(root.text("tag_name") ?: return null)?.groupValues?.get(1) ?: return null
        if (root.flag("prerelease") && !AppInfo.isBeta(version)) return null
        val notes = root.text("body").orEmpty()
        val code = codeMarker.find(notes)?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it > 0 }
        val assets = (root["assets"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        // Our universal APK contains only ARM libraries, never x86.
        val arm = abis.filter { it == "arm64-v8a" || it == "armeabi-v7a" }
        val compatible = if (arm.isEmpty()) abis else abis + "universal"
        val apk = compatible.firstNotNullOfOrNull { abi ->
            assets.firstOrNull {
                it.text("name") == "RdxVpn-$version-$abi.apk" && !it.text("browser_download_url").isNullOrBlank()
            }
        }
        return UpdateInfo(
            versionName = version,
            releaseNotes = releaseNotesFrom(notes),
            downloadUrl = apk?.text("browser_download_url") ?: root.text("html_url") ?: GitHubReleases.LATEST_URL,
            versionCode = code,
            sha256 = digest.matchEntire(apk?.text("digest").orEmpty())?.groupValues?.get(1)?.lowercase(),
            isApk = apk != null,
        )
    }

    fun releaseNotesFrom(markdown: String): String {
        // Our Persian release bodies put the changes under "### What's new";
        // older bodies are plain prose, so fall back to the whole body
        // instead of showing an empty changelog.
        val start = markdown.indexOf(WHATS_NEW)
        val section = if (start < 0) {
            markdown.substringBefore("\n<sub>")
        } else {
            markdown.substring(start + WHATS_NEW.length).substringBefore("\n<sub>").substringBefore("\n### ")
        }
        return cleanNotes(section)
    }

    private fun cleanNotes(section: String): String {
        return section.lines()
            .map { line ->
                line.trim()
                    .replace(Regex("""\[([^\]]+)]\([^)]*\)"""), "$1")
                    .replace("**", "")
                    .replace("`", "")
                    .replace(Regex("<[^>]*>"), "")
                    .let { if (it.startsWith("- ") || it.startsWith("* ")) "• " + it.substring(2) else it }
            }
            .filterNot { it.startsWith("Automated build") }
            .joinToString("\n")
            .replace(Regex("\n{3,}"), "\n\n")
            .trim()
    }

    private const val WHATS_NEW = "### What's new"

    private suspend fun fetchFromPlay(socksPort: Int?, lang: String): UpdateInfo? = runCatching {
        val html = httpGetViaSocks(
            url = PlayStore.listingUrl(lang),
            socksPort = socksPort,
            userAgent = BROWSER_UA,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
        )
        parse(html)
    }.getOrNull()

    internal fun parse(html: String): UpdateInfo? {
        val version = VERSION_ANCHOR.find(html) ?: return null
        val name = version.groupValues[1].trim().ifBlank { return null }
        val from = version.range.last + 1
        val window = html.substring(from, minOf(from + NOTES_WINDOW, html.length))
        val notesAt = window.indexOf(NOTES_ANCHOR)

        val notes = if (notesAt < 0) "" else {
            htmlToPlainText(readJsString(window, notesAt + NOTES_ANCHOR.length))
        }
        return UpdateInfo(versionName = name, releaseNotes = notes)
    }

    fun compareVersions(a: String, b: String): Int {
        // 3.8.27 beta: "3.8.27-beta.1" is lower than "3.8.27" (pre-release suffix),
        // so a beta never counts as newer than the stable build of the same number.
        val (coreA, preA) = splitPre(a)
        val (coreB, preB) = splitPre(b)
        val x = numericSegments(coreA)
        val y = numericSegments(coreB)
        for (i in 0 until maxOf(x.size, y.size)) {
            val d = x.getOrElse(i) { 0 }.compareTo(y.getOrElse(i) { 0 })
            if (d != 0) return d
        }
        return when {
            preA == null && preB == null -> 0
            preA == null -> 1
            preB == null -> -1
            else -> {
                val px = numericSegments(preA)
                val py = numericSegments(preB)
                var r = 0
                for (i in 0 until maxOf(px.size, py.size)) {
                    val d = px.getOrElse(i) { 0 }.compareTo(py.getOrElse(i) { 0 })
                    if (d != 0) { r = d; break }
                }
                r
            }
        }
    }

    private fun splitPre(v: String): Pair<String, String?> {
        val t = v.trim().removePrefix("v").removePrefix("V")
        val i = t.indexOf('-')
        return if (i < 0) t to null else t.substring(0, i) to t.substring(i + 1)
    }

    private fun numericSegments(v: String): List<Int> =
        Regex("\\d+").findAll(v).map { it.value.toIntOrNull() ?: 0 }.toList()

    private fun readJsString(s: String, start: Int): String {
        val out = StringBuilder()
        var i = start
        while (i < s.length) {
            val c = s[i]
            if (c == '"') break
            if (c != '\\' || i + 1 >= s.length) {
                out.append(c)
                i++
                continue
            }
            when (val esc = s[i + 1]) {
                'u' -> {
                    val code = if (i + 6 <= s.length) s.substring(i + 2, i + 6).toIntOrNull(16) else null
                    if (code != null) {
                        out.append(code.toChar())
                        i += 6
                    } else {
                        out.append(esc)
                        i += 2
                    }
                }
                'n' -> { out.append('\n'); i += 2 }
                't' -> { out.append('\t'); i += 2 }
                'r' -> i += 2
                else -> { out.append(esc); i += 2 }
            }
        }
        return out.toString()
    }

    private fun htmlToPlainText(raw: String): String = raw
        .replace(Regex("(?i)<br\\s*/?>"), "\n")
        .replace(Regex("(?i)</(p|div|li)>"), "\n")
        .replace(Regex("(?i)<li[^>]*>"), "• ")
        .replace(Regex("<[^>]*>"), "")
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
        .replace(Regex("[ \t]+\n"), "\n")
        .replace(Regex("\n{3,}"), "\n\n")
        .trim()
}

object NudgePolicy {
    const val UPDATE_CHECK_INTERVAL_MS = 12L * 60 * 60 * 1000

    const val RATE_INTERVAL_MS = 24L * 60 * 60 * 1000

    const val RATE_MIN_CONNECTIONS = 5
}