package dev.cluvex.zedsecure.ui.platform

import androidx.compose.runtime.staticCompositionLocalOf
import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.data.update.UpdateInfo
import dev.cluvex.zedsecure.data.update.Distribution
import dev.cluvex.zedsecure.data.update.GitHubReleases

data class LiveStats(

    val cpuPercent: Float? = null,

    val coreCount: Int = 1,

    val memoryBytes: Long? = null,

    val threads: Int? = null,

    val tempC: Float? = null,

    val thermalHeadroom: Float? = null,

    val batteryPercent: Int? = null,
    val charging: Boolean = false,

    val currentMilliAmps: Int? = null,

    val thermalStatus: Int? = null,

    val processUptimeMs: Long? = null,
)

interface Platform {
    fun copyToClipboard(text: String)
    fun readClipboard(): String?
    fun shareText(text: String)

    /** Whether this platform can upload logs to the user's own log receiver. */
    val supportsLogUpload: Boolean get() = false

    /** Uploads [text] and returns the code to share, or null on failure. */
    suspend fun uploadLog(text: String): String? = null
    fun openUri(url: String)

    fun toast(message: String)

    fun shareFiles(files: List<Pair<String, ByteArray>>) {}

    fun liveStats(): LiveStats = LiveStats()

    val isComputer: Boolean get() = false

    fun cryptoAcceleration(): String = ""

    fun installedApps(): List<InstalledApp> = emptyList()

    fun appIcon(packageName: String): ByteArray? = null

    fun scanQrCode(onResult: (String?) -> Unit) { onResult(null) }

    fun scanQrFromImage(onResult: (String?) -> Unit) { onResult(null) }

    val supportsQrScan: Boolean get() = false

    val supportsSystemProxy: Boolean get() = false


    /** Whether the prebuilt Aether Android binary can run here (API 29+). */
    val supportsAether: Boolean get() = false

    val supportsTun: Boolean get() = true

    val choosesTunEngine: Boolean get() = true

    val supportsNetworkTypeRules: Boolean get() = false

    val automaticRendering: AutomaticRendering? get() = null

    fun lanIpv4Addresses(): List<String> = emptyList()

    val supportsPerAppProxy: Boolean get() = false

    val adminAccess: AdminAccess? get() = null

    val supportsDynamicColor: Boolean get() = false

    val geoAssets: GeoAssets? get() = null

    suspend fun pickFileBytes(): FilePick? = null

    val isIgnoringBatteryOptimizations: Boolean get() = true

    val supportsBatteryOptimization: Boolean get() = false

    fun openBatteryOptimizationSettings() {}

    val distribution: Distribution get() = Distribution.GitHub
    val supportsAppUpdates: Boolean get() = true

    val deviceAbis: List<String> get() = emptyList()

    val installedVersionCode: Int? get() = null

    fun startUpdate(info: UpdateInfo) {
        val url = info.downloadUrl
        if (distribution == Distribution.PlayStore || url == null) openStorePage() else openUri(url)
    }

    fun openStorePage() {
        openUri(
            if (distribution == Distribution.PlayStore) dev.cluvex.zedsecure.data.update.PlayStore.WEB_URL
            else GitHubReleases.PROJECT_URL,
        )
    }
}

enum class AutomaticRendering { Gpu, SoftwareWindows, SoftwareNvidiaWayland }

interface AdminAccess {
    val remembered: Boolean

    fun setRemembered(on: Boolean): Result<Unit>
}

data class FilePick(val name: String, val bytes: ByteArray)

data class InstalledApp(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val iconPng: ByteArray? = null,
)

val LocalPlatform = staticCompositionLocalOf<Platform> {
    error("LocalPlatform not provided — wrap the UI in a Platform provider")
}