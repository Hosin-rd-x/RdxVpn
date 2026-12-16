package dev.cluvex.zedsecure.update

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.text.format.Formatter
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.core.content.FileProvider
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.domain.model.ConnectionState
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.lang.ref.WeakReference
import java.net.InetSocketAddress
import java.net.Proxy
import java.security.MessageDigest
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request

internal fun betaTransferClient(state: ConnectionState, port: Int?): OkHttpClient {
    val builder = OkHttpClient.Builder().followSslRedirects(false)
    if (state == ConnectionState.Connected && port != null && port in 1..65535) {
        builder.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
    }
    return builder.build()
}

object BetaInstaller {
    private val sumLine = Regex("""([a-fA-F0-9]{64})[ \t]+\*?([^\s]+)""")
    private val release = Regex("""/Hosin-rd-x/RdxVpn/releases/download/[^/]+/[^/]+\.apk""", RegexOption.IGNORE_CASE)

    private data class Asset(val url: String, val version: String, val code: Int?, val sha256: String?)

    private fun Transfer.expectedHash(url: HttpUrl): String {
        require(url.isHttps && url.host == "github.com" && release.matches(url.encodedPath))
        val supplied = asset.sha256?.trim()?.lowercase()?.removePrefix("sha256:")
        if (!supplied.isNullOrEmpty()) {
            require(Regex("[0-9a-f]{64}").matches(supplied))
            return supplied
        }
        val sums = requireNotNull(url.resolve("SHA256SUMS-android.txt"))
        return fetch(Request.Builder().url(sums).build()).use { response ->
            if (response.code != 200) throw IOException()
            val text = response.peekBody(65537L).use { body ->
                require(body.contentLength() <= 65536L)
                body.string()
            }
            text.lineSequence().mapNotNull { sumLine.matchEntire(it) }
                .single { it.groupValues[2] == url.pathSegments.last() }.groupValues[1].lowercase()
        }
    }

    private val contentRange = Regex("""bytes ([0-9]+)-([0-9]+)/([0-9]+)""")
    private const val LIMIT = 512L * 1024 * 1024
    private val worker = Executors.newSingleThreadExecutor()
    private var current: Transfer? = null // owned by the main thread
    private var shown = WeakReference<AlertDialog>(null)

    private enum class Phase { PREPARING, DOWNLOADING, CHECKING, READY, FAILED, INVALID, CANCELLED }
    private data class Status(
        val phase: Phase, val bytes: Long = 0, val total: Long = -1, val speed: Long = 0,
        val apk: File? = null,
    )

    // Only one writer, even if a cancelled HTTP request is still unwinding. No Activity here.
    private class Transfer(val app: Context, val asset: Asset) : Runnable {
        // Snapshot the route on first fetch; retries get a new Transfer and connection pool.
        private val client by lazy(LazyThreadSafetyMode.NONE) {
            betaTransferClient(VpnManager.status.value.state, VpnManager.activeSocksPort)
        }
        val state = MutableStateFlow(Status(Phase.PREPARING))
        @Volatile private var call: Call? = null
        @Volatile var cancelled = false
            private set

        fun cancel() {
            cancelled = true
            call?.cancel()
            state.value = Status(Phase.CANCELLED)
        }

        fun fetch(request: Request): okhttp3.Response {
            val next = client.newCall(request)
            call = next
            check(!cancelled)
            return next.execute()
        }

        override fun run() {
            try {
                val url = asset.url.toHttpUrl()
                val hash = expectedHash(url)
                check(!cancelled)
                val dir = File(app.cacheDir, "rdx-update").apply { mkdirs() }
                val apk = File(dir, "$hash.apk")
                val part = File(app.cacheDir, "$hash.rdx-part.apk")
                app.cacheDir.listFiles()?.filter { it.name.endsWith(".rdx-part.apk") && it != part }?.forEach { it.delete() }
                dir.listFiles()?.filter { it != apk }?.forEach { it.delete() }
                if (!apk.exists()) {
                    try {
                        download(url, part)
                    } catch (e: IllegalArgumentException) {
                        // Never retry an invalid range against the same partial file.
                        part.delete()
                        throw e
                    }
                }
                check(!cancelled)
                val candidate = if (apk.exists()) apk else part
                state.value = Status(Phase.CHECKING, candidate.length(), candidate.length())
                try {
                    verify(app, candidate, hash, asset.code, asset.version)
                } catch (e: Exception) {
                    candidate.delete()
                    throw e
                }
                check(!cancelled)
                if (candidate != apk && !candidate.renameTo(apk)) throw IOException()
                state.value = Status(Phase.READY, apk.length(), apk.length(), apk = apk)
            } catch (e: Exception) {
                state.value = Status(if (e is IOException) Phase.FAILED else Phase.INVALID)
            } finally {
                call = null
                if (cancelled) state.value = Status(Phase.CANCELLED)
            }
        }

        private fun download(url: HttpUrl, part: File) {
            val offset = part.length()
            val request = Request.Builder().url(url).header("Accept-Encoding", "identity")
            if (offset > 0) request.header("Range", "bytes=$offset-")
            fetch(request.build()).use { response ->
                // Process death after the last byte: verify the existing file rather than append.
                if (response.code == 416 && offset > 0) return
                val body = response.body ?: throw IOException()
                val append = response.code == 206 && offset > 0
                val total = when {
                    append -> {
                        val range = contentRange.matchEntire(response.header("Content-Range").orEmpty())
                            ?: throw IllegalArgumentException("Invalid Content-Range")
                        val (first, last, total) = range.groupValues.drop(1).map { it.toLong() }
                        require(first == offset && last == total - 1 && total > offset)
                        require(body.contentLength() < 0 || body.contentLength() == total - offset)
                        total
                    }
                    response.code == 200 -> body.contentLength() // Server ignored Range: truncate.
                    else -> throw IOException()
                }
                require(total <= LIMIT)
                var bytes = if (append) offset else 0L
                var previous = bytes
                var tick = SystemClock.elapsedRealtime()
                state.value = Status(Phase.DOWNLOADING, bytes, total)
                val buffer = ByteArray(65536)
                val input = body.byteStream()
                FileOutputStream(part, append).use { output ->
                    while (true) {
                        check(!cancelled)
                        val n = input.read(buffer)
                        if (n == -1) break
                        bytes += n
                        require(bytes <= LIMIT && (total < 0 || bytes <= total))
                        output.write(buffer, 0, n)
                        val now = SystemClock.elapsedRealtime()
                        if (now - tick >= 400) {
                            state.value = Status(Phase.DOWNLOADING, bytes, total, (bytes - previous) * 1000 / (now - tick))
                            previous = bytes
                            tick = now
                        }
                    }
                }
                if (total >= 0 && bytes != total) throw IOException()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun verify(app: Context, file: File, hash: String, expectedCode: Int?, expectedName: String) {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val n = input.read(buffer)
                if (n == -1) break
                digest.update(buffer, 0, n)
            }
        }
        require(digest.digest().joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } == hash)

        val pm = app.packageManager
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
        val incoming = requireNotNull(pm.getPackageArchiveInfo(file.absolutePath, flags))
        require(incoming.packageName == app.packageName && incoming.versionName == expectedName)
        val installed = pm.getPackageInfo(app.packageName, flags)
        fun PackageInfo.code() = if (Build.VERSION.SDK_INT >= 28) longVersionCode else versionCode.toLong()
        val actual = incoming.code()
        val installedCode = installed.code()
        require(actual > installedCode && (expectedCode == null || actual == expectedCode.toLong()))

        // Match the complete set of current signers, not a certificate in the rotation history.
        fun PackageInfo.currentSigners() = if (Build.VERSION.SDK_INT >= 28) {
            signingInfo?.apkContentsSigners.orEmpty().toSet()
        } else signatures.orEmpty().toSet()
        val signers = incoming.currentSigners()
        require(signers.isNotEmpty() && signers == installed.currentSigners())
    }

    // Called only from a foreground button. Returning from Settings never starts an install.
    private fun requestInstall(activity: Activity, file: File): Boolean {
        if (Build.VERSION.SDK_INT >= 26 && !activity.packageManager.canRequestPackageInstalls()) {
            activity.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activity.packageName}")))
            return false
        }
        val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", file)
        activity.startActivity(Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        })
        return true
    }

    fun start(context: Context, url: String, version: String, code: Int?, sha256: String?) {
        val activity = generateSequence(context) { (it as? ContextWrapper)?.baseContext }
            .filterIsInstance<Activity>().firstOrNull() ?: return
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
            val asset = Asset(url, version, code, sha256)
            val previous = current
            val transfer = if (previous != null && previous.asset == asset && !previous.cancelled &&
                previous.state.value.phase !in setOf(Phase.FAILED, Phase.INVALID) &&
                previous.state.value.apk?.isFile != false
            ) previous else {
                previous?.cancel()
                Transfer(activity.applicationContext, asset).also {
                    current = it
                    worker.execute(it)
                }
            }
            shown.get()?.dismiss()
            show(activity, transfer)
        }
    }

    private fun show(activity: Activity, transfer: Transfer) {
        val fa = activity.resources.configuration.locales[0]?.language == "fa"
        fun text(en: String, persian: String) = if (fa) persian else en
        fun size(bytes: Long) = Formatter.formatShortFileSize(activity, bytes)
        val lime = Color.parseColor("#C7F24E")
        val pad = (activity.resources.displayMetrics.density * 24).toInt()
        val label = TextView(activity).apply { setTextColor(Color.WHITE); textSize = 16f }
        val bar = ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            progressTintList = ColorStateList.valueOf(lime)
            indeterminateTintList = ColorStateList.valueOf(lime)
            max = 100
        }
        val detail = TextView(activity).apply {
            setTextColor(lime)
            textDirection = View.TEXT_DIRECTION_LTR
        }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = if (fa) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
            setPadding(pad, pad, pad, pad / 2)
            addView(TextView(activity).apply {
                text = "RDX VPN™  ·  ${transfer.asset.version}"
                textSize = 20f
                setTextColor(lime)
                setPadding(0, 0, 0, pad / 2)
            })
            addView(label)
            addView(bar, LinearLayout.LayoutParams.MATCH_PARENT, pad)
            addView(detail)
        }
        val dialog = AlertDialog.Builder(activity, android.R.style.Theme_Material_Dialog_Alert)
            .setView(content)
            .setNegativeButton(text("Close", "بستن"), null)
            .setPositiveButton(text("Cancel", "لغو"), null)
            .show()
        shown = WeakReference(dialog)
        val action = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
        action.setTextColor(lime)
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(Color.LTGRAY)
        val scope = CoroutineScope(Dispatchers.Main.immediate)
        val lifecycle = (activity as? LifecycleOwner)?.lifecycle
        val observer = object : DefaultLifecycleObserver {
            override fun onDestroy(owner: LifecycleOwner) = dialog.dismiss()
        }
        dialog.setOnDismissListener {
            scope.cancel()
            lifecycle?.removeObserver(observer)
        }
        lifecycle?.addObserver(observer)
        fun retry() = with(transfer.asset) { start(activity, url, version, code, sha256) }
        scope.launch {
            transfer.state.collect { status ->
                val phase = status.phase
                if (transfer.cancelled && phase != Phase.CANCELLED) return@collect
                val failed = phase == Phase.CANCELLED || phase == Phase.FAILED || phase == Phase.INVALID
                label.text = when (phase) {
                    Phase.PREPARING -> text("Preparing download…", "آماده‌سازی دانلود…")
                    Phase.DOWNLOADING -> text("Downloading…", "در حال دانلود…")
                    Phase.CHECKING -> text("Verifying update…", "در حال بررسی فایل…")
                    Phase.READY -> text("Verified. Ready to install.", "فایل تأیید شد و آماده نصب است.")
                    Phase.CANCELLED -> text("Stopped. Retry to resume.", "دانلود متوقف شد. برای ادامه دوباره تلاش کنید.")
                    Phase.FAILED -> text("Download failed. Check connection and storage.", "اینترنت و فضای خالی گوشی را بررسی کنید.")
                    Phase.INVALID -> text("Could not verify this update.", "این به‌روزرسانی تأیید نشد.")
                }
                bar.visibility = if (failed) View.GONE else View.VISIBLE
                bar.isIndeterminate = status.total <= 0 || phase == Phase.CHECKING
                val percent = if (status.total > 0) (100L * status.bytes / status.total).toInt() else 0
                bar.progress = percent
                detail.text = when (phase) {
                    Phase.DOWNLOADING -> {
                        val amount = if (status.total > 0) "$percent%   ${size(status.bytes)} / ${size(status.total)}" else size(status.bytes)
                        "$amount   ·   ${size(status.speed)}${text("/s", "/ثانیه")}"
                    }
                    Phase.READY -> size(status.bytes)
                    else -> ""
                }
                action.text = when {
                    failed -> text("Retry", "تلاش دوباره")
                    phase == Phase.READY -> text("Install", "نصب")
                    else -> text("Cancel", "لغو")
                }
                action.setOnClickListener {
                    val file = status.apk
                    when {
                        failed -> retry()
                        file == null -> transfer.cancel()
                        !file.isFile -> retry()
                        else -> try {
                            if (!requestInstall(activity, file)) {
                                label.text = text("Allow installs from RDX VPN, then tap Install again.",
                                    "مجوز نصب را برای RDX VPN فعال کنید و دوباره نصب را بزنید.")
                            } else {
                                action.text = text("Reopen installer", "باز کردن دوباره نصب‌کننده")
                            }
                        } catch (_: Exception) {
                            label.text = text("Could not open the installer.", "نصب‌کننده باز نشد.")
                        }
                    }
                }
            }
        }
    }
}
