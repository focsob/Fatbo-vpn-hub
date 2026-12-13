package com.vpnhub.app.data

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import com.vpnhub.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Zero-tap self-update, as far as Android allows.
 *
 * On launch (and periodically in the background) this checks GitHub Releases,
 * downloads the APK, verifies it, and installs it through PackageInstaller
 * with USER_ACTION_NOT_REQUIRED. Android grants a silent install only when
 * the app is the installer of record for itself (i.e. the previous update was
 * installed by this app) and the update keeps the same signature etc. The
 * very first self-update therefore still shows the system confirmation (and
 * may need the "install unknown apps" grant); after that, updates are silent.
 * If the system asks for user action anyway, we surface its confirmation UI —
 * that one tap is the platform floor for sideloaded apps.
 *
 * Red-team rules enforced before anything is installed:
 *  - download only from GitHub hosts over HTTPS, redirects re-validated
 *  - size cap, and SHA-256 must match the release asset digest when present
 *  - archive package name must be this app, versionCode strictly greater
 *    (no downgrade / replay of an old signed build)
 *  - signing certificate must match the installed app's certificate
 *  - a failed tag is not retried for 6 hours (no install loop / battery drain)
 */
object AutoUpdater {

    private val mutex = Mutex()
    private const val MAX_APK_BYTES = 250L * 1024 * 1024
    private const val RETRY_COOLDOWN_MS = 6L * 60 * 60 * 1000
    private val ALLOWED_HOSTS = setOf(
        "github.com", "api.github.com",
        "objects.githubusercontent.com", "release-assets.githubusercontent.com",
    )

    /** Returns a short status string for logging/UI; never throws. */
    suspend fun checkAndInstall(context: Context, force: Boolean = false, background: Boolean = false): String = mutex.withLock {
        if (!Prefs.autoAppUpdate && !force) return "disabled"
        val update = UpdateChecker.check() ?: return "up-to-date"
        if (update.tag == Prefs.skippedUpdate && !force) return "skipped"
        val now = System.currentTimeMillis()
        if (!force && update.tag == Prefs.failedUpdateTag &&
            now - Prefs.failedUpdateAt < RETRY_COOLDOWN_MS
        ) return "cooldown"
        withContext(Dispatchers.IO) {
            runCatching {
                // Background checks never spend metered data on a full APK;
                // opening the app is the user's signal that it may proceed.
                if (background) {
                    val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
                    if (cm?.isActiveNetworkMetered == true) return@runCatching "metered-deferred"
                }
                val apk = download(context, update)
                verify(context, apk, update)
                // Installing kills the process and any live tunnel; stage the
                // verified APK and install on a later launch instead.
                if (com.vpnhub.app.vpn.VpnState.status.value ==
                    com.vpnhub.app.vpn.VpnState.Status.Connected
                ) return@runCatching "staged (VPN connected)"
                install(context, apk)
                "installing ${update.tag}"
            }.getOrElse { e ->
                Prefs.failedUpdateTag = update.tag
                Prefs.failedUpdateAt = now
                "failed: ${e.message}"
            }
        }
    }

    private fun download(context: Context, update: UpdateChecker.Update): File {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val part = File(dir, "update.apk.part")
        val dest = File(dir, "update.apk")
        var url = update.apkUrl
        repeat(6) {
            val u = URL(url)
            require(u.protocol == "https" && u.host in ALLOWED_HOSTS) { "untrusted download host" }
            val conn = u.openConnection() as HttpURLConnection
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15_000
            conn.readTimeout = 60_000
            try {
                when (conn.responseCode) {
                    in 300..399 -> {
                        url = conn.getHeaderField("Location") ?: error("redirect without location")
                        return@repeat
                    }
                    200 -> {
                        var total = 0L
                        conn.inputStream.use { input ->
                            part.outputStream().use { out ->
                                val buf = ByteArray(64 * 1024)
                                while (true) {
                                    val n = input.read(buf)
                                    if (n < 0) break
                                    total += n
                                    require(total <= MAX_APK_BYTES) { "APK too large" }
                                    out.write(buf, 0, n)
                                }
                            }
                        }
                        if (update.size > 0) require(total == update.size) { "size mismatch" }
                        part.renameTo(dest)
                        return dest
                    }
                    else -> error("HTTP ${conn.responseCode}")
                }
            } finally {
                conn.disconnect()
            }
        }
        error("too many redirects")
    }

    private fun verify(context: Context, apk: File, update: UpdateChecker.Update) {
        // SHA-256 against the digest GitHub publishes for the release asset.
        val expected = update.digest.removePrefix("sha256:").lowercase()
        if (expected.isNotBlank()) {
            val actual = MessageDigest.getInstance("SHA-256").let { md ->
                apk.inputStream().use { input ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        md.update(buf, 0, n)
                    }
                }
                md.digest().joinToString("") { "%02x".format(it) }
            }
            require(actual == expected) { "sha256 mismatch" }
        }
        val pm = context.packageManager
        val flags = PackageManager.PackageInfoFlags.of(
            PackageManager.GET_SIGNING_CERTIFICATES.toLong(),
        )
        val archive = pm.getPackageArchiveInfo(apk.path, flags)
            ?: error("unparseable APK")
        require(archive.packageName == context.packageName) { "wrong package" }
        require(archive.longVersionCode > BuildConfig.VERSION_CODE) { "not newer (downgrade blocked)" }
        val installed = pm.getPackageInfo(context.packageName, flags)
        fun certs(info: android.content.pm.PackageInfo): Set<String> =
            (info.signingInfo?.apkContentsSigners ?: emptyArray())
                .map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
                    .joinToString("") { b -> "%02x".format(b) } }
                .toSet()
        val mine = certs(installed)
        require(mine.isNotEmpty() && certs(archive) == mine) { "signing certificate mismatch" }
    }

    private fun install(context: Context, apk: File) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL,
        ).apply {
            setAppPackageName(context.packageName)
            setSize(apk.length())
            if (Build.VERSION.SDK_INT >= 31) {
                // Silent when Android allows it (we installed the current
                // version ourselves); otherwise the system asks the user.
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            apk.inputStream().use { input ->
                session.openWrite("update.apk", 0, apk.length()).use { out ->
                    input.copyTo(out)
                    session.fsync(out)
                }
            }
            val intent = Intent(context, InstallReceiver::class.java)
                .setAction("com.vpnhub.app.INSTALL_RESULT")
            val pending = PendingIntent.getBroadcast(
                context, sessionId, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            session.commit(pending.intentSender)
        }
    }
}

/** Receives the PackageInstaller result; shows system confirmation only if required. */
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                confirm?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                runCatching { context.startActivity(confirm) }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                Prefs.failedUpdateTag = ""
                File(context.cacheDir, "updates").deleteRecursively()
            }
            else -> {
                // Recorded by cooldown logic on next check; nothing to show.
            }
        }
    }
}
