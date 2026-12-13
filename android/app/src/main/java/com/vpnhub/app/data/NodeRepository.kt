package com.vpnhub.app.data

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.GZIPInputStream

object NodeRepository {
    private val _list = MutableStateFlow<NodeList?>(null)
    val list: StateFlow<NodeList?> = _list

    private val _refreshing = MutableStateFlow(false)
    val refreshing: StateFlow<Boolean> = _refreshing

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    private val lock = Mutex()
    private val bg = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var cacheFile: File
    @Volatile private var cacheJob: Job? = null

    /** Sanity cap so a wrong URL / huge response cannot OOM the app (the real list is a few MB). */
    private const val MAX_BYTES = 64 * 1024 * 1024

    /** Time (ms) the cached list was downloaded. */
    val fetchedAt: Long get() = if (::cacheFile.isInitialized && cacheFile.exists()) cacheFile.lastModified() else 0L

    /**
     * Load the on-disk cache on a background thread. The list is uncapped and keeps growing, so
     * reading + parsing it in Application.onCreate (main thread) would jank / delay first frame.
     * The UI already handles a null list ("下載節點清單中…") and updates when this lands.
     */
    fun loadCache(context: Context) {
        cacheFile = File(context.filesDir, "nodes.json")
        if (!cacheFile.exists() || cacheJob?.isActive == true) return
        cacheJob = bg.launch {
            val parsed = runCatching {
                json.decodeFromString(NodeList.serializer(), cacheFile.readText())
            }.getOrNull()
            // never overwrite a fresher list that a refresh already delivered
            if (parsed != null && _list.value == null) _list.value = parsed
        }
    }

    fun find(id: String): Node? = _list.value?.nodes?.firstOrNull { it.id == id }

    /** Download the hourly list published by the GitHub Actions job. */
    suspend fun refresh(): Result<NodeList> = lock.withLock {
        withContext(Dispatchers.IO) {
            val url = Prefs.nodesUrl
            if (url.isBlank()) {
                val e = IllegalStateException("未設定節點清單網址（設定 → 節點清單網址）")
                _lastError.value = e.message
                return@withContext Result.failure(e)
            }
            _refreshing.value = true
            try {
                // let the startup cache load finish first so it cannot race the download below
                cacheJob?.join()
                // Prefer the gzip copy published next to nodes.json; fall back to the plain file.
                // Conditional request: the list only changes hourly but refresh runs every
                // 10-15 min, so an ETag hit (304) skips the download, the parse and the ping prune.
                val gzUrl = if (url.endsWith(".json")) "$url.gz" else null
                // a 304 from the .gz copy is a success (null body), not a reason to fetch the plain file
                val gzResult = gzUrl?.let { runCatching { download(it, gzipped = true) } }
                val fetched = if (gzResult?.isSuccess == true) gzResult.getOrNull() else download(url)
                if (fetched == null) { // 304 Not Modified: what we have is still current
                    val current = _list.value ?: error("清單未有變更，但本機未有快取")
                    cacheFile.setLastModified(System.currentTimeMillis())
                    _lastError.value = null
                    return@withContext Result.success(current)
                }
                val (text, etag, fetchedUrl) = fetched
                val parsed = json.decodeFromString(NodeList.serializer(), text)
                if (parsed.nodes.isEmpty()) error("清單係空嘅，保留舊資料")
                writeCacheAtomically(text)
                Prefs.nodesEtag = etag?.let { "$fetchedUrl|$it" } ?: ""
                _list.value = parsed
                _lastError.value = null
                // check from THIS phone which nodes actually answer, and drop the dead ones
                LocalPing.clear()
                bg.launch { LocalPing.prune(parsed.nodes) }
                Result.success(parsed)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _lastError.value = "更新失敗：${e.message}"
                Result.failure(e)
            } finally {
                _refreshing.value = false
            }
        }
    }

    /** Write via a temp file in the same directory, fsync, then rename over the old cache. */
    private fun writeCacheAtomically(text: String) {
        val tmp = File(cacheFile.path + ".tmp")
        FileOutputStream(tmp).use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
            out.flush()
            runCatching { out.channel.force(true) }
        }
        if (!tmp.renameTo(cacheFile)) {
            // rename can fail if the target exists on some filesystems; retry once after removing it
            cacheFile.delete()
            check(tmp.renameTo(cacheFile)) { "寫入節點快取失敗" }
        }
    }

    /**
     * Returns (body, etag, url), or null on 304 Not Modified.
     * Sends If-None-Match when we have an ETag stored for this exact URL.
     */
    private fun download(url: String, gzipped: Boolean = false): Triple<String, String?, String>? {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15_000
        conn.readTimeout = 30_000
        conn.setRequestProperty("Accept-Encoding", "gzip")
        conn.setRequestProperty("Cache-Control", "no-cache")
        val stored = Prefs.nodesEtag
        val etag = stored.substringAfter('|', "").takeIf {
            it.isNotEmpty() && stored.substringBefore('|') == url && _list.value != null
        }
        if (etag != null) conn.setRequestProperty("If-None-Match", etag)
        try {
            if (conn.responseCode == HttpURLConnection.HTTP_NOT_MODIFIED) return null
            if (conn.responseCode !in 200..299) error("HTTP ${conn.responseCode}")
            val stream = if (gzipped || conn.contentEncoding == "gzip") {
                GZIPInputStream(conn.inputStream)
            } else {
                conn.inputStream
            }
            return Triple(readBounded(stream), conn.getHeaderField("ETag"), url)
        } finally {
            conn.disconnect()
        }
    }

    private fun readBounded(stream: InputStream): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        stream.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (out.size() + n > MAX_BYTES) error("節點清單太大（>${MAX_BYTES / 1024 / 1024}MB），保留舊資料")
                out.write(buf, 0, n)
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }
}
