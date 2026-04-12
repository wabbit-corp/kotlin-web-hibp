// SPDX-License-Identifier: AGPL-3.0-or-later

@file:OptIn(ExperimentalTime::class, CryptographyProviderApi::class, DelicateCryptographyApi::class)

package one.wabbit.web.hibp

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.CryptographyProviderApi
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.SHA1
import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.expectSuccess
import io.ktor.client.plugins.pluginOrNull
import io.ktor.client.request.accept
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.isSuccess
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.ExperimentalTime
import kotlin.time.Instant
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import one.wabbit.data.ConcurrentHashMap
import one.wabbit.web.common.Etiquette
import one.wabbit.web.common.RetryAction
import one.wabbit.web.common.RetryPolicy
import one.wabbit.web.common.Schedule
import one.wabbit.web.common.Timeouts
import one.wabbit.web.common.applyEtiquette
import one.wabbit.web.common.applyTimeouts
import one.wabbit.web.common.consumeRawBodyPrefixUtf8
import one.wabbit.web.common.runWithRetry

sealed class HibpError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class Http(val url: String, val status: Int, val bodySample: String?) :
        HibpError(
            buildString {
                append("HTTP ")
                append(status)
                append(" from ")
                append(url)
                if (!bodySample.isNullOrBlank()) {
                    append(", body sample: ")
                    append(bodySample.take(256))
                }
            }
        )

    class Network(val url: String, cause: Throwable) :
        HibpError(
            "Network failure talking to $url: ${cause::class.simpleName ?: "Throwable"}: ${cause.message}",
            cause,
        )

    class MalformedBody(val url: String, val sample: String) :
        HibpError("Malformed response body from $url: ${sample.take(256)}")

    class PasswordLeaked(val count: Int, val threshold: Int) :
        HibpError(
            "Password appears in a known data breach ($count occurrences, threshold=$threshold)"
        )
}

typealias HibpRetryPolicy = RetryPolicy<HibpError>

interface HibpApi {
    data class Config(
        val baseUrl: String = "https://api.pwnedpasswords.com",
        val cacheTtl: Duration = 24.hours,
        val staleWhileError: Duration = 6.hours,
        val padding: Boolean = true,
        val etiquette: Etiquette = Etiquette("one.wabbit.web.hibp/1.0"),
        val timeouts: Timeouts = Timeouts(),
        val retryPolicy: HibpRetryPolicy? = defaultHibpRetryPolicy(),
    ) {
        init {
            require(baseUrl.isNotBlank()) { "baseUrl must not be blank" }
            require(cacheTtl > Duration.ZERO) { "cacheTtl must be positive" }
            require(staleWhileError >= Duration.ZERO) { "staleWhileError must be non-negative" }
        }
    }

    data class CacheKey(val prefix: String) {
        init {
            require(prefix.length == 5) { "prefix must be 5 hex characters" }
        }
    }

    data class CacheEntry(val suffixCounts: Map<String, Int>, val expiresAt: Instant)

    interface Cache {
        suspend fun get(key: CacheKey): CacheEntry?

        suspend fun put(key: CacheKey, entry: CacheEntry)

        suspend fun remove(key: CacheKey)

        companion object {
            fun inMemory(): Cache =
                object : Cache {
                    private val map = ConcurrentHashMap<CacheKey, CacheEntry>()

                    override suspend fun get(key: CacheKey): CacheEntry? = map[key]

                    override suspend fun put(key: CacheKey, entry: CacheEntry) {
                        map.put(key, entry)
                    }

                    override suspend fun remove(key: CacheKey) {
                        map.remove(key)
                    }
                }
        }
    }

    suspend fun leakCount(password: CharArray, zeroOutPassword: Boolean = false): Int

    suspend fun isLeaked(
        password: CharArray,
        k: Int = 1,
        zeroOutPassword: Boolean = false,
    ): Boolean {
        require(k >= 1) { "k must be at least 1" }
        return leakCount(password, zeroOutPassword) >= k
    }

    suspend fun enforceNotLeaked(
        password: CharArray,
        k: Int = 1,
        zeroOutPassword: Boolean = false,
    ) {
        require(k >= 1) { "k must be at least 1" }
        val count = leakCount(password, zeroOutPassword)
        if (count >= k) {
            throw HibpError.PasswordLeaked(count, k)
        }
    }

    companion object {
        fun defaultHibpRetryPolicy(): HibpRetryPolicy {
            val schedule =
                Schedule.retries(
                    maxRetries = 4,
                    baseDelay = 200.milliseconds,
                    maxDelay = 5.seconds,
                    jitterFactor = 0.2,
                )

            return RetryPolicy(schedule) { error, _ ->
                when (error) {
                    is HibpError.Network -> RetryAction.Retry()
                    is HibpError.Http ->
                        when (error.status) {
                            429 -> RetryAction.Retry()
                            in 500..599 -> RetryAction.Retry()
                            else -> RetryAction.Stop
                        }
                    is HibpError.MalformedBody -> RetryAction.Stop
                    is HibpError.PasswordLeaked -> RetryAction.Stop
                }
            }
        }
    }
}

class KtorHibpApi(
    private val httpClient: HttpClient,
    val config: HibpApi.Config = HibpApi.Config(),
    private val clock: Clock = Clock.System,
    private val cache: HibpApi.Cache = HibpApi.Cache.inMemory(),
) : HibpApi {
    private val sha1 = CryptographyProvider.Default.get(SHA1)
    private val keyLocks = ConcurrentHashMap<HibpApi.CacheKey, Mutex>()

    init {
        check(runCatching { httpClient.pluginOrNull(HttpTimeout) }.getOrNull() != null) {
            "HttpTimeout plugin must be installed on the provided HttpClient for per-request timeouts to work."
        }
    }

    override suspend fun leakCount(password: CharArray, zeroOutPassword: Boolean): Int {
        val sha1Hex = sha1HexUpper(password, zeroOutPassword)
        val prefix = sha1Hex.substring(0, 5)
        val suffix = sha1Hex.substring(5)
        val counts = fetchRange(HibpApi.CacheKey(prefix))
        return counts[suffix] ?: 0
    }

    private suspend fun fetchRange(key: HibpApi.CacheKey): Map<String, Int> {
        val now = clock.now()
        cache.get(key)?.let { cached ->
            if (now < cached.expiresAt) {
                return cached.suffixCounts
            }
        }

        val mutex = acquireKeyLock(key)
        return mutex.withLock {
            val lockedNow = clock.now()
            val cached = cache.get(key)
            if (cached != null && lockedNow < cached.expiresAt) {
                return@withLock cached.suffixCounts
            }

            try {
                val counts =
                    if (config.retryPolicy != null) {
                        runWithRetry(config.retryPolicy) { fetchRangeOnce(key) }
                    } else {
                        fetchRangeOnce(key)
                    }

                cache.put(key, HibpApi.CacheEntry(counts, lockedNow + config.cacheTtl))
                counts
            } catch (e: HibpError) {
                if (cached != null && lockedNow < cached.expiresAt + config.staleWhileError) {
                    return@withLock cached.suffixCounts
                }
                throw e
            }
        }
    }

    private fun acquireKeyLock(key: HibpApi.CacheKey): Mutex {
        val existing = keyLocks[key]
        if (existing != null) {
            return existing
        }

        val candidate = Mutex()
        val winner = keyLocks.putIfAbsent(key, candidate)
        return winner ?: candidate
    }

    private suspend fun fetchRangeOnce(key: HibpApi.CacheKey): Map<String, Int> {
        val url = "${config.baseUrl.trimEnd('/')}/range/${key.prefix}"
        val response =
            try {
                httpClient.get(url) {
                    expectSuccess = false
                    applyEtiquette(config.etiquette)
                    applyTimeouts(config.timeouts)
                    accept(ContentType.Text.Plain)
                    if (config.padding) {
                        header("Add-Padding", "true")
                    }
                }
            } catch (t: Throwable) {
                if (t is CancellationException) throw t
                throw HibpError.Network(url, t)
            }

        return when {
            response.status == HttpStatusCode.NotModified -> {
                cache.get(key)?.suffixCounts ?: emptyMap()
            }
            response.status.isSuccess() -> {
                val body = response.bodyAsText()
                HibpParser.parseRangeBody(url, body)
            }
            else -> {
                val sample =
                    try {
                        response.consumeRawBodyPrefixUtf8(2048)
                    } catch (t: Throwable) {
                        "<failed to read body prefix: ${t::class.simpleName}: ${t.message}>"
                    }
                throw HibpError.Http(url, response.status.value, sample)
            }
        }
    }

    private suspend fun sha1HexUpper(password: CharArray, zeroOutPassword: Boolean): String {
        val utf8 = encodeUtf8(password, zeroOutPassword)
        try {
            val digest = sha1.hasher().hashBlocking(utf8)
            try {
                return digest.toHexUpper()
            } finally {
                digest.fill(0)
            }
        } finally {
            utf8.fill(0)
        }
    }
}

internal object HibpParser {
    fun parseRangeBody(url: String, body: String): Map<String, Int> {
        val result = LinkedHashMap<String, Int>()

        for (line in body.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) {
                continue
            }

            val colonIndex = trimmed.indexOf(':')
            if (colonIndex <= 0 || colonIndex == trimmed.lastIndex) {
                throw HibpError.MalformedBody(url, trimmed)
            }

            val suffix = trimmed.substring(0, colonIndex).uppercase()
            if (suffix.length != 35 || suffix.any { !it.isHexDigit() }) {
                throw HibpError.MalformedBody(url, trimmed)
            }

            val count = trimmed.substring(colonIndex + 1).trim().toIntOrNull()
            if (count == null || count < 0) {
                throw HibpError.MalformedBody(url, trimmed)
            }

            result[suffix] = count
        }

        return result
    }
}

private fun encodeUtf8(chars: CharArray, zeroOutChars: Boolean): ByteArray {
    val out = ByteArray(chars.size * 4)
    var readIndex = 0
    var writeIndex = 0

    while (readIndex < chars.size) {
        val ch = chars[readIndex].code
        val codePoint =
            if (ch in 0xD800..0xDBFF && readIndex + 1 < chars.size) {
                val low = chars[readIndex + 1].code
                if (low in 0xDC00..0xDFFF) {
                    readIndex += 2
                    0x10000 + ((ch - 0xD800) shl 10) + (low - 0xDC00)
                } else {
                    readIndex += 1
                    ch
                }
            } else {
                readIndex += 1
                ch
            }

        when {
            codePoint <= 0x7F -> {
                out[writeIndex++] = codePoint.toByte()
            }
            codePoint <= 0x7FF -> {
                out[writeIndex++] = (0xC0 or (codePoint shr 6)).toByte()
                out[writeIndex++] = (0x80 or (codePoint and 0x3F)).toByte()
            }
            codePoint <= 0xFFFF -> {
                out[writeIndex++] = (0xE0 or (codePoint shr 12)).toByte()
                out[writeIndex++] = (0x80 or ((codePoint shr 6) and 0x3F)).toByte()
                out[writeIndex++] = (0x80 or (codePoint and 0x3F)).toByte()
            }
            else -> {
                out[writeIndex++] = (0xF0 or (codePoint shr 18)).toByte()
                out[writeIndex++] = (0x80 or ((codePoint shr 12) and 0x3F)).toByte()
                out[writeIndex++] = (0x80 or ((codePoint shr 6) and 0x3F)).toByte()
                out[writeIndex++] = (0x80 or (codePoint and 0x3F)).toByte()
            }
        }
    }

    if (zeroOutChars) {
        chars.fill('\u0000')
    }

    return out.copyOf(writeIndex)
}

private fun ByteArray.toHexUpper(): String {
    val hexChars = CharArray(size * 2)
    var outIndex = 0
    for (value in this) {
        val unsigned = value.toInt() and 0xFF
        hexChars[outIndex++] = HEX[(unsigned ushr 4) and 0x0F]
        hexChars[outIndex++] = HEX[unsigned and 0x0F]
    }
    return hexChars.concatToString()
}

private fun Char.isHexDigit(): Boolean = this in '0'..'9' || this in 'A'..'F' || this in 'a'..'f'

private val HEX = "0123456789ABCDEF".toCharArray()
