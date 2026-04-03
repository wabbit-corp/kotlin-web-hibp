@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.hibp

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

class HibpApiSpec {
    @Test
    fun enforceNotLeaked_throwsWhenPasswordAppearsInHibp() = runTest {
        var capturedRequest: HttpRequestData? = null
        val client =
            httpClient { request ->
                capturedRequest = request
                respond(
                    content = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:10\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1",
                    status = HttpStatusCode.OK,
                    headers =
                        headersOf(
                            HttpHeaders.ContentType,
                            ContentType.Text.Plain.toString(),
                        ),
                )
            }

        val api = KtorHibpApi(client)
        val error = assertFailsWith<HibpError.PasswordLeaked> {
            api.enforceNotLeaked("password".toCharArray())
        }

        assertEquals(10, error.count)
        assertEquals("/range/5BAA6", capturedRequest?.url?.encodedPath)
        assertEquals("true", capturedRequest?.headers?.get("Add-Padding"))
    }

    @Test
    fun leakCount_usesCachedPrefixResponse() = runTest {
        var requestCount = 0
        val client =
            httpClient {
                requestCount++
                respond(
                    content = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:10",
                    status = HttpStatusCode.OK,
                    headers =
                        headersOf(
                            HttpHeaders.ContentType,
                            ContentType.Text.Plain.toString(),
                        ),
                )
            }

        val api = KtorHibpApi(client)

        assertEquals(10, api.leakCount("password".toCharArray()))
        assertEquals(10, api.leakCount("password".toCharArray()))
        assertEquals(1, requestCount)
    }

    @Test
    fun leakCount_zeroesPasswordWhenRequested() = runTest {
        val client =
            httpClient {
                respond(
                    content = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1",
                    status = HttpStatusCode.OK,
                    headers =
                        headersOf(
                            HttpHeaders.ContentType,
                            ContentType.Text.Plain.toString(),
                        ),
                )
            }

        val password = "password".toCharArray()
        val api = KtorHibpApi(client)

        api.leakCount(password, zeroOutPassword = true)

        assertContentEquals(CharArray(password.size) { '\u0000' }, password)
    }

    @Test
    fun leakCount_servesStaleValueWhenRefreshFailsWithinGracePeriod() = runTest {
        val clock = MutableClock(Instant.parse("2026-03-13T12:00:00Z"))
        var requestCount = 0
        val client =
            httpClient {
                requestCount++
                if (requestCount == 1) {
                    respond(
                        content = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:7",
                        status = HttpStatusCode.OK,
                        headers =
                            headersOf(
                                HttpHeaders.ContentType,
                                ContentType.Text.Plain.toString(),
                            ),
                    )
                } else {
                    respond(
                        content = "upstream failure",
                        status = HttpStatusCode.InternalServerError,
                        headers =
                            headersOf(
                                HttpHeaders.ContentType,
                                ContentType.Text.Plain.toString(),
                            ),
                    )
                }
            }

        val api =
            KtorHibpApi(
                client,
                config =
                    HibpApi.Config(
                        cacheTtl = 1.hours,
                        staleWhileError = 1.hours,
                        retryPolicy = null,
                    ),
                clock = clock,
            )

        assertEquals(7, api.leakCount("password".toCharArray()))

        clock.current = Instant.parse("2026-03-13T13:30:00Z")

        assertEquals(7, api.leakCount("password".toCharArray()))
        assertEquals(2, requestCount)
    }

    @Test
    fun leakCount_rejectsMalformedBodies() = runTest {
        val client =
            httpClient {
                respond(
                    content = "not-a-valid-range-line",
                    status = HttpStatusCode.OK,
                    headers =
                        headersOf(
                            HttpHeaders.ContentType,
                            ContentType.Text.Plain.toString(),
                        ),
                )
            }

        val api = KtorHibpApi(client)

        assertFailsWith<HibpError.MalformedBody> {
            api.leakCount("password".toCharArray())
        }
    }

    @Test
    fun isLeaked_respectsThreshold() = runTest {
        val client =
            httpClient {
                respond(
                    content = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:4",
                    status = HttpStatusCode.OK,
                    headers =
                        headersOf(
                            HttpHeaders.ContentType,
                            ContentType.Text.Plain.toString(),
                        ),
                )
            }

        val api = KtorHibpApi(client)

        assertTrue(api.isLeaked("password".toCharArray(), k = 4))
        assertTrue(!api.isLeaked("password".toCharArray(), k = 5))
    }
}

private fun httpClient(handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData): HttpClient =
    HttpClient(MockEngine(handler)) {
        install(HttpTimeout)
    }

private class MutableClock(
    var current: Instant,
) : Clock {
    override fun now(): Instant = current
}
