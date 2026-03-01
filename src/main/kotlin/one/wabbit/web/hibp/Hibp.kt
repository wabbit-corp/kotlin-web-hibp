package one.wabbit.web.hibp

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.url
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.isSuccess
import io.ktor.serialization.kotlinx.json.json
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays

class HibpServiceApi(
    val client: HttpClient = HttpClient(CIO) { install(ContentNegotiation) { json() } }
) {
    private fun CharArray.sha1Hex(zeroOut: Boolean = false): String {
        val encoder = StandardCharsets.UTF_8.newEncoder()
        val cb = CharBuffer.wrap(this)
        val bb = encoder.encode(cb)
        // Copy to a plain array so we can zero it deterministically.
        val tmp = ByteArray(bb.remaining())
        bb.get(tmp)

        val md = MessageDigest.getInstance("SHA-1")
        md.update(tmp)

        // Clear sensitive data
        Arrays.fill(tmp, 0)
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), 0)
        }
        if (zeroOut) Arrays.fill(this, '\u0000')

        val digest = md.digest()
        return digest.joinToString("") { "%02X".format(it) }
    }

    /**
     * Checks if the password's SHA-1 hash prefix appears in the HIBP database. Throws an
     * IllegalArgumentException if the password hash suffix is found. The k parameter is currently
     * ignored by the API check logic, but kept for potential future use. The password is passed as
     * a CharArray to allow for secure handling (e.g., zeroing out after use).
     */
    suspend fun enforceNotLeaked(pw: CharArray, k: Int = 1) { // k is unused here based on API logic
        require(k >= 1) { "k must be at least 1" }
        val sha1 = pw.sha1Hex()
        val prefix = sha1.substring(0, 5)
        val suffix = sha1.substring(5)
        val resp: HttpResponse =
            client.get {
                // Get full HttpResponse
                url("https://api.pwnedpasswords.com/range/$prefix")
                header("User-Agent", "cc4-kotlin-client") // More descriptive User-Agent
                header("Add-Padding", "true")
            }

        if (!resp.status.isSuccess()) {
            error("Failed to query HIBP API: ${resp.status} ${resp.bodyAsText()}")
        }

        val body = resp.bodyAsText()
        // API returns lines like: SUFFIX:COUNT
        val leaked =
            body
                .lineSequence()
                .filter { it.isNotBlank() }
                .any { line ->
                    val parts = line.split(':')
                    parts.size == 2 && parts[0] == suffix // Just check if the suffix exists
                    // We could parse parts[1].toIntOrNull() and compare with k if needed
                }

        require(!leaked) { "Password appears in a known data breach (HIBP)" }
    }
}
