package com.vedant.keychainvault

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class VaultEntry(
    val id: String,
    val title: String,
    val url: String,
    val domain: String,
    val username: String,
    val password: String,
    val notes: String,
    val otpauth: String
)

data class VaultPayload(
    val exportedAt: String,
    val entries: List<VaultEntry>
)

data class TotpResult(
    val code: String,
    val remainingSec: Int
)

object VaultCrypto {

    private const val KDF_ITERATIONS = 600_000
    private val secureRandom = SecureRandom()

    private val KNOWN_BRANDS = mapOf(
        "adobe.com" to "Adobe",
        "amazon.com" to "Amazon",
        "apple.com" to "Apple",
        "broadcom.com" to "Broadcom",
        "chatgpt.com" to "ChatGPT",
        "claude.ai" to "Claude",
        "cloudflare.com" to "Cloudflare",
        "discord.com" to "Discord",
        "dropbox.com" to "Dropbox",
        "facebook.com" to "Facebook",
        "figma.com" to "Figma",
        "flipkart.com" to "Flipkart",
        "github.com" to "GitHub",
        "google.com" to "Google",
        "icloud.com" to "iCloud",
        "instagram.com" to "Instagram",
        "linkedin.com" to "LinkedIn",
        "live.com" to "Microsoft",
        "microsoft.com" to "Microsoft",
        "netflix.com" to "Netflix",
        "notion.so" to "Notion",
        "openai.com" to "OpenAI",
        "paypal.com" to "PayPal",
        "reddit.com" to "Reddit",
        "slack.com" to "Slack",
        "spotify.com" to "Spotify",
        "stripe.com" to "Stripe",
        "swiggy.com" to "Swiggy",
        "twitter.com" to "Twitter",
        "vercel.com" to "Vercel",
        "x.com" to "X",
        "yahoo.com" to "Yahoo",
        "youtube.com" to "YouTube",
        "zomato.com" to "Zomato",
        "zoom.us" to "Zoom"
    )

    private val PORTAL_PREFIX_REGEX =
        Regex("^(?:www\\.)?(?:accounts|account|signin|auth|login|id|sso|access|my|portal|secure)\\.([a-z0-9-]+\\.[a-z]{2,})$")

    fun decryptVault(envelopeJson: String, masterPassword: String): VaultPayload {
        val env = JSONObject(envelopeJson)
        val version = env.optInt("v", 0)
        val kdf = env.optString("kdf", "")
        if (version != 1 || kdf != "PBKDF2-SHA256") {
            throw IllegalArgumentException("Unsupported vault format")
        }

        val iterations = env.getInt("iterations")
        val salt = Base64.decode(env.getString("salt"), Base64.DEFAULT)
        val iv = Base64.decode(env.getString("iv"), Base64.DEFAULT)
        val ciphertext = Base64.decode(env.getString("data"), Base64.DEFAULT)

        val keyBytes = deriveAesKey(masterPassword, salt, iterations)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        val plain = String(cipher.doFinal(ciphertext), Charsets.UTF_8)

        val root = JSONObject(plain)
        val exportedAt = root.optString("exportedAt", "")
        val arr = root.optJSONArray("entries")
        val list = mutableListOf<VaultEntry>()
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                list.add(
                    VaultEntry(
                        id = o.optString("id", (i + 1).toString()),
                        title = o.optString("title", ""),
                        url = o.optString("url", ""),
                        domain = o.optString("domain", ""),
                        username = o.optString("username", ""),
                        password = o.optString("password", ""),
                        notes = o.optString("notes", ""),
                        otpauth = o.optString("otpauth", "")
                    )
                )
            }
        }
        return VaultPayload(exportedAt, list)
    }

    fun encryptVault(payload: VaultPayload, masterPassword: String): String {
        val salt = ByteArray(16).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(12).also { secureRandom.nextBytes(it) }
        val keyBytes = deriveAesKey(masterPassword, salt, KDF_ITERATIONS)

        val entriesJson = JSONArray()
        for (e in payload.entries) {
            entriesJson.put(
                JSONObject().apply {
                    put("id", e.id)
                    put("title", e.title)
                    put("url", e.url)
                    put("domain", e.domain)
                    put("username", e.username)
                    put("password", e.password)
                    put("notes", e.notes)
                    put("otpauth", e.otpauth)
                }
            )
        }
        val plainJson = JSONObject().apply {
            put("v", 1)
            put("exportedAt", payload.exportedAt)
            put("entries", entriesJson)
        }.toString()

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        val ciphertext = cipher.doFinal(plainJson.toByteArray(Charsets.UTF_8))

        return JSONObject().apply {
            put("v", 1)
            put("kdf", "PBKDF2-SHA256")
            put("iterations", KDF_ITERATIONS)
            put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            put("data", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
        }.toString()
    }

    /**
     * Generates an Apple Passwords-style strong password (xxxxxx-xxxxxx-xxxxxx)
     * guaranteed to contain uppercase, lowercase, and digit characters.
     */
    fun generateStrongPassword(): String {
        val lower = "abcdefghijkmnopqrstuvwxyz"
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val digits = "23456789"
        val all = lower + upper + digits

        val chars = MutableList(18) { all[secureRandom.nextInt(all.length)] }
        val positions = (0 until 18).shuffled(secureRandom)
        chars[positions[0]] = upper[secureRandom.nextInt(upper.length)]
        chars[positions[1]] = lower[secureRandom.nextInt(lower.length)]
        chars[positions[2]] = digits[secureRandom.nextInt(digits.length)]

        return buildString {
            chars.forEachIndexed { idx, c ->
                if (idx == 6 || idx == 12) append('-')
                append(c)
            }
        }
    }

    fun extractDomain(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return ""
        return runCatching {
            val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
            (Uri.parse(withScheme).host ?: trimmed).lowercase().removePrefix("www.")
        }.getOrDefault(trimmed.lowercase())
    }

    fun getLogoHost(domain: String): String? {
        val host = domain.trim().lowercase().removePrefix("www.")
        if (host.isEmpty() || !host.contains('.') || host == "localhost" ||
            Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(host)
        ) {
            return null
        }
        return PORTAL_PREFIX_REGEX.replace(host, "$1")
    }

    fun formatServiceTitle(entry: VaultEntry): String {
        var title = entry.title.trim()
        val domain = entry.domain.trim()
        val username = entry.username.trim()

        if (title.isNotEmpty() && username.isNotEmpty()) {
            val match = Regex("^(.+?)\\s+\\(([^()]+)\\)$").find(title)
            if (match != null) {
                val base = match.groupValues[1].trim()
                val paren = match.groupValues[2].trim().lowercase()
                val userLower = username.lowercase()
                if (paren == userLower ||
                    userLower.startsWith(paren) ||
                    (domain.isNotEmpty() && base.equals(domain, ignoreCase = true))
                ) {
                    title = base
                }
            }
        }

        if (title.isEmpty()) title = domain.ifEmpty { "Account" }
        if (title.any { it.isWhitespace() } || !title.contains('.')) return title

        val host = title.lowercase().removePrefix("www.")
        val rootHost = PORTAL_PREFIX_REGEX.replace(host, "$1")
        KNOWN_BRANDS[rootHost]?.let { return it }

        val comMatch = Regex("^([a-z0-9-]+)\\.com$").find(rootHost)
        if (comMatch != null) {
            val name = comMatch.groupValues[1]
            return name.replaceFirstChar { it.uppercase() }
        }
        if (Regex("^[a-z0-9-]+\\.[a-z]{2,}$").matches(rootHost)) {
            return rootHost.replaceFirstChar { it.uppercase() }
        }
        return host
    }

    fun computeTotp(otpauthUri: String): TotpResult? {
        if (otpauthUri.isBlank()) return null
        val uri = Uri.parse(otpauthUri)
        val secret = uri.getQueryParameter("secret") ?: return null
        val algo = (uri.getQueryParameter("algorithm") ?: "SHA1").uppercase()
        val macAlgo = when (algo) {
            "SHA256" -> "HmacSHA256"
            "SHA512" -> "HmacSHA512"
            else -> "HmacSHA1"
        }
        val digits = (uri.getQueryParameter("digits") ?: "6").toIntOrNull() ?: 6
        val period = (uri.getQueryParameter("period") ?: "30").toIntOrNull() ?: 30

        val nowSec = System.currentTimeMillis() / 1000L
        val counter = nowSec / period
        val remaining = (period - (nowSec % period)).toInt()

        val keyBytes = decodeBase32(secret)
        val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance(macAlgo)
        mac.init(SecretKeySpec(keyBytes, macAlgo))
        val hmac = mac.doFinal(counterBytes)

        val offset = hmac.last().toInt() and 0x0F
        val binary = ((hmac[offset].toInt() and 0x7F) shl 24) or
            ((hmac[offset + 1].toInt() and 0xFF) shl 16) or
            ((hmac[offset + 2].toInt() and 0xFF) shl 8) or
            (hmac[offset + 3].toInt() and 0xFF)

        var mod = 1
        repeat(digits) { mod *= 10 }
        val code = (binary % mod).toString().padStart(digits, '0')
        return TotpResult(code, remaining)
    }

    fun securityReason(entry: VaultEntry, allEntries: List<VaultEntry>): String? {
        if (entry.password.isEmpty()) return null
        val reusedCount = allEntries.count { it.password == entry.password }
        return when {
            entry.password.length < 8 -> "Weak password (short)"
            reusedCount > 1 -> "Reused on $reusedCount accounts"
            else -> null
        }
    }

    private fun deriveAesKey(password: String, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, iterations, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun decodeBase32(input: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val cleaned = input.uppercase().replace("=", "").replace("\\s+".toRegex(), "")
        var bits = 0
        var value = 0
        val out = mutableListOf<Byte>()
        for (ch in cleaned) {
            val idx = alphabet.indexOf(ch)
            if (idx == -1) throw IllegalArgumentException("Invalid Base32 secret")
            value = (value shl 5) or idx
            bits += 5
            if (bits >= 8) {
                out.add(((value ushr (bits - 8)) and 0xFF).toByte())
                bits -= 8
            }
        }
        return out.toByteArray()
    }
}
