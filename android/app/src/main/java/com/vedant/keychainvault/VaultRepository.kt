package com.vedant.keychainvault

import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.time.Instant
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object VaultSession {
    @Volatile
    var entries: List<VaultEntry>? = null

    @Volatile
    var exportedAt: String = ""

    @Volatile
    var masterPassword: String? = null

    fun clear() {
        entries = null
        exportedAt = ""
        masterPassword = null
    }
}

object VaultRepository {
    private const val VAULT_FILE = "vault.enc"
    private const val PREFS_NAME = "bio_vault"
    private const val KEY_ALIAS = "keychain_vault_bio_key"
    private const val PREF_BIO_IV = "bio_iv"
    private const val PREF_BIO_DATA = "bio_data"

    fun hasSavedVault(context: Context): Boolean = vaultFile(context).exists()

    fun readSavedVaultJson(context: Context): String? {
        val f = vaultFile(context)
        return if (f.exists()) f.readText(Charsets.UTF_8) else null
    }

    fun saveVaultJson(context: Context, json: String) {
        val obj = JSONObject(json)
        require(obj.optInt("v", 0) == 1 && obj.optString("kdf") == "PBKDF2-SHA256" && obj.has("data")) {
            "Not a valid vault.enc file"
        }
        vaultFile(context).writeText(json, Charsets.UTF_8)
    }

    fun upsertAndPersist(
        context: Context,
        entry: VaultEntry,
        masterPassword: String
    ): List<VaultEntry> {
        val current = VaultSession.entries ?: run {
            val saved = readSavedVaultJson(context)
            if (saved != null) VaultCrypto.decryptVault(saved, masterPassword).entries else emptyList()
        }

        val updated = current.toMutableList()
        val existingIdx = updated.indexOfFirst {
            it.id == entry.id ||
                (entry.domain.isNotEmpty() &&
                    it.domain.equals(entry.domain, ignoreCase = true) &&
                    it.username.equals(entry.username, ignoreCase = true))
        }
        val finalEntry = if (entry.id.isBlank()) {
            entry.copy(id = UUID.randomUUID().toString())
        } else {
            entry
        }

        if (existingIdx >= 0) {
            updated[existingIdx] = finalEntry.copy(id = updated[existingIdx].id)
        } else {
            updated.add(finalEntry)
        }

        persistEntries(context, updated, masterPassword)
        return updated
    }

    fun deleteAndPersist(
        context: Context,
        entryId: String,
        masterPassword: String
    ): List<VaultEntry> {
        val current = VaultSession.entries ?: emptyList()
        val updated = current.filterNot { it.id == entryId }
        persistEntries(context, updated, masterPassword)
        return updated
    }

    private fun persistEntries(
        context: Context,
        entries: List<VaultEntry>,
        masterPassword: String
    ) {
        val now = Instant.now().toString()
        val payload = VaultPayload(exportedAt = now, entries = entries)
        val encrypted = VaultCrypto.encryptVault(payload, masterPassword)
        saveVaultJson(context, encrypted)
        VaultSession.entries = entries
        VaultSession.exportedAt = now
        VaultSession.masterPassword = masterPassword
    }

    fun clearVault(context: Context) {
        vaultFile(context).delete()
        clearBiometric(context)
        VaultSession.clear()
    }

    fun fetchFromSyncInput(rawInput: String): String {
        val trimmed = rawInput.trim()
        val syncUrl = if (trimmed.contains("#sync=")) {
            val hash = trimmed.substringAfter("#")
            Uri.parse("https://placeholder/?$hash").getQueryParameter("sync") ?: trimmed
        } else {
            trimmed
        }

        val parsed = URL(syncUrl)
        require(parsed.protocol == "https" || parsed.host == "localhost" || parsed.host == "127.0.0.1") {
            "Sync URL must use HTTPS"
        }

        val conn = (parsed.openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 10_000
            useCaches = false
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("Sync link expired or failed ($code)")
            }
            return conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
        } finally {
            conn.disconnect()
        }
    }

    fun hasBiometricBinding(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.contains(PREF_BIO_IV) && prefs.contains(PREF_BIO_DATA)
    }

    fun clearBiometric(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        }
    }

    fun createBiometricEncryptCipher(): Cipher {
        val key = getOrCreateBioKey()
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    fun createBiometricDecryptCipher(context: Context): Cipher {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ivB64 = prefs.getString(PREF_BIO_IV, null)
            ?: throw IllegalStateException("Biometric key not configured")
        val iv = Base64.decode(ivB64, Base64.DEFAULT)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = ks.getKey(KEY_ALIAS, null) as SecretKey
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        }
    }

    fun saveBiometricWrappedPassword(context: Context, cipher: Cipher, password: String) {
        val encrypted = cipher.doFinal(password.toByteArray(Charsets.UTF_8))
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(PREF_BIO_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(PREF_BIO_DATA, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }

    fun unwrapBiometricPassword(context: Context, cipher: Cipher): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val dataB64 = prefs.getString(PREF_BIO_DATA, null)
            ?: throw IllegalStateException("Biometric data missing")
        val encrypted = Base64.decode(dataB64, Base64.DEFAULT)
        return String(cipher.doFinal(encrypted), Charsets.UTF_8)
    }

    private fun getOrCreateBioKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .build()

        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }
            .generateKey()
    }

    private fun vaultFile(context: Context): File = File(context.filesDir, VAULT_FILE)
}
