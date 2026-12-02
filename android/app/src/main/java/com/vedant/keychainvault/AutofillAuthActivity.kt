package com.vedant.keychainvault

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import java.util.concurrent.Executors

class AutofillAuthActivity : AppCompatActivity() {

    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var webDomains: List<String> = emptyList()
    private var packageNameArg: String = ""
    private var pickerOnly: Boolean = false

    private val bgExecutor = Executors.newSingleThreadExecutor()
    private lateinit var authBox: LinearLayout
    private lateinit var pickerBox: LinearLayout
    private lateinit var passwordInput: EditText
    private lateinit var errorText: TextView
    private lateinit var adapter: EntryAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_autofill_auth)

        usernameId = getParcelableCompat(intent, EXTRA_USERNAME_ID)
        passwordId = getParcelableCompat(intent, EXTRA_PASSWORD_ID)
        webDomains = intent.getStringArrayListExtra(EXTRA_WEB_DOMAINS) ?: emptyList()
        packageNameArg = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: ""
        pickerOnly = intent.getBooleanExtra(EXTRA_PICKER_ONLY, false)

        authBox = findViewById(R.id.af_auth_box)
        pickerBox = findViewById(R.id.af_picker_box)
        passwordInput = findViewById(R.id.af_password_input)
        errorText = findViewById(R.id.af_error)

        val recycler = findViewById<RecyclerView>(R.id.af_recycler)
        recycler.layoutManager = LinearLayoutManager(this)
        adapter = EntryAdapter { entry -> returnDatasetResult(entry) }
        recycler.adapter = adapter

        findViewById<EditText>(R.id.af_search).addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                filterPicker(s?.toString() ?: "")
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        findViewById<Button>(R.id.af_unlock_btn).setOnClickListener {
            unlockWithPassword(passwordInput.text.toString())
        }

        val bioBtn = findViewById<Button>(R.id.af_bio_btn)
        if (VaultRepository.hasBiometricBinding(this)) {
            bioBtn.visibility = View.VISIBLE
            bioBtn.setOnClickListener { promptBiometric() }
        }

        val currentEntries = VaultSession.entries
        if (currentEntries != null) {
            showPicker(currentEntries)
        } else {
            authBox.visibility = View.VISIBLE
            pickerBox.visibility = View.GONE
            if (VaultRepository.hasBiometricBinding(this)) {
                promptBiometric()
            }
        }
    }

    private fun promptBiometric() {
        val cipher = runCatching { VaultRepository.createBiometricDecryptCipher(this) }.getOrNull()
        if (cipher == null) {
            errorText.text = "Fingerprint unavailable; enter master password."
            errorText.visibility = View.VISIBLE
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher ?: return
                    runCatching { VaultRepository.unwrapBiometricPassword(this@AutofillAuthActivity, authedCipher) }
                        .onSuccess { unlockWithPassword(it, fromAuth = true) }
                        .onFailure {
                            errorText.text = "Fingerprint decryption failed; use master password."
                            errorText.visibility = View.VISIBLE
                        }
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Passwords")
            .setSubtitle("Verify fingerprint to autofill")
            .setNegativeButtonText("Use Password")
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun unlockWithPassword(password: String, fromAuth: Boolean = false) {
        errorText.visibility = View.GONE
        val vaultJson = VaultRepository.readSavedVaultJson(this)
        if (vaultJson == null) {
            finish()
            return
        }

        bgExecutor.execute {
            val res = runCatching { VaultCrypto.decryptVault(vaultJson, password) }
            runOnUiThread {
                res.onSuccess { payload ->
                    VaultSession.entries = payload.entries
                    VaultSession.exportedAt = payload.exportedAt
                    VaultSession.masterPassword = password
                    if (!pickerOnly) {
                        val matches = VaultAutofillService.matchEntries(
                            payload.entries,
                            webDomains,
                            packageNameArg
                        )
                        if (matches.size == 1) {
                            returnDatasetResult(matches.first())
                            return@onSuccess
                        }
                    }
                    showPicker(payload.entries)
                }.onFailure {
                    if (!fromAuth) {
                        errorText.text = "Wrong master password."
                        errorText.visibility = View.VISIBLE
                    }
                }
            }
        }
    }

    private fun showPicker(entries: List<VaultEntry>) {
        authBox.visibility = View.GONE
        pickerBox.visibility = View.VISIBLE
        filterPicker("")
    }

    private fun filterPicker(query: String) {
        val entries = VaultSession.entries ?: return
        val q = query.trim().lowercase()
        val matched = if (q.isEmpty()) {
            val suggested = VaultAutofillService.matchEntries(entries, webDomains, packageNameArg)
            val rest = entries.filter { it !in suggested }
                .sortedBy { VaultCrypto.formatServiceTitle(it).lowercase() }
            suggested + rest
        } else {
            entries.filter {
                VaultCrypto.formatServiceTitle(it).lowercase().contains(q) ||
                    it.domain.lowercase().contains(q) ||
                    it.username.lowercase().contains(q)
            }.sortedBy { VaultCrypto.formatServiceTitle(it).lowercase() }
        }
        adapter.submit(matched)
    }

    private fun returnDatasetResult(entry: VaultEntry) {
        val dataset: Dataset? = VaultAutofillService.buildDataset(this, entry, usernameId, passwordId)
        if (dataset == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val reply = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
        }
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    @Suppress("DEPRECATION")
    private fun getParcelableCompat(intent: Intent, key: String): AutofillId? {
        return if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(key, AutofillId::class.java)
        } else {
            intent.getParcelableExtra(key)
        }
    }

    companion object {
        private const val EXTRA_USERNAME_ID = "username_id"
        private const val EXTRA_PASSWORD_ID = "password_id"
        private const val EXTRA_WEB_DOMAINS = "web_domains"
        private const val EXTRA_PACKAGE_NAME = "package_name"
        private const val EXTRA_PICKER_ONLY = "picker_only"

        fun createIntent(context: Context, parsed: ParsedForm, pickerOnly: Boolean): Intent {
            return Intent(context, AutofillAuthActivity::class.java).apply {
                putExtra(EXTRA_USERNAME_ID, parsed.usernameId)
                putExtra(EXTRA_PASSWORD_ID, parsed.primaryPasswordId)
                putStringArrayListExtra(EXTRA_WEB_DOMAINS, ArrayList(parsed.webDomains))
                putExtra(EXTRA_PACKAGE_NAME, parsed.packageName)
                putExtra(EXTRA_PICKER_ONLY, pickerOnly)
            }
        }
    }
}
