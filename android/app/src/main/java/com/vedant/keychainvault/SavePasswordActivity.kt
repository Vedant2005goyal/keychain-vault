package com.vedant.keychainvault

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors

class SavePasswordActivity : AppCompatActivity() {

    private val bgExecutor = Executors.newSingleThreadExecutor()

    private lateinit var titleInput: EditText
    private lateinit var userInput: EditText
    private lateinit var passInput: EditText
    private lateinit var masterPwdInput: EditText
    private lateinit var errorText: TextView

    private var domainArg = ""
    private var urlArg = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_save_password)

        domainArg = intent.getStringExtra(EXTRA_DOMAIN) ?: ""
        urlArg = intent.getStringExtra(EXTRA_URL) ?: ""

        titleInput = findViewById(R.id.save_title_input)
        userInput = findViewById(R.id.save_user_input)
        passInput = findViewById(R.id.save_pass_input)
        masterPwdInput = findViewById(R.id.save_master_input)
        errorText = findViewById(R.id.save_error)

        titleInput.setText(intent.getStringExtra(EXTRA_TITLE) ?: domainArg)
        userInput.setText(intent.getStringExtra(EXTRA_USERNAME) ?: "")
        passInput.setText(intent.getStringExtra(EXTRA_PASSWORD) ?: "")

        findViewById<Button>(R.id.save_generate_btn).setOnClickListener {
            passInput.setText(VaultCrypto.generateStrongPassword())
        }

        findViewById<Button>(R.id.save_cancel_btn).setOnClickListener { finish() }

        val bioSaveBtn = findViewById<Button>(R.id.save_bio_btn)
        val hasSessionPwd = !VaultSession.masterPassword.isNullOrEmpty()
        if (hasSessionPwd) {
            masterPwdInput.visibility = View.GONE
            bioSaveBtn.visibility = View.GONE
        } else if (VaultRepository.hasBiometricBinding(this)) {
            bioSaveBtn.visibility = View.VISIBLE
            bioSaveBtn.setOnClickListener { promptBiometricSave() }
        }

        findViewById<Button>(R.id.save_confirm_btn).setOnClickListener {
            val pwd = VaultSession.masterPassword ?: masterPwdInput.text.toString()
            if (pwd.isBlank()) {
                showError("Enter master password or use Fingerprint.")
                return@setOnClickListener
            }
            persistEntry(pwd)
        }
    }

    private fun promptBiometricSave() {
        val cipher = runCatching { VaultRepository.createBiometricDecryptCipher(this) }.getOrNull()
        if (cipher == null) {
            showError("Fingerprint unavailable; enter master password.")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher ?: return
                    runCatching { VaultRepository.unwrapBiometricPassword(this@SavePasswordActivity, c) }
                        .onSuccess { persistEntry(it) }
                        .onFailure { showError("Fingerprint failed; enter master password.") }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Save Password")
            .setSubtitle("Verify fingerprint to encrypt and save")
            .setNegativeButtonText("Use Password")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun persistEntry(masterPassword: String) {
        errorText.visibility = View.GONE
        val rawTitle = titleInput.text.toString().trim()
        val domain = domainArg.ifEmpty { VaultCrypto.extractDomain(rawTitle) }
        val url = urlArg.ifEmpty { if (domain.isNotEmpty()) "https://$domain" else "" }
        val password = passInput.text.toString()
        if (password.isBlank()) {
            showError("Password cannot be empty.")
            return
        }

        val entry = VaultEntry(
            id = "",
            title = rawTitle.ifEmpty { domain.ifEmpty { "Saved Login" } },
            url = url,
            domain = domain,
            username = userInput.text.toString().trim(),
            password = password,
            notes = "",
            otpauth = ""
        )

        bgExecutor.execute {
            val res = runCatching {
                VaultRepository.upsertAndPersist(this, entry, masterPassword)
            }
            runOnUiThread {
                res.onSuccess {
                    Toast.makeText(this, "Saved to Passwords", Toast.LENGTH_SHORT).show()
                    finish()
                }.onFailure {
                    showError("Wrong master password or failed to save.")
                }
            }
        }
    }

    private fun showError(msg: String) {
        errorText.text = msg
        errorText.setTextColor(Color.parseColor("#FF453A"))
        errorText.visibility = View.VISIBLE
    }

    companion object {
        private const val EXTRA_TITLE = "title"
        private const val EXTRA_DOMAIN = "domain"
        private const val EXTRA_URL = "url"
        private const val EXTRA_USERNAME = "username"
        private const val EXTRA_PASSWORD = "password"

        fun createIntent(
            context: Context,
            title: String,
            domain: String,
            url: String,
            username: String,
            password: String
        ): Intent {
            return Intent(context, SavePasswordActivity::class.java).apply {
                putExtra(EXTRA_TITLE, title)
                putExtra(EXTRA_DOMAIN, domain)
                putExtra(EXTRA_URL, url)
                putExtra(EXTRA_USERNAME, username)
                putExtra(EXTRA_PASSWORD, password)
            }
        }
    }
}
