package com.vedant.keychainvault

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private val bgExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var totpTicker: Runnable? = null

    private var onlyCodes = false
    private var sortAsc = true
    private var selectedEntry: VaultEntry? = null

    private lateinit var lockView: ScrollView
    private lateinit var vaultView: LinearLayout
    private lateinit var detailView: ScrollView

    private lateinit var vaultStatusText: TextView
    private lateinit var passwordInput: EditText
    private lateinit var lockErrorText: TextView
    private lateinit var bioUnlockBtn: Button
    private lateinit var clearVaultBtn: Button
    private lateinit var autofillBanner: TextView
    private lateinit var tileAll: LinearLayout
    private lateinit var tileCodes: LinearLayout
    private lateinit var countAll: TextView
    private lateinit var countCodes: TextView
    private lateinit var sortBtn: Button
    private lateinit var searchInput: EditText
    private lateinit var adapter: EntryAdapter

    private val pickVaultLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            runCatching {
                val json = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.readText()
                    ?: throw IllegalStateException("Could not read file")
                VaultRepository.saveVaultJson(this, json)
            }.onSuccess {
                refreshLockUi()
                toast("Imported vault.enc")
            }.onFailure {
                showLockError(it.message ?: "Invalid vault.enc file")
            }
        }

    private val exportVaultLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
            if (uri == null) return@registerForActivityResult
            val json = VaultRepository.readSavedVaultJson(this) ?: return@registerForActivityResult
            runCatching {
                contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(json.toByteArray(Charsets.UTF_8))
                }
            }.onSuccess {
                toast("Exported vault.enc")
            }.onFailure {
                toast("Export failed")
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        lockView = findViewById(R.id.lock_view)
        vaultView = findViewById(R.id.vault_view)
        detailView = findViewById(R.id.detail_view)

        vaultStatusText = findViewById(R.id.vault_status_text)
        passwordInput = findViewById(R.id.master_password_input)
        lockErrorText = findViewById(R.id.lock_error_text)
        bioUnlockBtn = findViewById(R.id.bio_unlock_btn)
        clearVaultBtn = findViewById(R.id.clear_vault_btn)
        autofillBanner = findViewById(R.id.autofill_banner)
        tileAll = findViewById(R.id.tile_all)
        tileCodes = findViewById(R.id.tile_codes)
        countAll = findViewById(R.id.count_all)
        countCodes = findViewById(R.id.count_codes)
        sortBtn = findViewById(R.id.sort_btn)
        searchInput = findViewById(R.id.search_input)

        val recycler = findViewById<RecyclerView>(R.id.vault_recycler)
        recycler.layoutManager = LinearLayoutManager(this)
        adapter = EntryAdapter { entry -> openDetail(entry) }
        recycler.adapter = adapter

        findViewById<Button>(R.id.import_file_btn).setOnClickListener {
            pickVaultLauncher.launch(arrayOf("*/*"))
        }
        findViewById<Button>(R.id.sync_url_btn).setOnClickListener { showSyncUrlDialog(fromUnlocked = false) }
        findViewById<Button>(R.id.unlock_btn).setOnClickListener {
            unlockVault(passwordInput.text.toString())
        }
        bioUnlockBtn.setOnClickListener { promptBioUnlock() }
        clearVaultBtn.setOnClickListener {
            VaultRepository.clearVault(this)
            refreshLockUi()
            toast("Removed saved vault")
        }

        autofillBanner.setOnClickListener { openAutofillSettings() }

        findViewById<Button>(R.id.add_entry_btn).setOnClickListener {
            startActivity(SavePasswordActivity.createIntent(this, "", "", "", "", ""))
        }

        sortBtn.setOnClickListener {
            sortAsc = !sortAsc
            sortBtn.text = if (sortAsc) "↑↓" else "↓↑"
            renderVaultList()
        }

        findViewById<Button>(R.id.menu_btn).setOnClickListener { showMoreMenu(it) }
        findViewById<Button>(R.id.detail_back_btn).setOnClickListener { closeDetail() }
        findViewById<Button>(R.id.detail_delete_btn).setOnClickListener { confirmDeleteSelected() }

        tileAll.setOnClickListener {
            onlyCodes = false
            renderVaultList()
        }
        tileCodes.setOnClickListener {
            onlyCodes = true
            renderVaultList()
        }

        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                renderVaultList()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (detailView.visibility == View.VISIBLE) {
                    closeDetail()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        if (VaultSession.entries != null) {
            showVaultScreen()
        } else {
            refreshLockUi()
        }
    }

    override fun onResume() {
        super.onResume()
        if (vaultView.visibility == View.VISIBLE) {
            refreshAutofillBanner()
            renderVaultList()
        }
    }

    private fun refreshLockUi() {
        val hasVault = VaultRepository.hasSavedVault(this)
        val hasBio = hasVault && VaultRepository.hasBiometricBinding(this)
        vaultStatusText.text = if (hasVault) "Saved vault.enc ready" else "Import vault.enc or pull from Mac"
        bioUnlockBtn.visibility = if (hasBio) View.VISIBLE else View.GONE
        clearVaultBtn.visibility = if (hasVault) View.VISIBLE else View.GONE
        lockErrorText.visibility = View.GONE
    }

    private fun showLockError(msg: String) {
        lockErrorText.text = msg
        lockErrorText.visibility = View.VISIBLE
    }

    private fun showMoreMenu(anchor: View) {
        val popup = PopupMenu(this, anchor)
        val bioOn = VaultRepository.hasBiometricBinding(this)
        val afOn = getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true

        popup.menu.add(0, 1, 0, if (bioOn) "Disable Fingerprint" else "Enable Fingerprint")
        popup.menu.add(0, 2, 1, if (afOn) "Autofill: On (Help)" else "Enable Autofill")
        popup.menu.add(0, 3, 2, "Pull from Sync URL")
        popup.menu.add(0, 4, 3, "Export vault.enc")
        popup.menu.add(0, 5, 4, "Lock Vault")

        popup.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> toggleBiometric()
                2 -> openAutofillSettings()
                3 -> showSyncUrlDialog(fromUnlocked = true)
                4 -> exportVaultLauncher.launch("vault.enc")
                5 -> lockVault()
            }
            true
        }
        popup.show()
    }

    private fun showSyncUrlDialog(fromUnlocked: Boolean) {
        val input = EditText(this).apply {
            hint = "Paste #sync URL from node sync.mjs"
            setTextColor(Color.parseColor("#F5F5F7"))
            setHintTextColor(Color.parseColor("#98989D"))
        }
        AlertDialog.Builder(this)
            .setTitle("Pull from Mac")
            .setView(input)
            .setPositiveButton("Pull") { _, _ ->
                val raw = input.text.toString()
                if (raw.isBlank()) return@setPositiveButton
                bgExecutor.execute {
                    val res = runCatching {
                        val json = VaultRepository.fetchFromSyncInput(raw)
                        VaultRepository.saveVaultJson(this, json)
                        val pwd = VaultSession.masterPassword
                        if (fromUnlocked && pwd != null) {
                            val payload = VaultCrypto.decryptVault(json, pwd)
                            VaultSession.entries = payload.entries
                            VaultSession.exportedAt = payload.exportedAt
                        }
                    }
                    runOnUiThread {
                        res.onSuccess {
                            if (fromUnlocked) renderVaultList() else refreshLockUi()
                            toast("Synced vault.enc from Mac")
                        }.onFailure {
                            if (!fromUnlocked) showLockError(it.message ?: "Sync failed")
                            else toast(it.message ?: "Sync failed")
                        }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun unlockVault(password: String) {
        lockErrorText.visibility = View.GONE
        val vaultJson = VaultRepository.readSavedVaultJson(this)
        if (vaultJson == null) {
            showLockError("Import vault.enc first.")
            return
        }
        bgExecutor.execute {
            val res = runCatching { VaultCrypto.decryptVault(vaultJson, password) }
            runOnUiThread {
                res.onSuccess { payload ->
                    VaultSession.entries = payload.entries
                    VaultSession.exportedAt = payload.exportedAt
                    VaultSession.masterPassword = password
                    passwordInput.setText("")
                    showVaultScreen()
                }.onFailure {
                    showLockError("Wrong master password or corrupted vault.")
                }
            }
        }
    }

    private fun promptBioUnlock() {
        val cipher = runCatching { VaultRepository.createBiometricDecryptCipher(this) }.getOrNull()
        if (cipher == null) {
            showLockError("Fingerprint unavailable; enter master password.")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher ?: return
                    runCatching { VaultRepository.unwrapBiometricPassword(this@MainActivity, c) }
                        .onSuccess { unlockVault(it) }
                        .onFailure { showLockError("Fingerprint failed; enter master password.") }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Passwords")
            .setSubtitle("Verify fingerprint")
            .setNegativeButtonText("Use Password")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun toggleBiometric() {
        if (VaultRepository.hasBiometricBinding(this)) {
            VaultRepository.clearBiometric(this)
            toast("Fingerprint disabled")
            return
        }
        val pwd = VaultSession.masterPassword
        if (pwd.isNullOrEmpty()) {
            toast("Unlock with master password first")
            return
        }
        val cipher = runCatching { VaultRepository.createBiometricEncryptCipher() }.getOrElse {
            toast("Fingerprint setup unavailable")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher ?: return
                    runCatching { VaultRepository.saveBiometricWrappedPassword(this@MainActivity, c, pwd) }
                        .onSuccess { toast("Fingerprint enabled") }
                        .onFailure { toast("Failed to save fingerprint key") }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Fingerprint")
            .setSubtitle("Confirm fingerprint to unlock faster")
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun showVaultScreen() {
        lockView.visibility = View.GONE
        detailView.visibility = View.GONE
        vaultView.visibility = View.VISIBLE
        onlyCodes = false
        searchInput.setText("")
        refreshAutofillBanner()
        renderVaultList()
    }

    private fun lockVault() {
        stopTotpTicker()
        selectedEntry = null
        VaultSession.clear()
        vaultView.visibility = View.GONE
        detailView.visibility = View.GONE
        lockView.visibility = View.VISIBLE
        refreshLockUi()
    }

    private fun refreshAutofillBanner() {
        val afm = getSystemService(AutofillManager::class.java)
        val afEnabled = afm?.hasEnabledAutofillServices() == true
        autofillBanner.visibility = if (afEnabled) View.GONE else View.VISIBLE
    }

    private fun openAutofillSettings() {
        val afm = getSystemService(AutofillManager::class.java)
        if (afm?.hasEnabledAutofillServices() == true) {
            AlertDialog.Builder(this)
                .setTitle("Autofill is Enabled")
                .setMessage(
                    "Android Autofill is active for Passwords.\n\n" +
                        "If it doesn't appear inside Chrome:\n" +
                        "1. Open Chrome → ⋮ → Settings\n" +
                        "2. Tap 'Autofill services'\n" +
                        "3. Select 'Autofill using another service'\n" +
                        "4. Force-close & reopen Chrome."
                )
                .setPositiveButton("OK", null)
                .setNeutralButton("System Settings") { _, _ -> launchSystemAutofillPicker() }
                .show()
            return
        }
        launchSystemAutofillPicker()
    }

    private fun launchSystemAutofillPicker() {
        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(intent) }.onFailure {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun renderVaultList() {
        val entries = VaultSession.entries ?: return
        val codesCount = entries.count { it.otpauth.isNotBlank() }
        countAll.text = entries.size.toString()
        countCodes.text = codesCount.toString()

        val activeTint = ColorStateList.valueOf(Color.parseColor("#0A84FF"))
        val inactiveTint = ColorStateList.valueOf(Color.parseColor("#32312F"))
        tileAll.backgroundTintList = if (!onlyCodes) activeTint else inactiveTint
        tileCodes.backgroundTintList = if (onlyCodes) activeTint else inactiveTint

        val q = searchInput.text.toString().trim().lowercase()
        val base = if (onlyCodes) entries.filter { it.otpauth.isNotBlank() } else entries
        val filtered = if (q.isEmpty()) base else base.filter {
            VaultCrypto.formatServiceTitle(it).lowercase().contains(q) ||
                it.domain.lowercase().contains(q) ||
                it.username.lowercase().contains(q)
        }

        val sorted = filtered.sortedWith(
            compareBy<VaultEntry> { VaultCrypto.formatServiceTitle(it).lowercase() }
        )
        adapter.submit(if (sortAsc) sorted else sorted.reversed())
    }

    private fun openDetail(entry: VaultEntry) {
        stopTotpTicker()
        selectedEntry = entry
        vaultView.visibility = View.GONE
        detailView.visibility = View.VISIBLE

        findViewById<Button>(R.id.detail_back_btn).text = if (onlyCodes) "‹ Codes" else "‹ All"
        findViewById<TextView>(R.id.detail_title).text = VaultCrypto.formatServiceTitle(entry)
        LogoLoader.bind(
            findViewById(R.id.detail_logo),
            findViewById(R.id.detail_monogram),
            entry
        )

        val card = findViewById<LinearLayout>(R.id.detail_card)
        card.removeAllViews()

        if (entry.username.isNotEmpty()) {
            addKvRow(card, "User Name", entry.username, actionText = "Copy") {
                copyText(entry.username, "username")
            }
        }
        if (entry.password.isNotEmpty()) {
            var shown = false
            val valView = addKvRow(card, "Password", "••••••••••••", actionText = "Copy") {
                copyText(entry.password, "password")
            }
            val rowParent = valView.parent as LinearLayout
            val showBtn = Button(this).apply {
                text = "Show"
                isAllCaps = false
                textSize = 12f
                setTextColor(Color.parseColor("#F5F5F7"))
                background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_pill)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(6) }
                setPadding(dp(10), 0, dp(10), 0)
                setOnClickListener {
                    shown = !shown
                    valView.text = if (shown) entry.password else "••••••••••••"
                    text = if (shown) "Hide" else "Show"
                }
            }
            rowParent.addView(showBtn, rowParent.childCount - 1)
        }
        if (entry.otpauth.isNotBlank()) {
            val codeView = addKvRow(card, "Verification Code", "--- ---", actionText = "Copy") {
                val code = VaultCrypto.computeTotp(entry.otpauth)?.code ?: return@addKvRow
                copyText(code, "2FA code")
            }
            codeView.setTextColor(Color.parseColor("#0A84FF"))
            codeView.typeface = Typeface.MONOSPACE

            val runnable = object : Runnable {
                override fun run() {
                    val res = runCatching { VaultCrypto.computeTotp(entry.otpauth) }.getOrNull()
                    if (res != null) {
                        val formatted = if (res.code.length == 6) {
                            "${res.code.substring(0, 3)} ${res.code.substring(3)}"
                        } else res.code
                        codeView.text = "$formatted (${res.remainingSec}s)"
                    }
                    mainHandler.postDelayed(this, 1000)
                }
            }
            totpTicker = runnable
            mainHandler.post(runnable)
        }
        if (entry.domain.isNotEmpty() || entry.url.isNotEmpty()) {
            addKvRow(card, "Website", entry.domain.ifEmpty { entry.url })
        }
        if (entry.notes.isNotEmpty()) {
            addKvRow(card, "Notes", entry.notes)
        }
    }

    private fun confirmDeleteSelected() {
        val entry = selectedEntry ?: return
        val pwd = VaultSession.masterPassword ?: return
        AlertDialog.Builder(this)
            .setTitle("Delete Password?")
            .setMessage("Remove ${VaultCrypto.formatServiceTitle(entry)} from this vault?")
            .setPositiveButton("Delete") { _, _ ->
                bgExecutor.execute {
                    runCatching { VaultRepository.deleteAndPersist(this, entry.id, pwd) }
                        .onSuccess {
                            runOnUiThread {
                                closeDetail()
                                renderVaultList()
                                toast("Deleted")
                            }
                        }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun closeDetail() {
        stopTotpTicker()
        selectedEntry = null
        detailView.visibility = View.GONE
        vaultView.visibility = View.VISIBLE
    }

    private fun stopTotpTicker() {
        totpTicker?.let { mainHandler.removeCallbacks(it) }
        totpTicker = null
    }

    private fun addKvRow(
        container: LinearLayout,
        label: String,
        value: String,
        actionText: String? = null,
        onAction: (() -> Unit)? = null
    ): TextView {
        if (container.childCount > 0) {
            container.addView(View(this).apply {
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1)
                setBackgroundColor(Color.parseColor("#3C3B38"))
            })
        }

        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }

        val labelView = TextView(this).apply {
            text = label
            textSize = 14f
            setTextColor(Color.parseColor("#F5F5F7"))
            setPadding(0, 0, dp(10), 0)
        }

        val valueView = TextView(this).apply {
            text = value
            textSize = 14f
            gravity = Gravity.END
            setTextColor(Color.parseColor("#98989D"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            if (onAction != null) setOnClickListener { onAction() }
        }

        row.addView(labelView)
        row.addView(valueView)

        if (actionText != null && onAction != null) {
            val btn = Button(this).apply {
                text = actionText
                isAllCaps = false
                textSize = 12f
                setTextColor(Color.parseColor("#F5F5F7"))
                background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_pill)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginStart = dp(8) }
                setPadding(dp(10), 0, dp(10), 0)
                setOnClickListener { onAction() }
            }
            row.addView(btn)
        }

        container.addView(row)
        return valueView
    }

    private fun copyText(text: String, label: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast("Copied $label")
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}
