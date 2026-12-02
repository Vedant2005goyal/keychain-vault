package com.vedant.keychainvault

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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

    private enum class Category(val label: String) {
        ALL("All"),
        CODES("Codes"),
        SECURITY("Security")
    }

    private enum class Screen {
        LOCK, HOME, LIST, DETAIL
    }

    private val bgExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var totpTicker: Runnable? = null

    private var currentScreen = Screen.LOCK
    private var activeCategory = Category.ALL
    private var detailFromHomeSearch = false
    private var sortAsc = true
    private var selectedEntry: VaultEntry? = null
    private var passwordExpanded = false
    private var suppressAutoLock = false
    private var autoPromptedThisLock = false

    private lateinit var lockView: ScrollView
    private lateinit var homeView: LinearLayout
    private lateinit var listView: LinearLayout
    private lateinit var detailView: ScrollView

    private lateinit var lockFpBadge: View
    private lateinit var lockTitleText: TextView
    private lateinit var vaultStatusText: TextView
    private lateinit var usePasswordBtn: Button
    private lateinit var lockFormBox: LinearLayout
    private lateinit var passwordInput: EditText
    private lateinit var lockErrorText: TextView
    private lateinit var bioUnlockBtn: Button
    private lateinit var clearVaultBtn: Button

    private lateinit var autofillBanner: TextView
    private lateinit var homeTilesBox: LinearLayout
    private lateinit var homeSearchInput: EditText
    private lateinit var homeSearchRecycler: RecyclerView
    private lateinit var countAll: TextView
    private lateinit var countCodes: TextView
    private lateinit var countSecurity: TextView

    private lateinit var listLargeTitle: TextView
    private lateinit var listSearchInput: EditText
    private lateinit var sortBtn: Button

    private lateinit var homeAdapter: EntryAdapter
    private lateinit var listAdapter: EntryAdapter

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

        val crashPrefs = getSharedPreferences("crash_log", MODE_PRIVATE)
        val previousCrash = crashPrefs.getString("last_trace", null)
        if (!previousCrash.isNullOrBlank()) {
            crashPrefs.edit().remove("last_trace").apply()
            showCrashFallback(previousCrash)
            return
        }

        val prevHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            crashPrefs.edit().putString("last_trace", throwable.stackTraceToString()).commit()
            prevHandler?.uncaughtException(thread, throwable)
        }

        try {
            initMainUi()
        } catch (t: Throwable) {
            showCrashFallback(t.stackTraceToString())
        }
    }

    private fun showCrashFallback(trace: String) {
        val scroll = ScrollView(this).apply { setBackgroundColor(Color.BLACK) }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(24), dp(16), dp(24))
        }
        val header = TextView(this).apply {
            text = "Startup Error (tap Copy and share)"
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#FF453A"))
        }
        val copyBtn = Button(this).apply {
            text = "Copy Error"
            setOnClickListener { copyText(trace, "error") }
        }
        val body = TextView(this).apply {
            text = trace
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.WHITE)
        }
        box.addView(header)
        box.addView(copyBtn)
        box.addView(body)
        scroll.addView(box)
        setContentView(scroll)
    }

    private fun initMainUi() {
        setContentView(R.layout.activity_main)

        lockView = findViewById(R.id.lock_view)
        homeView = findViewById(R.id.home_view)
        listView = findViewById(R.id.list_view)
        detailView = findViewById(R.id.detail_view)

        lockFpBadge = findViewById(R.id.lock_fp_badge)
        lockTitleText = findViewById(R.id.lock_title_text)
        vaultStatusText = findViewById(R.id.vault_status_text)
        usePasswordBtn = findViewById(R.id.use_password_btn)
        lockFormBox = findViewById(R.id.lock_form_box)
        passwordInput = findViewById(R.id.master_password_input)
        lockErrorText = findViewById(R.id.lock_error_text)
        bioUnlockBtn = findViewById(R.id.bio_unlock_btn)
        clearVaultBtn = findViewById(R.id.clear_vault_btn)

        autofillBanner = findViewById(R.id.autofill_banner)
        homeTilesBox = findViewById(R.id.home_tiles_box)
        homeSearchInput = findViewById(R.id.home_search_input)
        homeSearchRecycler = findViewById(R.id.home_search_recycler)
        countAll = findViewById(R.id.count_all)
        countCodes = findViewById(R.id.count_codes)
        countSecurity = findViewById(R.id.count_security)

        listLargeTitle = findViewById(R.id.list_large_title)
        listSearchInput = findViewById(R.id.list_search_input)
        sortBtn = findViewById(R.id.sort_btn)

        homeSearchRecycler.layoutManager = LinearLayoutManager(this)
        homeAdapter = EntryAdapter { entry -> openDetail(entry, fromHomeSearch = true) }
        homeSearchRecycler.adapter = homeAdapter

        val listRecycler = findViewById<RecyclerView>(R.id.vault_recycler)
        listRecycler.layoutManager = LinearLayoutManager(this)
        listAdapter = EntryAdapter { entry -> openDetail(entry, fromHomeSearch = false) }
        listRecycler.adapter = listAdapter

        findViewById<View>(R.id.lock_icon_wrap).setOnClickListener {
            if (VaultRepository.hasSavedVault(this) && VaultRepository.hasBiometricBinding(this)) {
                promptBioUnlock()
            }
        }
        usePasswordBtn.setOnClickListener {
            passwordExpanded = true
            refreshLockUi()
            passwordInput.requestFocus()
        }
        findViewById<Button>(R.id.import_file_btn).setOnClickListener {
            suppressAutoLock = true
            pickVaultLauncher.launch(arrayOf("*/*"))
        }
        findViewById<Button>(R.id.sync_url_btn).setOnClickListener { showSyncUrlDialog(fromUnlocked = false) }
        findViewById<Button>(R.id.unlock_btn).setOnClickListener {
            unlockVault(passwordInput.text.toString())
        }
        bioUnlockBtn.setOnClickListener { promptBioUnlock() }
        clearVaultBtn.setOnClickListener {
            VaultRepository.clearVault(this)
            passwordExpanded = false
            refreshLockUi()
            toast("Removed saved vault")
        }

        autofillBanner.setOnClickListener { openAutofillSettings() }

        val openAdd = View.OnClickListener {
            suppressAutoLock = true
            startActivity(SavePasswordActivity.createIntent(this, "", "", "", "", ""))
        }
        findViewById<Button>(R.id.home_add_btn).setOnClickListener(openAdd)
        findViewById<Button>(R.id.list_add_btn).setOnClickListener(openAdd)
        findViewById<Button>(R.id.home_menu_btn).setOnClickListener { showMoreMenu(it) }

        findViewById<LinearLayout>(R.id.tile_all).setOnClickListener { openCategory(Category.ALL) }
        findViewById<LinearLayout>(R.id.tile_codes).setOnClickListener { openCategory(Category.CODES) }
        findViewById<LinearLayout>(R.id.tile_security).setOnClickListener { openCategory(Category.SECURITY) }

        findViewById<Button>(R.id.list_back_btn).setOnClickListener { showScreen(Screen.HOME) }
        findViewById<Button>(R.id.detail_back_btn).setOnClickListener {
            stopTotpTicker()
            selectedEntry = null
            showScreen(if (detailFromHomeSearch) Screen.HOME else Screen.LIST)
        }
        findViewById<Button>(R.id.detail_delete_btn).setOnClickListener { confirmDeleteSelected() }

        sortBtn.setOnClickListener {
            sortAsc = !sortAsc
            sortBtn.text = if (sortAsc) "↑↓" else "↓↑"
            renderCategoryList()
        }

        homeSearchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                renderHome()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        listSearchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                renderCategoryList()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when (currentScreen) {
                    Screen.DETAIL -> {
                        stopTotpTicker()
                        selectedEntry = null
                        showScreen(if (detailFromHomeSearch) Screen.HOME else Screen.LIST)
                    }
                    Screen.LIST -> showScreen(Screen.HOME)
                    else -> {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                    }
                }
            }
        })

        if (VaultSession.entries != null) {
            showScreen(Screen.HOME)
            renderHome()
        } else {
            showScreen(Screen.LOCK)
            refreshLockUi()
        }
    }

    override fun onResume() {
        super.onResume()
        suppressAutoLock = false
        if (currentScreen == Screen.LOCK) {
            maybeAutoPromptFingerprint()
        } else if (VaultSession.entries != null) {
            refreshAutofillBanner()
            if (currentScreen == Screen.HOME) renderHome()
            if (currentScreen == Screen.LIST) renderCategoryList()
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !suppressAutoLock && currentScreen != Screen.LOCK) {
            lockVault()
        }
    }

    private fun maybeAutoPromptFingerprint() {
        if (autoPromptedThisLock || passwordExpanded) return
        val hasVault = VaultRepository.hasSavedVault(this)
        val hasBio = hasVault && VaultRepository.hasBiometricBinding(this)
        if (hasVault && hasBio) {
            autoPromptedThisLock = true
            promptBioUnlock()
        }
    }

    private fun showScreen(screen: Screen) {
        currentScreen = screen
        lockView.visibility = if (screen == Screen.LOCK) View.VISIBLE else View.GONE
        homeView.visibility = if (screen == Screen.HOME) View.VISIBLE else View.GONE
        listView.visibility = if (screen == Screen.LIST) View.VISIBLE else View.GONE
        detailView.visibility = if (screen == Screen.DETAIL) View.VISIBLE else View.GONE
    }

    private fun refreshLockUi() {
        val hasVault = VaultRepository.hasSavedVault(this)
        val hasBio = hasVault && VaultRepository.hasBiometricBinding(this)
        val showMinimalBio = hasVault && hasBio && !passwordExpanded

        lockFpBadge.visibility = if (hasVault && hasBio) View.VISIBLE else View.GONE
        usePasswordBtn.visibility = if (showMinimalBio) View.VISIBLE else View.GONE
        lockFormBox.visibility = if (showMinimalBio) View.GONE else View.VISIBLE

        if (!hasVault) {
            lockTitleText.text = "Passwords"
            vaultStatusText.text = "Import vault.enc or pull from Mac to begin."
        } else if (hasBio) {
            lockTitleText.text = "Passwords Is Locked"
            vaultStatusText.text = "Use fingerprint or enter your password to continue."
        } else {
            lockTitleText.text = "Passwords Is Locked"
            vaultStatusText.text = "Enter your master password to continue."
        }

        bioUnlockBtn.visibility = if (hasBio && !showMinimalBio) View.VISIBLE else View.GONE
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
                4 -> {
                    suppressAutoLock = true
                    exportVaultLauncher.launch("vault.enc")
                }
                5 -> lockVault()
            }
            true
        }
        popup.show()
    }

    private fun showSyncUrlDialog(fromUnlocked: Boolean) {
        val input = EditText(this).apply {
            hint = "Paste #sync URL from node sync.mjs"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#8E8E93"))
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
                            if (fromUnlocked) renderHome() else refreshLockUi()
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
                    passwordExpanded = false
                    autoPromptedThisLock = false
                    passwordInput.setText("")
                    homeSearchInput.setText("")
                    showScreen(Screen.HOME)
                    refreshAutofillBanner()
                    renderHome()
                }.onFailure {
                    passwordExpanded = true
                    refreshLockUi()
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
                        .onFailure {
                            passwordExpanded = true
                            refreshLockUi()
                            showLockError("Fingerprint failed; enter master password.")
                        }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON) {
                        passwordExpanded = true
                        refreshLockUi()
                        passwordInput.requestFocus()
                    }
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

    private fun lockVault() {
        stopTotpTicker()
        selectedEntry = null
        passwordExpanded = false
        autoPromptedThisLock = false
        VaultSession.clear()
        showScreen(Screen.LOCK)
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
        suppressAutoLock = true
        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(intent) }.onFailure {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun renderHome() {
        val entries = VaultSession.entries ?: return
        val codesCount = entries.count { it.otpauth.isNotBlank() }
        val securityCount = entries.count { VaultCrypto.securityReason(it, entries) != null }

        countAll.text = entries.size.toString()
        countCodes.text = codesCount.toString()
        countSecurity.text = securityCount.toString()

        val q = homeSearchInput.text.toString().trim().lowercase()
        if (q.isEmpty()) {
            homeTilesBox.visibility = View.VISIBLE
            homeSearchRecycler.visibility = View.GONE
        } else {
            homeTilesBox.visibility = View.GONE
            homeSearchRecycler.visibility = View.VISIBLE
            val filtered = entries.filter {
                VaultCrypto.formatServiceTitle(it).lowercase().contains(q) ||
                    it.domain.lowercase().contains(q) ||
                    it.username.lowercase().contains(q)
            }.sortedBy { VaultCrypto.formatServiceTitle(it).lowercase() }
            homeAdapter.submitGrouped(filtered, entries, showSecurityReason = false)
        }
    }

    private fun openCategory(category: Category) {
        activeCategory = category
        listLargeTitle.text = category.label
        listSearchInput.setText("")
        showScreen(Screen.LIST)
        renderCategoryList()
    }

    private fun renderCategoryList() {
        val entries = VaultSession.entries ?: return
        val base = when (activeCategory) {
            Category.ALL -> entries
            Category.CODES -> entries.filter { it.otpauth.isNotBlank() }
            Category.SECURITY -> entries.filter { VaultCrypto.securityReason(it, entries) != null }
        }
        val q = listSearchInput.text.toString().trim().lowercase()
        val filtered = if (q.isEmpty()) base else base.filter {
            VaultCrypto.formatServiceTitle(it).lowercase().contains(q) ||
                it.domain.lowercase().contains(q) ||
                it.username.lowercase().contains(q)
        }

        val sorted = filtered.sortedWith(
            compareBy<VaultEntry> { VaultCrypto.formatServiceTitle(it).lowercase() }
        )
        val ordered = if (sortAsc) sorted else sorted.reversed()
        listAdapter.submitGrouped(
            ordered,
            entries,
            showSecurityReason = activeCategory == Category.SECURITY
        )
    }

    private fun openDetail(entry: VaultEntry, fromHomeSearch: Boolean) {
        stopTotpTicker()
        selectedEntry = entry
        detailFromHomeSearch = fromHomeSearch
        showScreen(Screen.DETAIL)

        findViewById<Button>(R.id.detail_back_btn).text =
            if (fromHomeSearch) "‹ Passwords" else "‹ ${activeCategory.label}"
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
                setTextColor(Color.WHITE)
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
            val websiteText = entry.domain.ifEmpty { entry.url }
            val urlNode = addKvRow(card, "Website", websiteText) {
                val targetUrl = entry.url.ifEmpty { "https://$websiteText" }
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl))) }
            }
            urlNode.setTextColor(Color.parseColor("#0A84FF"))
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
                                stopTotpTicker()
                                selectedEntry = null
                                showScreen(if (detailFromHomeSearch) Screen.HOME else Screen.LIST)
                                if (currentScreen == Screen.HOME) renderHome() else renderCategoryList()
                                toast("Deleted")
                            }
                        }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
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
                setBackgroundColor(Color.parseColor("#38383A"))
            })
        }

        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(13), 0, dp(13))
        }

        val labelView = TextView(this).apply {
            text = label
            textSize = 15f
            setTextColor(Color.WHITE)
            setPadding(0, 0, dp(10), 0)
        }

        val valueView = TextView(this).apply {
            text = value
            textSize = 15f
            gravity = Gravity.END
            setTextColor(Color.parseColor("#8E8E93"))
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
                setTextColor(Color.WHITE)
                background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_pill)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(28)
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
