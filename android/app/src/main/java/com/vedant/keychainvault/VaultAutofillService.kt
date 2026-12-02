package com.vedant.keychainvault

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.Toast
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.concurrent.Executors

data class ParsedForm(
    val usernameId: AutofillId?,
    val passwordIds: List<AutofillId>,
    val isNewPassword: Boolean,
    val webDomains: List<String>,
    val packageName: String,
    val usernameValue: String = "",
    val passwordValue: String = ""
) {
    val primaryPasswordId: AutofillId? get() = passwordIds.firstOrNull()
}

class VaultAutofillService : AutofillService() {

    private val bgExecutor = Executors.newSingleThreadExecutor()

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        if (!VaultRepository.hasSavedVault(this)) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = parseStructure(structure)
        val autofillIds = (listOfNotNull(parsed.usernameId) + parsed.passwordIds).toTypedArray()
        if (autofillIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val inlineReq = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest
        } else null

        val entries = VaultSession.entries
        if (entries == null) {
            val intent = AutofillAuthActivity.createIntent(this, parsed, pickerOnly = false)
            val pi = PendingIntent.getActivity(
                this,
                1001,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val presentation = makePresentation(this, "Unlock Passwords", "Tap to verify fingerprint")
            val responseBuilder = FillResponse.Builder()
            val inlinePres = makeInlinePresentation(this, inlineReq, 0, "Unlock Passwords", "Fingerprint", pi)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePres != null) {
                responseBuilder.setAuthentication(autofillIds, pi.intentSender, presentation, inlinePres)
            } else {
                responseBuilder.setAuthentication(autofillIds, pi.intentSender, presentation)
            }
            callback.onSuccess(responseBuilder.build())
            return
        }

        val matches = matchEntries(entries, parsed.webDomains, parsed.packageName)
        val responseBuilder = FillResponse.Builder()
        var inlineIndex = 0

        val addSuggest = {
            if (parsed.passwordIds.isNotEmpty()) {
                val generated = VaultCrypto.generateStrongPassword()
                val suggestPres = makePresentation(this, "Suggest Strong Password", generated)
                val suggestInline = makeInlinePresentation(
                    this,
                    inlineReq,
                    inlineIndex,
                    "Strong Password",
                    generated,
                    null
                )
                val builder = Dataset.Builder(suggestPres)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && suggestInline != null) {
                    builder.setInlinePresentation(suggestInline)
                }
                for (pid in parsed.passwordIds) {
                    builder.setValue(pid, AutofillValue.forText(generated))
                }
                responseBuilder.addDataset(builder.build())
                inlineIndex++
            }
        }

        if (parsed.isNewPassword) {
            addSuggest()
        }

        for (entry in matches.take(7)) {
            val title = VaultCrypto.formatServiceTitle(entry)
            val sub = entry.username.ifEmpty { entry.domain.ifEmpty { "Saved login" } }
            val inlinePres = makeInlinePresentation(this, inlineReq, inlineIndex, title, sub, null)
            buildDataset(this, entry, parsed.usernameId, parsed.primaryPasswordId, inlinePres)?.let {
                responseBuilder.addDataset(it)
                inlineIndex++
            }
        }

        if (!parsed.isNewPassword) {
            addSuggest()
        }

        val pickerIntent = AutofillAuthActivity.createIntent(this, parsed, pickerOnly = true)
        val pickerPi = PendingIntent.getActivity(
            this,
            1002,
            pickerIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val pickerPresentation = makePresentation(this, "Choose password…", "Search Passwords")
        val pickerInline = makeInlinePresentation(this, inlineReq, inlineIndex, "Passwords", "Search all", pickerPi)
        val primaryId = parsed.primaryPasswordId ?: parsed.usernameId!!
        val pickerBuilder = Dataset.Builder(pickerPresentation)
            .setValue(primaryId, null)
            .setAuthentication(pickerPi.intentSender)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && pickerInline != null) {
            pickerBuilder.setInlinePresentation(pickerInline)
        }
        responseBuilder.addDataset(pickerBuilder.build())

        parsed.primaryPasswordId?.let { pid ->
            val saveBuilder = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(pid))
            if (parsed.usernameId != null) {
                saveBuilder.setOptionalIds(arrayOf(parsed.usernameId))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                saveBuilder.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            }
            responseBuilder.setSaveInfo(saveBuilder.build())
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }

        val parsed = parseStructure(structure)
        val password = parsed.passwordValue
        if (password.isBlank()) {
            callback.onSuccess()
            return
        }

        val domain = parsed.webDomains.firstOrNull()?.lowercase()?.removePrefix("www.") ?: ""
        val url = if (domain.isNotEmpty()) "https://$domain" else ""
        val rawTitle = domain.ifEmpty {
            parsed.packageName.substringAfterLast('.').replaceFirstChar { it.uppercase() }
        }

        val masterPwd = VaultSession.masterPassword
        if (masterPwd != null) {
            val entry = VaultEntry(
                id = "",
                title = rawTitle.ifEmpty { "Saved Login" },
                url = url,
                domain = domain,
                username = parsed.usernameValue,
                password = password,
                notes = "",
                otpauth = ""
            )
            bgExecutor.execute {
                runCatching { VaultRepository.upsertAndPersist(this, entry, masterPwd) }
                    .onSuccess {
                        Handler(Looper.getMainLooper()).post {
                            Toast.makeText(applicationContext, "Saved to Passwords", Toast.LENGTH_SHORT).show()
                        }
                        callback.onSuccess()
                    }
                    .onFailure {
                        callback.onFailure("Failed to encrypt vault")
                    }
            }
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val saveIntent = SavePasswordActivity.createIntent(
                this,
                title = rawTitle,
                domain = domain,
                url = url,
                username = parsed.usernameValue,
                password = password
            )
            val pi = PendingIntent.getActivity(
                this,
                1003,
                saveIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            callback.onSuccess(pi.intentSender)
        } else {
            callback.onFailure("Unlock Passwords app first to save")
        }
    }

    companion object {
        fun makePresentation(context: Context, title: String, subtitle: String): RemoteViews {
            return RemoteViews(context.packageName, R.layout.item_autofill_row).apply {
                setTextViewText(R.id.af_title, title)
                setTextViewText(R.id.af_subtitle, subtitle)
            }
        }

        @SuppressLint("RestrictedApi")
        fun makeInlinePresentation(
            context: Context,
            inlineRequest: InlineSuggestionsRequest?,
            index: Int,
            title: String,
            subtitle: String,
            pendingIntent: PendingIntent?
        ): InlinePresentation? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || inlineRequest == null) return null
            val specs = inlineRequest.inlinePresentationSpecs
            if (specs.isEmpty() || index >= inlineRequest.maxSuggestionCount) return null
            val spec = specs[minOf(index, specs.lastIndex)]
            if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) {
                return null
            }
            val attribution = pendingIntent ?: PendingIntent.getActivity(
                context,
                2000 + index,
                Intent(context, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val slice = InlineSuggestionUi.newContentBuilder(attribution)
                .setTitle(title)
                .setSubtitle(subtitle)
                .build()
                .slice
            return InlinePresentation(slice, spec, false)
        }

        fun buildDataset(
            context: Context,
            entry: VaultEntry,
            usernameId: AutofillId?,
            passwordId: AutofillId?,
            inlinePresentation: InlinePresentation? = null
        ): Dataset? {
            val title = VaultCrypto.formatServiceTitle(entry)
            val sub = entry.username.ifEmpty { entry.domain.ifEmpty { "Saved login" } }
            val presentation = makePresentation(context, title, sub)
            val builder = Dataset.Builder(presentation)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                builder.setInlinePresentation(inlinePresentation)
            }
            var hasValue = false

            if (usernameId != null && entry.username.isNotEmpty()) {
                builder.setValue(usernameId, AutofillValue.forText(entry.username))
                hasValue = true
            }
            if (passwordId != null && entry.password.isNotEmpty()) {
                builder.setValue(passwordId, AutofillValue.forText(entry.password))
                hasValue = true
            }
            return if (hasValue) builder.build() else null
        }

        fun matchEntries(
            entries: List<VaultEntry>,
            webDomains: List<String>,
            packageName: String
        ): List<VaultEntry> {
            val normalizedDomains = webDomains.map { it.lowercase().removePrefix("www.") }
            if (normalizedDomains.isNotEmpty()) {
                val exact = mutableListOf<VaultEntry>()
                val rootMatches = mutableListOf<VaultEntry>()
                for (entry in entries) {
                    val ed = entry.domain.lowercase().removePrefix("www.")
                    if (ed.isEmpty()) continue
                    if (normalizedDomains.any { it == ed }) {
                        exact.add(entry)
                    } else if (normalizedDomains.any {
                            it.endsWith(".$ed") || ed.endsWith(".$it") || sameRoot(it, ed)
                        }
                    ) {
                        rootMatches.add(entry)
                    }
                }
                return exact + rootMatches
            }

            val ignoreTokens = setOf("com", "org", "net", "io", "app", "android", "mobile", "client")
            val pkgParts = packageName.lowercase().split('.').filter { it.length > 2 && it !in ignoreTokens }
            if (pkgParts.isEmpty()) return emptyList()

            return entries.filter { entry ->
                val haystack = "${entry.domain} ${VaultCrypto.formatServiceTitle(entry)}".lowercase()
                pkgParts.any { haystack.contains(it) }
            }
        }

        private fun sameRoot(a: String, b: String): Boolean {
            val pa = a.split('.')
            val pb = b.split('.')
            if (pa.size < 2 || pb.size < 2) return false
            return pa.takeLast(2) == pb.takeLast(2)
        }

        private fun parseStructure(structure: AssistStructure): ParsedForm {
            var usernameId: AutofillId? = null
            var usernameVal = ""
            val passwordIds = mutableListOf<AutofillId>()
            var passwordVal = ""
            var isNewPassword = false
            val domains = linkedSetOf<String>()

            fun walk(node: AssistStructure.ViewNode) {
                node.webDomain?.takeIf { it.isNotBlank() }?.let { domains.add(it.trim()) }

                val afId = node.autofillId
                if (afId != null && node.autofillType != View.AUTOFILL_TYPE_NONE) {
                    val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
                    val htmlAttrs = node.htmlInfo?.attributes
                        ?.joinToString(" ") { "${it.first}:${it.second}" }
                        ?.lowercase()
                        ?: ""
                    val textHint = listOfNotNull(node.hint, node.idEntry, htmlAttrs)
                        .joinToString(" ")
                        .lowercase()
                    val inputType = node.inputType
                    val variation = inputType and InputType.TYPE_MASK_VARIATION
                    val isTextClass = (inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT

                    val isSearch = textHint.contains("search") || htmlAttrs.contains("type:search")
                    val isPassword =
                        hints.any { it.contains("password") } ||
                            htmlAttrs.contains("type:password") ||
                            htmlAttrs.contains("current-password") ||
                            htmlAttrs.contains("new-password") ||
                            (isTextClass && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD))

                    val isUsername = !isPassword && !isSearch && (
                        hints.any { it.contains("username") || it.contains("email") || it.contains("phone") } ||
                            htmlAttrs.contains("type:email") ||
                            htmlAttrs.contains("autocomplete:username") ||
                            (isTextClass && (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) ||
                            textHint.contains("email") ||
                            textHint.contains("username") ||
                            textHint.contains("user_name") ||
                            textHint.contains("login") ||
                            textHint.contains("userid")
                        )

                    val fieldVal = node.autofillValue?.let {
                        if (it.isText) it.textValue?.toString() else null
                    } ?: node.text?.toString() ?: ""

                    if (isPassword) {
                        passwordIds.add(afId)
                        if (passwordVal.isEmpty() && fieldVal.isNotEmpty()) {
                            passwordVal = fieldVal
                        }
                        if (hints.any { it.contains("new") } ||
                            htmlAttrs.contains("new-password") ||
                            textHint.contains("confirm") ||
                            textHint.contains("create")
                        ) {
                            isNewPassword = true
                        }
                    } else if (isUsername && usernameId == null) {
                        usernameId = afId
                        usernameVal = fieldVal
                    }
                }

                for (i in 0 until node.childCount) {
                    walk(node.getChildAt(i))
                }
            }

            for (i in 0 until structure.windowNodeCount) {
                walk(structure.getWindowNodeAt(i).rootViewNode)
            }

            if (passwordIds.size >= 2) isNewPassword = true

            val pkg = structure.activityComponent?.packageName.orEmpty()
            return ParsedForm(
                usernameId = usernameId,
                passwordIds = passwordIds,
                isNewPassword = isNewPassword,
                webDomains = domains.toList(),
                packageName = pkg,
                usernameValue = usernameVal,
                passwordValue = passwordVal
            )
        }
    }
}
