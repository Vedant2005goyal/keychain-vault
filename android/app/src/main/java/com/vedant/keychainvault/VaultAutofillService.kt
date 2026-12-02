package com.vedant.keychainvault

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi

data class ParsedForm(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val webDomains: List<String>,
    val packageName: String
)

class VaultAutofillService : AutofillService() {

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
        val autofillIds = listOfNotNull(parsed.usernameId, parsed.passwordId).toTypedArray()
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

        for (entry in matches.take(8)) {
            val title = VaultCrypto.formatServiceTitle(entry)
            val sub = entry.username.ifEmpty { entry.domain.ifEmpty { "Saved login" } }
            val inlinePres = makeInlinePresentation(this, inlineReq, inlineIndex, title, sub, null)
            buildDataset(this, entry, parsed.usernameId, parsed.passwordId, inlinePres)?.let {
                responseBuilder.addDataset(it)
                inlineIndex++
            }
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
        val primaryId = parsed.passwordId ?: parsed.usernameId!!
        val pickerBuilder = Dataset.Builder(pickerPresentation)
            .setValue(primaryId, null)
            .setAuthentication(pickerPi.intentSender)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && pickerInline != null) {
            pickerBuilder.setInlinePresentation(pickerInline)
        }
        responseBuilder.addDataset(pickerBuilder.build())

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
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
            var passwordId: AutofillId? = null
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

                    if (isPassword && passwordId == null) {
                        passwordId = afId
                    } else if (isUsername && usernameId == null) {
                        usernameId = afId
                    }
                }

                for (i in 0 until node.childCount) {
                    walk(node.getChildAt(i))
                }
            }

            for (i in 0 until structure.windowNodeCount) {
                walk(structure.getWindowNodeAt(i).rootViewNode)
            }

            val pkg = structure.activityComponent?.packageName.orEmpty()
            return ParsedForm(usernameId, passwordId, domains.toList(), pkg)
        }
    }
}
