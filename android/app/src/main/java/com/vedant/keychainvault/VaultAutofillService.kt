package com.vedant.keychainvault

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews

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
            val response = FillResponse.Builder()
                .setAuthentication(autofillIds, pi.intentSender, presentation)
                .build()
            callback.onSuccess(response)
            return
        }

        val matches = matchEntries(entries, parsed.webDomains, parsed.packageName)
        val responseBuilder = FillResponse.Builder()

        for (entry in matches.take(8)) {
            buildDataset(this, entry, parsed.usernameId, parsed.passwordId)?.let {
                responseBuilder.addDataset(it)
            }
        }

        val pickerIntent = AutofillAuthActivity.createIntent(this, parsed, pickerOnly = true)
        val pickerPi = PendingIntent.getActivity(
            this,
            1002,
            pickerIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val pickerPresentation = makePresentation(this, "Choose another password…", "Search all items")
        val primaryId = parsed.passwordId ?: parsed.usernameId!!
        val pickerDataset = Dataset.Builder(pickerPresentation)
            .setValue(primaryId, null)
            .setAuthentication(pickerPi.intentSender)
            .build()
        responseBuilder.addDataset(pickerDataset)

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

        fun buildDataset(
            context: Context,
            entry: VaultEntry,
            usernameId: AutofillId?,
            passwordId: AutofillId?
        ): Dataset? {
            val title = VaultCrypto.formatServiceTitle(entry)
            val sub = entry.username.ifEmpty { entry.domain.ifEmpty { "Saved login" } }
            val presentation = makePresentation(context, title, sub)
            val builder = Dataset.Builder(presentation)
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
                    val textHint = listOfNotNull(node.hint, node.idEntry).joinToString(" ").lowercase()
                    val inputType = node.inputType
                    val variation = inputType and InputType.TYPE_MASK_VARIATION
                    val isTextClass = (inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT

                    val isPassword =
                        hints.any { it.contains("password") } ||
                            htmlAttrs.contains("type:password") ||
                            htmlAttrs.contains("current-password") ||
                            (isTextClass && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD))

                    val isUsername = !isPassword && (
                        hints.any { it.contains("username") || it.contains("email") } ||
                            htmlAttrs.contains("type:email") ||
                            htmlAttrs.contains("autocomplete:username") ||
                            (isTextClass && (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) ||
                            (node.isFocused && (textHint.contains("email") || textHint.contains("user") || textHint.contains("login")))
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
