package com.vedant.keychainvault

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

object LogoLoader {
    private val cache = LruCache<String, Bitmap>(80)
    private val failed = mutableSetOf<String>()
    private val executor = Executors.newFixedThreadPool(3)
    private val mainHandler = Handler(Looper.getMainLooper())

    fun bind(imageView: ImageView, monogramView: TextView, entry: VaultEntry) {
        val displayTitle = VaultCrypto.formatServiceTitle(entry)
        val firstChar = displayTitle.firstOrNull { it.isLetterOrDigit() }?.uppercaseChar() ?: '?'
        monogramView.text = firstChar.toString()

        val logoHost = VaultCrypto.getLogoHost(entry.domain)
        imageView.tag = logoHost
        if (logoHost == null || failed.contains(logoHost)) {
            imageView.visibility = View.GONE
            monogramView.visibility = View.VISIBLE
            return
        }

        val cached = cache.get(logoHost)
        if (cached != null) {
            imageView.setImageBitmap(cached)
            imageView.visibility = View.VISIBLE
            monogramView.visibility = View.GONE
            return
        }

        imageView.visibility = View.GONE
        monogramView.visibility = View.VISIBLE

        executor.execute {
            val bmp = fetchFavicon(logoHost)
            mainHandler.post {
                if (bmp != null) {
                    cache.put(logoHost, bmp)
                    if (imageView.tag == logoHost) {
                        imageView.setImageBitmap(bmp)
                        imageView.visibility = View.VISIBLE
                        monogramView.visibility = View.GONE
                    }
                } else {
                    failed.add(logoHost)
                }
            }
        }
    }

    private fun fetchFavicon(host: String): Bitmap? {
        return runCatching {
            val url = URL("https://www.google.com/s2/favicons?domain=$host&sz=64")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 4_000
                readTimeout = 4_000
                instanceFollowRedirects = true
            }
            try {
                if (conn.responseCode !in 200..299) return null
                val bmp = BitmapFactory.decodeStream(conn.inputStream) ?: return null
                if (bmp.width > 16 && bmp.height > 16) bmp else null
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }
}

sealed interface ListRow {
    data class Header(val title: String) : ListRow
    data class Item(
        val entry: VaultEntry,
        val subtitle: String,
        val bgRes: Int,
        val showDivider: Boolean
    ) : ListRow
}

class EntryAdapter(
    private val onSelect: (VaultEntry) -> Unit
) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

    private var rows: List<ListRow> = emptyList()

    fun submit(list: List<VaultEntry>) {
        rows = list.mapIndexed { idx, entry ->
            val bg = when {
                list.size == 1 -> R.drawable.bg_ios_row_single
                idx == 0 -> R.drawable.bg_ios_row_top
                idx == list.lastIndex -> R.drawable.bg_ios_row_bottom
                else -> R.drawable.bg_ios_row_mid
            }
            ListRow.Item(
                entry = entry,
                subtitle = entry.username.ifEmpty { entry.domain.ifEmpty { "No username" } },
                bgRes = bg,
                showDivider = idx < list.lastIndex
            )
        }
        notifyDataSetChanged()
    }

    fun submitGrouped(list: List<VaultEntry>, allEntries: List<VaultEntry>, showSecurityReason: Boolean) {
        if (list.isEmpty()) {
            rows = emptyList()
            notifyDataSetChanged()
            return
        }

        val grouped = linkedMapOf<String, MutableList<VaultEntry>>()
        for (entry in list) {
            val title = VaultCrypto.formatServiceTitle(entry)
            val ch = title.firstOrNull()?.uppercaseChar()
            val key = if (ch != null && ch in 'A'..'Z') ch.toString() else "#"
            grouped.getOrPut(key) { mutableListOf() }.add(entry)
        }

        val out = mutableListOf<ListRow>()
        for ((section, items) in grouped) {
            out.add(ListRow.Header(section))
            items.forEachIndexed { idx, entry ->
                val bg = when {
                    items.size == 1 -> R.drawable.bg_ios_row_single
                    idx == 0 -> R.drawable.bg_ios_row_top
                    idx == items.lastIndex -> R.drawable.bg_ios_row_bottom
                    else -> R.drawable.bg_ios_row_mid
                }
                val baseSub = entry.username.ifEmpty { entry.domain.ifEmpty { "No username" } }
                val sec = if (showSecurityReason) VaultCrypto.securityReason(entry, allEntries) else null
                val sub = if (sec != null) "$baseSub · $sec" else baseSub
                out.add(ListRow.Item(entry, sub, bg, idx < items.lastIndex))
            }
        }
        rows = out
        notifyDataSetChanged()
    }

    override fun getItemViewType(position: Int): Int =
        if (rows[position] is ListRow.Header) 0 else 1

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        return if (viewType == 0) {
            HeaderHolder(inflater.inflate(R.layout.item_section_header, parent, false))
        } else {
            ItemHolder(inflater.inflate(R.layout.item_vault_entry, parent, false))
        }
    }

    override fun getItemCount(): Int = rows.size

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        when (val row = rows[position]) {
            is ListRow.Header -> (holder as HeaderHolder).title.text = row.title
            is ListRow.Item -> {
                val h = holder as ItemHolder
                h.container.setBackgroundResource(row.bgRes)
                h.divider.visibility = if (row.showDivider) View.VISIBLE else View.GONE
                h.title.text = VaultCrypto.formatServiceTitle(row.entry)
                h.sub.text = row.subtitle
                LogoLoader.bind(h.logo, h.monogram, row.entry)
                h.container.setOnClickListener { onSelect(row.entry) }
            }
        }
    }

    class HeaderHolder(view: View) : RecyclerView.ViewHolder(view) {
        val title: TextView = view.findViewById(R.id.section_header_text)
    }

    class ItemHolder(view: View) : RecyclerView.ViewHolder(view) {
        val container: View = view.findViewById(R.id.row_container)
        val divider: View = view.findViewById(R.id.row_divider)
        val monogram: TextView = view.findViewById(R.id.row_monogram)
        val logo: ImageView = view.findViewById(R.id.row_logo)
        val title: TextView = view.findViewById(R.id.row_title)
        val sub: TextView = view.findViewById(R.id.row_sub)
    }
}
