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

class EntryAdapter(
    private val onSelect: (VaultEntry) -> Unit
) : RecyclerView.Adapter<EntryAdapter.Holder>() {

    private var items: List<VaultEntry> = emptyList()

    fun submit(list: List<VaultEntry>) {
        items = list
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_vault_entry, parent, false)
        return Holder(view)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val entry = items[position]
        holder.title.text = VaultCrypto.formatServiceTitle(entry)
        holder.sub.text = entry.username.ifEmpty { entry.domain.ifEmpty { "No username" } }
        LogoLoader.bind(holder.logo, holder.monogram, entry)
        holder.itemView.setOnClickListener { onSelect(entry) }
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        val monogram: TextView = view.findViewById(R.id.row_monogram)
        val logo: ImageView = view.findViewById(R.id.row_logo)
        val title: TextView = view.findViewById(R.id.row_title)
        val sub: TextView = view.findViewById(R.id.row_sub)
    }
}
