package com.vedant.keychainvault

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView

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
        val displayTitle = VaultCrypto.formatServiceTitle(entry)
        val firstChar = displayTitle.firstOrNull { it.isLetterOrDigit() }?.uppercaseChar() ?: '?'
        holder.monogram.text = firstChar.toString()
        holder.title.text = displayTitle
        holder.sub.text = entry.username.ifEmpty { entry.domain.ifEmpty { "No username" } }
        holder.itemView.setOnClickListener { onSelect(entry) }
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        val monogram: TextView = view.findViewById(R.id.row_monogram)
        val title: TextView = view.findViewById(R.id.row_title)
        val sub: TextView = view.findViewById(R.id.row_sub)
    }
}
