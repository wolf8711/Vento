package com.vento.vpn.platform

import android.content.SharedPreferences
import com.vento.vpn.core.profile.SubscriptionFetchResult

/**
 * Apply one complete accepted provider response to the same editor as its
 * catalog. Missing fields are removed, not inherited from a stale response.
 * A local logical group may supply its own title fallback. User-owned title,
 * interval, membership, source URL and selection preferences are untouched.
 * The caller alone commits after catalog acceptance and generation checks.
 */
internal fun writeProviderMetadata(
    editor: SharedPreferences.Editor,
    key: String,
    metadata: SubscriptionFetchResult?,
    localGroupTitle: String? = null
) {
    fun text(field: String, value: String?) {
        val name = "${field}_$key"
        if (value != null) editor.putString(name, value) else editor.remove(name)
    }
    fun number(field: String, value: Long?) {
        val name = "${field}_$key"
        if (value != null) editor.putLong(name, value) else editor.remove(name)
    }
    fun flag(field: String, value: Boolean?) {
        val name = "${field}_$key"
        if (value != null) editor.putBoolean(name, value) else editor.remove(name)
    }

    number("upload", metadata?.uploadBytes)
    number("download", metadata?.downloadBytes)
    number("total", metadata?.totalBytes)
    number("expire", metadata?.expiresAtEpochSeconds)
    text("title", metadata?.title ?: localGroupTitle)
    text("description", metadata?.description)
    text("support", metadata?.supportUrl)
    text("support_email", metadata?.supportEmail)
    text("announce_url", metadata?.announceUrl)
    text("webpage", metadata?.webPageUrl)
    text("renew", metadata?.renewUrl)
    flag("sub_expire", metadata?.subExpireEnabled)
    text("sub_expire_link", metadata?.subExpireButtonLink)
    text("sub_info_text", metadata?.subInfoText)
    text("sub_info_color", metadata?.subInfoColor)
    text("sub_info_button_text", metadata?.subInfoButtonText)
    text("sub_info_button_link", metadata?.subInfoButtonLink)
    text("device_limit_message", metadata?.deviceLimitMessage)
}
