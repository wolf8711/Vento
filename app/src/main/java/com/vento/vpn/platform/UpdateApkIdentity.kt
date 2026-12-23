package com.vento.vpn.platform

/** Both CI builds with the same versionCode and newer published versions can replace Vento. */
internal data class UpdateApkIdentity(val packageName: String, val versionCode: Long, val signers: Set<String>)

internal fun updateApkProblem(installed: UpdateApkIdentity, candidate: UpdateApkIdentity): String? = when {
    candidate.packageName != installed.packageName -> "Этот APK не является Vento."
    candidate.signers.isEmpty() || installed.signers.isEmpty() || candidate.signers != installed.signers ->
        "APK подписан другим ключом. Удалять Vento не нужно."
    candidate.versionCode < installed.versionCode -> "APK старее установленной версии."
    else -> null
}

/** Release tags advertise semantic versions; Android package codes track source builds. */
internal fun isNewReleaseVersion(installed: String, offered: String): Boolean {
    fun parts(value: String): List<Long>? {
        val match = Regex("^v?(\\d+)\\.(\\d+)\\.(\\d+)(?:[+-].*)?$", RegexOption.IGNORE_CASE)
            .matchEntire(value.trim()) ?: return null
        return match.groupValues.drop(1).map { it.toLongOrNull() ?: return null }
    }
    val current = parts(installed) ?: return false
    val next = parts(offered) ?: return false
    for (index in current.indices) {
        if (next[index] != current[index]) return next[index] > current[index]
    }
    return false
}
