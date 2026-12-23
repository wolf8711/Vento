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
