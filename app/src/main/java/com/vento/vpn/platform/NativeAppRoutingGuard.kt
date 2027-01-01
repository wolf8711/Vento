package com.vento.vpn.platform

import org.json.JSONObject

/** Apply the requested policy to an unpublished Builder; any error aborts establishment.
 * Do not turn a rejected allow list into an unrestricted VPN or emit package identities.
 */
internal object NativeAppRoutingGuard {
    /** Check the authoritative config before using the binding's iterator values.
     * An omitted native allow list is not equivalent to an intentionally unrestricted policy. */
    fun requireNativePolicy(config: String?, autoRoute: Boolean, included: List<String>, excluded: List<String>) {
        try {
            val inbounds = JSONObject(requireNotNull(config)).getJSONArray("inbounds")
            val tun = (0 until inbounds.length()).map { inbounds.getJSONObject(it) }
                .single { it.getString("type") == "tun" }
            fun packages(key: String): Set<String> {
                if (!tun.has(key)) return emptySet()
                val array = tun.getJSONArray(key)
                return (0 until array.length()).map {
                    val value = array.get(it) as? String ?: error("invalid package")
                    require(value.isNotBlank() && value == value.trim())
                    value
                }.toSet()
            }
            val wantedInclude = packages("include_package")
            val wantedExclude = packages("exclude_package")
            require(wantedInclude.isEmpty() || wantedExclude.isEmpty())
            require((included + excluded).none { it.isBlank() || it != it.trim() })
            require(tun.getBoolean("auto_route") == autoRoute)
            require(autoRoute || (wantedInclude.isEmpty() && wantedExclude.isEmpty()))
            require(wantedInclude == included.toSet() && wantedExclude == excluded.toSet())
        } catch (_: Exception) {
            // Neither config nor package identities may enter UI/native error strings.
            throw IllegalStateException("Политика приложений VPN не совпадает с конфигурацией")
        }
    }


    data class PackageIdentity(val uid: Int, val sharedUser: Boolean, val visibleAliases: Set<String>)

    /** PackageManager is visibility-filtered on modern Android. Reject
     * declared shared UIDs even if the visible alias list looks complete. */
    fun snapshot(packages: Collection<String>, lookup: (String) -> PackageIdentity): Map<String, Int> {
        try {
            return packages.distinct().associateWith { pkg ->
                val identity = lookup(pkg)
                require(identity.uid > 0 && !identity.sharedUser && identity.visibleAliases == setOf(pkg))
                identity.uid
            }.also { require(it.values.toSet().size == it.size) }
        } catch (_: Exception) {
            throw IllegalStateException("Не удалось подтвердить приложения VPN")
        }
    }

    fun requireUnchanged(expected: Map<String, Int>, lookup: (String) -> PackageIdentity) {
        if (snapshot(expected.keys, lookup) != expected)
            throw IllegalStateException("Не удалось подтвердить приложения VPN")
    }

    fun configure(
        included: List<String>,
        excluded: List<String>,
        verifyInstalled: (String) -> Unit,
        allow: (String) -> Unit,
        disallow: (String) -> Unit
    ) {
        require(included.isEmpty() || excluded.isEmpty()) { "Конфликт списков приложений VPN" }
        require((included + excluded).none { it.isBlank() || it != it.trim() }) { "Некорректный список приложений VPN" }
        try {
            // Android VpnService.Builder.verifyApp has historically ignored a null
            // application lookup. Use public PackageManager first; do not rely on
            // addAllowed/DisallowedApplication to validate existence.
            (included + excluded).distinct().forEach(verifyInstalled)
            included.distinct().forEach(allow)
            excluded.distinct().forEach(disallow)
        } catch (_: Exception) {
            // Some builder exceptions contain the package identity. No underlying message or cause.
            throw IllegalStateException("Не удалось применить маршрутизацию приложений VPN")
        }
    }
}
