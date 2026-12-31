package com.vento.vpn.platform

/** Apply the requested policy to an unpublished Builder; any error aborts establishment.
 * Do not turn a rejected allow list into an unrestricted VPN or emit package identities.
 */
internal object NativeAppRoutingGuard {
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
