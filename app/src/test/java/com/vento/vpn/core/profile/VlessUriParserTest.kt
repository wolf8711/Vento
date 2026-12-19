package com.vento.vpn.core.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class VlessUriParserTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    @Test
    fun parsesBasicTcpTlsLink() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?encryption=none&security=tls&sni=cdn.example.com#Main%20server"
        )

        assertEquals(uuid, profile.id)
        assertEquals("example.com", profile.server)
        assertEquals(443, profile.port)
        assertEquals("Main server", profile.name)
        assertEquals("tcp", profile.network)
        assertEquals("tls", profile.security)
        assertEquals("cdn.example.com", profile.serverName)
    }

    @Test
    fun normalizesRawTransportToDefaultTcp() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=raw&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
        assertEquals("tcp", profile.network)
        assertEquals("reality", profile.security)
    }

    @Test
    fun parsesAlternateTlsServerNameAndInsecureAliases() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?security=tls&servername=front.example.com&insecure=1"
        )
        assertEquals("front.example.com", profile.serverName)
        org.junit.Assert.assertEquals(true, profile.allowInsecure)
    }

    @Test
    fun parsesRealityWebSocketLink() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:8443?type=ws&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&path=%2Fedge&host=cdn.example.com#Reality"
        )

        assertEquals("ws", profile.network)
        assertEquals("reality", profile.security)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", profile.publicKey)
        assertEquals("abcd", profile.shortId)
        assertEquals("/edge", profile.path)
        assertEquals("cdn.example.com", profile.hostHeader)
    }

    @Test
    fun parsesVlessXhttpRealityAndMode() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=xhttp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=cdn.example.com&fp=chrome&path=%2Fedge&host=front.example.com&mode=packet-up#XHTTP"
        )
        assertEquals("xhttp", profile.network)
        assertEquals("reality", profile.security)
        assertEquals("/edge", profile.path)
        assertEquals("front.example.com", profile.hostHeader)
        assertEquals("packet-up", profile.transportMode)
    }

    @Test
    fun preservesDecodedXhttpExtraJson() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=xhttp&security=tls&mode=packet-up&extra=%7B%22sessionPlacement%22%3A%22query%22%2C%22uplinkDataPlacement%22%3A%22cookie%22%7D"
        )
        assertEquals("""{"sessionPlacement":"query","uplinkDataPlacement":"cookie"}""", profile.xhttpExtra)
    }

    @Test
    fun parsesGrpcServiceNameAndHttpUpgradeTransport() {
        val grpc = VlessUriParser.parse("vless://$uuid@example.com:443?type=grpc&serviceName=tunnel&security=tls")
        assertEquals("grpc", grpc.network)
        assertEquals("tunnel", grpc.serviceName)

        val upgrade = VlessUriParser.parse("vless://$uuid@example.com:443?type=httpupgrade&path=%2Fconnect&host=front.example.com")
        assertEquals("httpupgrade", upgrade.network)
        assertEquals("/connect", upgrade.path)
        assertEquals("front.example.com", upgrade.hostHeader)
    }

    @Test
    fun rejectsMalformedRealityKeyAndShortId() {
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:443?security=reality&pbk=not-a-key")
        }
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=not-hex")
        }
    }

    @Test
    fun acceptsVisionOnlyWithTcpAndTlsOrReality() {
        val tls = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=tcp&security=tls&flow=xtls-rprx-vision"
        )
        assertEquals("xtls-rprx-vision", tls.flow)

        val reality = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=raw&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&flow=xtls-rprx-vision"
        )
        assertEquals("tcp", reality.network)
        assertEquals("xtls-rprx-vision", reality.flow)
    }

    @Test
    fun rejectsVisionOnNonTcpOrWithoutTlsAndRejectsUnsupportedFlow() {
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:443?type=ws&security=tls&flow=xtls-rprx-vision")
        }
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:443?type=tcp&security=none&flow=xtls-rprx-vision")
        }
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:443?type=tcp&security=tls&flow=xtls-rprx-vision-udp443")
        }
    }

    @Test
    fun rejectsMalformedXhttpExtraAtImport() {
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse(
                "vless://$uuid@example.com:443?type=xhttp&security=tls&extra=%7Bnot-json%7D"
            )
        }
    }

    @Test
    fun rejectsNonVlessAndInvalidPort() {
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vmess://$uuid@example.com:443")
        }
        assertThrows(VlessParseException::class.java) {
            VlessUriParser.parse("vless://$uuid@example.com:70000")
        }
    }

    @Test
    fun doesNotExposeUuidInToString() {
        val profile = VlessUriParser.parse("vless://$uuid@example.com:443#Private")
        assertFalse(profile.toString().contains(uuid))
    }
}