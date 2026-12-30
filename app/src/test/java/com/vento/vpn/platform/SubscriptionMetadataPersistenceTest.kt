package com.vento.vpn.platform

import android.content.SharedPreferences
import com.vento.vpn.core.profile.VlessSubscriptionClient
import okhttp3.Headers
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.Proxy

class SubscriptionMetadataPersistenceTest {
    private val source = "A"
    private val link = "vless://11111111-1111-4111-8111-111111111111@example.invalid:443?security=tls#AUTO"
    private fun editorFor(values: MutableMap<String, Any>): SharedPreferences.Editor {
        return Proxy.newProxyInstance(
            SharedPreferences.Editor::class.java.classLoader,
            arrayOf(SharedPreferences.Editor::class.java)
        ) { proxy, method, args ->
            when (method.name) {
                "putString", "putLong", "putBoolean" -> {
                    values[args!![0] as String] = args[1]!!
                    proxy
                }
                "remove" -> {
                    values.remove(args!![0] as String)
                    proxy
                }
                else -> error("Metadata writer called unexpected editor method ${method.name}")
            }
        } as SharedPreferences.Editor
    }

    @Test fun acceptedProviderResponseClearsRetiredFieldsButNotUserPreferences() {
        val fields = setOf("upload","download","total","expire","title","description","support",
            "support_email","announce_url","webpage","renew","sub_expire","sub_expire_link",
            "sub_info_text","sub_info_color","sub_info_button_text","sub_info_button_link","device_limit_message")
        val unrelated = mapOf<String, Any>(
            "custom_title_A" to "my title", "custom_interval_hours_A" to 12L,
            "profiles_A" to setOf("one"), "selected_profile_A" to "one",
            "title_B" to "another provider", "support_B" to "https://another.example.invalid"
        )
        val old = unrelated.toMutableMap()
        fields.forEach { old["${it}_$source"] = "stale" }
        val client = VlessSubscriptionClient()
        val headers = Headers.Builder().add("profile-title","header provider")
            .add("support-email","help@example.invalid").add("subscription-userinfo","upload=3; download=4; total=100")
            .add("sub-expire","0").build()
        val withMetadata = client.metadataFromPayload("#profile-title: body provider\n#support-url: https://support.example.invalid\n$link", headers)
        writeProviderMetadata(editorFor(old),source,withMetadata)
        assertEquals("header provider",old["title_A"])
        assertEquals("https://support.example.invalid",old["support_A"])
        assertEquals("help@example.invalid",old["support_email_A"])
        assertEquals(3L,old["upload_A"])
        assertEquals(4L,old["download_A"])
        assertEquals(100L,old["total_A"])
        assertEquals(false,old["sub_expire_A"])
        assertFalse(old.containsKey("description_A"))
        assertFalse(old.containsKey("announce_url_A"))
        assertFalse(old.containsKey("expire_A"))
        val next = client.metadataFromPayload(link)
        writeProviderMetadata(editorFor(old),source,next)
        assertEquals(unrelated,old)
    }

    @Test fun localGroupFallbackSurvivesOnlyWhenExplicitAndProviderTitleWins() {
        val values = mutableMapOf<String, Any>("custom_title_A" to "user choice")
        val client = VlessSubscriptionClient()
        val response = client.metadataFromPayload(link)
        writeProviderMetadata(editorFor(values),source,response,"Local AUTO")
        assertEquals("Local AUTO",values["title_A"])
        val named = client.metadataFromPayload("#profile-title: provider name\n$link")
        writeProviderMetadata(editorFor(values),source,named,"Local AUTO")
        assertEquals("provider name",values["title_A"])
        writeProviderMetadata(editorFor(values),source,null)
        assertEquals(mapOf("custom_title_A" to "user choice"),values)
    }
}
