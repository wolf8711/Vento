package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class NativeAppRoutingGuardTest {
    @Test fun allDoesNotCallPackageMethods() {
        NativeAppRoutingGuard.configure(emptyList(), emptyList(), { fail("allow") }, { fail("exclude") })
    }
    @Test fun validListsAreAppliedExactlyOnceInOrder() {
        val records = mutableListOf<String>()
        NativeAppRoutingGuard.configure(listOf("one", "two", "one"), emptyList(), { records += "allow:$it" }, { fail("exclude") })
        NativeAppRoutingGuard.configure(emptyList(), listOf("three", "four", "three"), { fail("allow") }, { records += "exclude:$it" })
        assertEquals(listOf("allow:one", "allow:two", "exclude:three", "exclude:four"), records)
    }
    @Test fun mixedOrBlankFailsBeforeCallingBuilder() {
        for ((included, excluded) in listOf(listOf("one") to listOf("two"), listOf("one", " ") to emptyList(), emptyList<String>() to listOf(" two"))) {
            val result = runCatching { NativeAppRoutingGuard.configure(included, excluded, { fail("allow") }, { fail("exclude") }) }
            assertTrue(result.exceptionOrNull() is IllegalArgumentException)
        }
    }
    @Test fun missingOrRejectedPackageStopsBothPoliciesWithoutIdentityLeak() {
        for (exclude in listOf(false, true)) {
            val observed = mutableListOf<String>()
            val add: (String) -> Unit = { name -> observed += name; if(name == "private-missing") error(name) }
            val list = listOf("good", "private-missing", "never")
            var established = false
            val result = runCatching {
                NativeAppRoutingGuard.configure(if(exclude) emptyList() else list, if(exclude) list else emptyList(), add, add)
                established = true
            }
            assertFalse(established)
            assertEquals(listOf("good", "private-missing"), observed)
            val error = result.exceptionOrNull() ?: error("expected failure")
            assertEquals("Не удалось применить маршрутизацию приложений VPN", error.message)
            assertNull(error.cause)
        }
    }
}
