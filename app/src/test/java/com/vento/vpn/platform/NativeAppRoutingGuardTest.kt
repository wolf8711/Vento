package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class NativeAppRoutingGuardTest {
    @Test fun allDoesNotCallPackageMethods() {
        NativeAppRoutingGuard.configure(emptyList(), emptyList(), { fail("validate") }, { fail("allow") }, { fail("exclude") })
    }
    @Test fun validListsAreAppliedExactlyOnceInOrder() {
        val records = mutableListOf<String>()
        NativeAppRoutingGuard.configure(listOf("one", "two", "one"), emptyList(), {}, { records += "allow:$it" }, { fail("exclude") })
        NativeAppRoutingGuard.configure(emptyList(), listOf("three", "four", "three"), {}, { fail("allow") }, { records += "exclude:$it" })
        assertEquals(listOf("allow:one", "allow:two", "exclude:three", "exclude:four"), records)
    }
    @Test fun mixedOrBlankFailsBeforeCallingBuilder() {
        for ((included, excluded) in listOf(listOf("one") to listOf("two"), listOf("one", " ") to emptyList(), emptyList<String>() to listOf(" two"))) {
            val result = runCatching { NativeAppRoutingGuard.configure(included, excluded, { fail("validate") }, { fail("allow") }, { fail("exclude") }) }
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
                NativeAppRoutingGuard.configure(if(exclude) emptyList() else list, if(exclude) list else emptyList(), {}, add, add)
                established = true
            }
            assertFalse(established)
            assertEquals(listOf("good", "private-missing"), observed)
            val error = result.exceptionOrNull() ?: error("expected failure")
            assertEquals("Не удалось применить маршрутизацию приложений VPN", error.message)
            assertNull(error.cause)
        }
    }
    @Test fun missingPackagePreflightAbortsBeforeAnyBuilderMutation() {
        for (exclude in listOf(false, true)) {
            val checked = mutableListOf<String>()
            val packages = listOf("good", "missing", "never")
            val result = runCatching {
                NativeAppRoutingGuard.configure(
                    if (exclude) emptyList() else packages,
                    if (exclude) packages else emptyList(),
                    verifyInstalled = { checked += it; if(it == "missing") error("private") },
                    allow = { fail("unpublished builder mutated") },
                    disallow = { fail("unpublished builder mutated") }
                )
            }
            assertEquals(listOf("good", "missing"), checked)
            assertEquals("Не удалось применить маршрутизацию приложений VPN", result.exceptionOrNull()?.message)
            assertNull(result.exceptionOrNull()?.cause)
        }
    }

    @Test fun packageUIDSnapshotRequiresExactlyOneUnsharedVisiblePackage() {
        val accepted = NativeAppRoutingGuard.snapshot(listOf("a", "b", "a")) {
            NativeAppRoutingGuard.PackageIdentity(if(it=="a") 111 else 222, false, setOf(it))
        }
        assertEquals(mapOf("a" to 111, "b" to 222), accepted)
        val invalid = listOf(
            NativeAppRoutingGuard.PackageIdentity(0, false, setOf("a")),
            NativeAppRoutingGuard.PackageIdentity(111, true, setOf("a")),
            NativeAppRoutingGuard.PackageIdentity(111, false, setOf("a","hidden")),
            NativeAppRoutingGuard.PackageIdentity(111, false, emptySet())
        )
        for (identity in invalid) {
            val failure = runCatching { NativeAppRoutingGuard.snapshot(listOf("a")) { identity } }.exceptionOrNull()
            assertEquals("Не удалось подтвердить приложения VPN", failure?.message)
            assertNull(failure?.cause)
        }
        assertTrue(runCatching { NativeAppRoutingGuard.snapshot(listOf("a","b")) {
            NativeAppRoutingGuard.PackageIdentity(111,false,setOf(it))
        } }.isFailure)
    }

    @Test fun removedOrReassignedUIDIsRejectedBeforeCoreReceivesDescriptor() {
        val expected = mapOf("private.app" to 111)
        NativeAppRoutingGuard.requireUnchanged(expected) { NativeAppRoutingGuard.PackageIdentity(111,false,setOf(it)) }
        for (uid in listOf(0,222)) {
            val failure = runCatching { NativeAppRoutingGuard.requireUnchanged(expected) {
                NativeAppRoutingGuard.PackageIdentity(uid,false,setOf(it))
            } }.exceptionOrNull()
            assertEquals("Не удалось подтвердить приложения VPN", failure?.message)
            assertNull(failure?.cause)
        }
        assertEquals("Не удалось подтвердить приложения VPN", runCatching {
            NativeAppRoutingGuard.requireUnchanged(expected) { error("private.app") }
        }.exceptionOrNull()?.message)
        NativeAppRoutingGuard.requireUnchanged(emptyMap()) { fail("unexpected lookup"); error("unused") }
    }

    private fun config(fields:String="") =
        """{"inbounds":[{"type":"tun","auto_route":true$fields},{"type":"mixed"}]}"""

    @Test fun nativePackagePolicyMatchesExactRequestedSets() {
        NativeAppRoutingGuard.requireNativePolicy(config(), true, emptyList(), emptyList())
        NativeAppRoutingGuard.requireNativePolicy(config(""","include_package":["a","b"]"""), true, listOf("b","a"), emptyList())
        NativeAppRoutingGuard.requireNativePolicy(config(""","exclude_package":["a","b"]"""), true, emptyList(), listOf("a","b"))
    }

    @Test fun missingNativeAllowListDoesNotBecomeUnrestricted() {
        val wanted = config(""","include_package":["private.a","private.b"]""")
        for (native in listOf(emptyList(), listOf("private.a"), listOf("private.a","private.b","extra"))) {
            val error = runCatching { NativeAppRoutingGuard.requireNativePolicy(wanted,true,native,emptyList()) }.exceptionOrNull()
            assertEquals("Политика приложений VPN не совпадает с конфигурацией",error?.message)
            assertNull(error?.cause)
        }
    }

    @Test fun missingNativeExcludeListAndInvertedPolicyAreRejected() {
        val wanted = config(""","exclude_package":["private.a"]""")
        for ((inc,exc) in listOf(emptyList<String>() to emptyList(),listOf("private.a") to emptyList(),emptyList<String>() to listOf("other"))) {
            assertTrue(runCatching { NativeAppRoutingGuard.requireNativePolicy(wanted,true,inc,exc) }.exceptionOrNull() is IllegalStateException)
        }
    }

    @Test fun invalidOrMissingConfigAndNativeAutoRouteMismatchAreRejected() {
        val invalid = listOf(null,"{}",config(""","include_package":[3]"""),config(""","include_package":["a"],"exclude_package":["b"]"""))
        for (wanted in invalid) {
            assertTrue(runCatching { NativeAppRoutingGuard.requireNativePolicy(wanted,true,emptyList(),emptyList()) }.exceptionOrNull() is IllegalStateException)
        }
        assertTrue(runCatching { NativeAppRoutingGuard.requireNativePolicy(config(),false,emptyList(),emptyList()) }.exceptionOrNull() is IllegalStateException)
    }
}
