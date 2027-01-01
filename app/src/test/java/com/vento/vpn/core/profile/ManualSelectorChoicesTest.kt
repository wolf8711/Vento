package com.vento.vpn.core.profile

import org.junit.Assert.*
import org.junit.Test

class ManualSelectorChoicesTest {
    private val a = "vless:secret-a"
    private val b = "vless:secret-b"
    private val c = "vless:secret-c"
    private val tag = "provider selector"
    private fun group(
        ids: List<String> = listOf(a,b),
        default: String? = a,
        proof: Boolean = true,
        label: String = tag,
        format: String = "YAML"
    ) = SingBoxConfigImporter.Group(label, label, "selector", ids, default,
        sourceFormat = format, manualSelector = proof)
    private fun empty() = ManualSelectorChoices.decode(null)
    private fun chosen() = requireNotNull(empty().choose(tag,b,listOf(group()),setOf(a,b)))

    @Test fun explicitDecisionSurvivesReorderAndDefaultChangeButNotReplacement() {
        val decided = chosen()
        assertEquals(ManualSelectorChoices.Decision.Unchosen, empty().decision(tag,listOf(group()),setOf(a,b)))
        val reordered = listOf(group(listOf(b,a), b))
        val encoded = requireNotNull(decided.reconcile(reordered,setOf(a,b)).encode())
        assertFalse(encoded.contains(a))
        assertFalse(encoded.contains(b))
        assertFalse(encoded.contains(tag))
        val restored = ManualSelectorChoices.decode(encoded)
        assertEquals(ManualSelectorChoices.Decision.Chosen(b), restored.decision(tag,reordered,setOf(a,b)))
        val singleNew = listOf(group(listOf(a),a))
        val retired = restored.reconcile(singleNew,setOf(a))
        assertEquals(ManualSelectorChoices.Decision.Pending, retired.decision(tag,singleNew,setOf(a)))
        assertEquals(ManualSelectorChoices.Decision.Pending, retired.reconcile(reordered,setOf(a,b)).decision(tag,reordered,setOf(a,b)))
        val confirmed = requireNotNull(retired.choose(tag,a,singleNew,setOf(a)))
        assertEquals(ManualSelectorChoices.Decision.Chosen(a), confirmed.decision(tag,singleNew,setOf(a)))
    }

    @Test fun exactSameSoleMemberRemainsChosenButUnavailableInterimRetiresIt() {
        val single = listOf(group(listOf(b),b))
        val retained = chosen().reconcile(single,setOf(b))
        assertEquals(ManualSelectorChoices.Decision.Chosen(b), retained.decision(tag,single,setOf(b)))
        val unsupported = listOf(group(listOf(b),b,proof=false))
        val retired = retained.reconcile(unsupported,setOf(b))
        assertEquals(ManualSelectorChoices.Decision.Pending, retired.reconcile(single,setOf(b)).decision(tag,single,setOf(b)))
        assertNull(retired.choose(tag,b,unsupported,setOf(b)))
        val missing = retained.reconcile(emptyList(),emptySet())
        assertEquals(ManualSelectorChoices.Decision.Pending, missing.reconcile(single,setOf(b)).decision(tag,single,setOf(b)))
    }

    @Test fun sourceLocalCompleteUniqueMembershipIsRequired() {
        val g = group()
        val decided = chosen()
        assertNull(empty().choose(tag,b,listOf(g),setOf(a)))
        assertNull(empty().choose(tag,c,listOf(g),setOf(a,b,c)))
        assertNull(empty().choose(tag,b,listOf(g,g.copy(name="duplicate")),setOf(a,b)))
        assertNull(empty().choose(tag,b,listOf(group(listOf(a,b,b))),setOf(a,b)))
        assertNull(empty().choose(tag,b,listOf(group(default=c)),setOf(a,b,c)))
        assertNull(empty().choose(tag,b,listOf(group(format="TEXT")),setOf(a,b)))
        assertEquals(ManualSelectorChoices.Decision.Pending, decided.decision(tag,listOf(g),setOf(a)))
        assertEquals(ManualSelectorChoices.Decision.Unchosen, empty().decision(tag,listOf(g),setOf(a,b)))
        val other = requireNotNull(empty().choose(tag,a,listOf(g),setOf(a,b)))
        assertEquals(ManualSelectorChoices.Decision.Chosen(a), other.decision(tag,listOf(g),setOf(a,b)))
        assertEquals(ManualSelectorChoices.Decision.Chosen(b), decided.decision(tag,listOf(g),setOf(a,b)))
    }

    @Test fun refreshPreservesPendingAndDoesNotInventChoicesOrResetMalformedStorage() {
        val previous = requireNotNull(chosen().encode())
        val new = listOf(group(listOf(a),a))
        val refreshed = requireNotNull(reconcileStoredManualSelectorChoices(previous,new,setOf(a)))
        val pending = ManualSelectorChoices.decode(refreshed)
        assertEquals(ManualSelectorChoices.Decision.Pending,pending.decision(tag,new,setOf(a)))
        assertNull(reconcileStoredManualSelectorChoices(null,new,setOf(a)))
        for (invalid in listOf("broken","[]","{\"invalid\":\"value\"}",123)) {
            val state = ManualSelectorChoices.decode(invalid)
            assertTrue(state.corrupted)
            assertEquals(ManualSelectorChoices.Decision.Pending,state.decision(tag,new,setOf(a)))
            assertNull(state.choose(tag,a,new,setOf(a)))
            assertNull(reconcileStoredManualSelectorChoices(invalid,new,setOf(a)))
        }
    }
}
