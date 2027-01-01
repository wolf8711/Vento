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
    @Test fun bindingUsesSourceGroupMemberAndFreshSelectionNonceWithoutCredentials() {
        val key = "a".repeat(32)
        val choices = chosen()
        val nonce = requireNotNull(choices.bindingNonce(tag,b,listOf(group()),setOf(a,b)))
        val binding = ManualSelectorBinding.create(key, tag, b, nonce)
        val token = binding.encode()
        assertEquals(binding, ManualSelectorBinding.decode(token))
        val otherChoice = chosen()
        val otherNonce = requireNotNull(otherChoice.bindingNonce(tag,b,listOf(group()),setOf(a,b)))
        assertNotEquals(token, ManualSelectorBinding.create(key,tag,b,otherNonce).encode())
        assertFalse(token.contains(tag))
        assertFalse(token.contains(b))
        assertNull(ManualSelectorBinding.decode(token.dropLast(1)))
        assertNull(ManualSelectorBinding.decode("!invalid"))
        assertTrue(binding.matches(b,listOf(group()),setOf(a,b),choices))
        assertFalse(binding.matches(a,listOf(group()),setOf(a,b),choices))
        assertFalse(binding.matches(b,listOf(group(label="another")),setOf(a,b),choices))
        assertFalse(binding.matches(b,listOf(group(),group()),setOf(a,b),choices))
        assertFalse(binding.matches(b,listOf(group(listOf(a),a)),setOf(a),choices))
        val retired = choices.reconcile(listOf(group(listOf(a),a)),setOf(a))
        assertFalse(binding.matches(b,listOf(group()),setOf(a,b),retired))
    }
    @Test fun retirementOrChangePermanentlyInvalidatesEarlierBindingEvenAfterSameMemberReturns() {
        val key = "a".repeat(32)
        val groups = listOf(group())
        val ids = setOf(a,b)
        fun select(old: ManualSelectorChoices, id: String) = requireNotNull(old.choose(tag,id,groups,ids))
        fun binding(choice: ManualSelectorChoices, id: String) = ManualSelectorBinding.create(
            key,tag,id,requireNotNull(choice.bindingNonce(tag,id,groups,ids)))
        val first = chosen()
        val orig = binding(first,b)
        val stable = select(ManualSelectorChoices.decode(first.encode()),b)
        assertEquals(orig,binding(stable,b))
        val reordered = listOf(group(listOf(b,a),b))
        assertTrue(orig.matches(b,reordered,ids,stable.reconcile(reordered,ids)))
        val retired = stable.reconcile(listOf(group(listOf(a),a)),setOf(a)).reconcile(groups,ids)
        assertFalse(orig.matches(b,groups,ids,retired))
        val reselected = select(retired,b)
        assertFalse(orig.matches(b,groups,ids,reselected))
        assertTrue(binding(reselected,b).matches(b,groups,ids,reselected))
        val changed = select(select(stable,a),b)
        assertFalse(orig.matches(b,groups,ids,changed))
        assertTrue(binding(changed,b).matches(b,groups,ids,changed))
    }

    @Test fun legacyChoicePreservesVisibleMemberWithoutRevivingUnversionedBinding() {
        val key = "a".repeat(32)
        val groups = listOf(group())
        val ids = setOf(a,b)
        val legacy = org.json.JSONObject(mapOf(ManualSelectorChoices.tagDigest(tag) to
            ManualSelectorChoices.memberDigest(b))).toString()
        val state = ManualSelectorChoices.decode(legacy)
        assertEquals(ManualSelectorChoices.Decision.Chosen(b),state.decision(tag,groups,ids))
        assertEquals(legacy,state.reconcile(groups,ids).encode())
        assertNull(state.bindingNonce(tag,b,groups,ids))
        val old = ManualSelectorBinding.create(key,tag,b,"a".repeat(32))
        assertFalse(old.matches(b,groups,ids,state))
        val updated = requireNotNull(state.choose(tag,b,groups,ids))
        val nonce = requireNotNull(updated.bindingNonce(tag,b,groups,ids))
        assertFalse(old.matches(b,groups,ids,updated))
        assertTrue(ManualSelectorBinding.create(key,tag,b,nonce).matches(b,groups,ids,updated))
    }
    @Test fun presentationRetainsProviderOrderAndRequiresExplicitReplacement() {
        val first = VpnShareLinkParser.parse("socks5://127.0.0.1:38081#First")
        val second = VpnShareLinkParser.parse("socks5://127.0.0.1:38082#Second")
        val ids = setOf(first.identity, second.identity)
        val g = group(listOf(second.identity, first.identity), first.identity)
        fun shown(groups: List<SingBoxConfigImporter.Group>, choices: ManualSelectorChoices, available: Set<String> = ids) =
            subscriptionListPresentation(listOf(first,second), groups, true,
                manualChoices = choices, manualSourceIds = available).groups.single()
        val initial = shown(listOf(g), empty())
        assertTrue(initial.isManualSelector)
        assertFalse(initial.group.isAutomatic())
        assertEquals(listOf(second.identity,first.identity), initial.members.map { it.identity })
        assertEquals(first.identity, initial.primaryMember()?.identity)
        assertNull(shown(listOf(g.copy(defaultTag = null)), empty()).primaryMember())
        val explicit = requireNotNull(empty().choose(tag,second.identity,listOf(g),ids))
        assertEquals(second.identity, shown(listOf(g), explicit).primaryMember()?.identity)
        val single = g.copy(memberTags = listOf(first.identity))
        val retired = explicit.reconcile(listOf(single),setOf(first.identity))
        assertNull(shown(listOf(single), retired, setOf(first.identity)).primaryMember())
        assertNull(shown(listOf(g), retired).primaryMember())
        assertTrue(shown(listOf(g), explicit, setOf(first.identity)).group.isUnavailable())
        val reselected = requireNotNull(retired.choose(tag,first.identity,listOf(single),setOf(first.identity)))
        assertEquals(first.identity, shown(listOf(single), reselected, setOf(first.identity)).primaryMember()?.identity)
    }

}
