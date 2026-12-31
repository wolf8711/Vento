package com.vento.vpn.platform

import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.routing.AppRoutingSettings
import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class NativeGroupTerminalWitnessTest {
    private val source = "0123456789abcdef0123456789abcdef"
    private val parsed = VpnSubscriptionParser.parseDetailed("""
        {"outbounds":[
          {"type":"urltest","tag":"AUTO","outbounds":["a","b"],"mode":"balancer","balancer":{"pool":2,"sticky_hash":["none"]}},
          {"type":"socks","tag":"a","server":"192.0.2.1","server_port":1080},
          {"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080}
        ]}
    """.trimIndent())
    private val members = parsed.entries.map { NativeProviderCatalogPlan.Member(it.second,source,null) }
    private val plan = NativeProviderCatalogPlan.create(source,parsed.groups.single(),members)!!
    private val gen = 17L
    private fun tuple(port: Int = 35401, destination: String = "198.51.100.1") =
        NativeGroupTerminalWitness.Tuple(InetAddress.getByName("198.18.47.1"), port,
            InetAddress.getByName(destination), 443)
    private fun session() = NativeProviderCatalogPlan.openTerminalWitness(plan, gen)
    private fun terminal(t: NativeGroupTerminalWitness.Tuple = tuple()) =
        NativeGroupTerminalWitness.Terminal("id1", t, "vento-member-1",
            listOf("vento-member-1", "proxy"), emptyList(), "vento-tun", "tun", "tcp", 10, 20, 1)
    private fun start(s: NativeGroupTerminalWitness, t: NativeGroupTerminalWitness.Tuple = tuple(), id: String = "id1") {
        assertTrue(s.expect(gen, t))
        s.observeNew(gen, t, id, "vento-tun", "tun", "tcp")
    }
    @Test fun requiresExactTerminalAndConsumesOnce() {
        val s = session()
        start(s)
        assertNull(s.consume(gen, tuple()))
        s.observeTerminal(gen, terminal())
        assertEquals(plan.membersByTag["vento-member-1"], s.consume(gen, tuple())?.profileIdentity)
        assertNull(s.consume(gen, tuple()))
        assertFalse(s.expect(gen, tuple()))
    }
    @Test fun rejectsWrongGenerationAndDestination() {
        val s = session()
        start(s)
        s.observeTerminal(gen - 1, terminal())
        s.observeTerminal(gen, terminal(tuple(destination = "198.51.100.2")))
        assertNull(s.consume(gen, tuple()))
        s.observeTerminal(gen, terminal())
        assertNull(s.consume(gen + 1, tuple()))
        assertNotNull(s.consume(gen, tuple()))
    }
    @Test fun rejectsUntrustedLeafChainAndMissingPayload() {
        val good = terminal()
        for (bad in listOf(good.copy(id="other"), good.copy(outbound="direct"),
            good.copy(outbound="proxy"), good.copy(chain=listOf("vento-member-1")),
            good.copy(chain=listOf("vento-member-0","proxy")), good.copy(detour=listOf("direct")),
            good.copy(inbound="local"), good.copy(inboundType="mixed"), good.copy(network="udp"),
            good.copy(sent=0), good.copy(received=0), good.copy(closedAt=0))) {
            val s = session(); start(s)
            s.observeTerminal(gen,bad)
            s.observeTerminal(gen,good)
            assertNull(s.consume(gen,tuple()))
        }
    }
    @Test fun rejectsTerminalBeforeNewAndAmbiguousIds() {
        val first = session()
        assertTrue(first.expect(gen,tuple()))
        first.observeTerminal(gen,terminal())
        first.observeNew(gen,tuple(),"id1","vento-tun","tun","tcp")
        assertNull(first.consume(gen,tuple()))
        val second = session()
        start(second)
        start(second,tuple(35402))
        second.observeTerminal(gen,terminal())
        assertNull(second.consume(gen,tuple()))
        second.observeTerminal(gen,terminal(tuple(35402)))
        assertNull(second.consume(gen,tuple(35402)))
    }
    @Test fun acceptsExactNativeNewRefreshButRejectsConflictingOrLateNew() {
        val refreshed=session();start(refreshed)
        refreshed.observeNew(gen,tuple(),"id1","vento-tun","tun","tcp")
        refreshed.observeTerminal(gen,terminal())
        assertNotNull(refreshed.consume(gen,tuple()))
        val conflicting=session();start(conflicting)
        conflicting.observeNew(gen,tuple(),"id2","vento-tun","tun","tcp")
        conflicting.observeTerminal(gen,terminal())
        assertNull(conflicting.consume(gen,tuple()))
        val wrongInbound=session();start(wrongInbound)
        wrongInbound.observeNew(gen,tuple(),"id1","local","mixed","tcp")
        wrongInbound.observeTerminal(gen,terminal())
        assertNull(wrongInbound.consume(gen,tuple()))
        val late=session();start(late)
        late.observeTerminal(gen,terminal())
        late.observeNew(gen,tuple(),"id1","vento-tun","tun","tcp")
        assertNull(late.consume(gen,tuple()))
    }
    @Test fun identicalTerminalReplayIsIdempotentButNeverConsumedTwice() {
        val s = session()
        start(s)
        val good = terminal()
        s.observeTerminal(gen, good); s.observeTerminal(gen, good.copy())
        assertEquals("terminal-identical-replay", s.diagnosticState(gen, tuple()))
        assertNotNull(s.consume(gen, tuple()))
        s.observeTerminal(gen, good)
        assertEquals("consumed-identical-replay", s.diagnosticState(gen, tuple()))
        assertNull(s.consume(gen, tuple()))
    }
    @Test fun rejectsConflictingTerminalReplayAndSessionReset() {
        val good = terminal()
        for (different in listOf(good.copy(id="other"),
            good.copy(outbound="vento-member-0",chain=listOf("vento-member-0","proxy")),
            good.copy(sent=11),good.copy(received=21),good.copy(closedAt=2),
            good.copy(detour=listOf("direct")),good.copy(inbound="local"))) {
            val s = session()
            start(s); s.observeTerminal(gen, good); s.observeTerminal(gen, different)
            assertEquals("invalid",s.diagnosticState(gen,tuple()))
            assertNull(s.consume(gen,tuple()))
        }
        val next = session()
        start(next); next.observeTerminal(gen,terminal()); next.invalidate()
        assertNull(next.consume(gen,tuple()))
        assertFalse(next.expect(gen,tuple(35402)))
    }
    @Test fun terminalFingerprintDoesNotAliasCallerLists() {
        val s = session()
        start(s)
        val chain = mutableListOf("vento-member-1","proxy")
        val t = terminal().copy(chain=chain)
        s.observeTerminal(gen,t)
        chain[0]="vento-member-0"
        s.observeTerminal(gen,terminal())
        assertNotNull(s.consume(gen,tuple()))
    }
    @Test fun refusesDirectDestinationAndBoundsPendingRecords() {
        val routed = NativeProviderCatalogPlan.create(source,parsed.groups.single(),members,
            routing=AppRoutingSettings(directCidrs=listOf("198.51.100.0/24")))!!
        val s = NativeProviderCatalogPlan.openTerminalWitness(routed, gen)
        assertFalse(s.expect(gen, tuple()))
        assertTrue(s.expect(gen, tuple(destination="203.0.113.1")))
        val bounded = session()
        repeat(4096) { assertTrue(bounded.expect(gen, tuple(20000+it))) }
        assertFalse(bounded.expect(gen, tuple(25000)))
    }
    @Test fun udpFixtureAssociationRequiresExactProtocolAndTerminal() {
        val s=session()
        val tcp=tuple()
        val udp=tcp.copy(network=NativeGroupTerminalWitness.Network.UDP)
        assertTrue(s.expect(gen,tcp))
        assertTrue(s.expect(gen,udp))
        s.observeNew(gen,tcp,"tcp-id","vento-tun","tun","tcp")
        s.observeNew(gen,udp,"udp-id","vento-tun","tun","udp")
        assertNull(s.claimUdpCloseId(gen,tcp))
        assertNull(s.claimUdpCloseId(gen-1,udp))
        assertNull(s.consume(gen,udp))
        assertEquals("udp-id",s.claimUdpCloseId(gen,udp))
        assertNull(s.claimUdpCloseId(gen,udp))
        s.observeTerminal(gen,terminal(udp).copy(id="udp-id",network="udp"))
        assertNotNull(s.consume(gen,udp))
        assertNull(s.consume(gen,tcp))
        s.observeTerminal(gen,terminal(tcp).copy(id="tcp-id"))
        assertNotNull(s.consume(gen,tcp))
        assertNull(s.consume(gen,udp))
    }
    @Test fun udpFixtureCannotClaimConflictingOrStaleAssociation() {
        val udp=tuple().copy(network=NativeGroupTerminalWitness.Network.UDP)
        val s=session()
        assertTrue(s.expect(gen,udp))
        assertNull(s.claimUdpCloseId(gen,udp))
        s.observeNew(gen,udp,"udp-id","vento-tun","tun","tcp")
        s.observeNew(gen,udp,"udp-id","vento-tun","tun","udp")
        assertNull(s.claimUdpCloseId(gen,udp))
        val next=session()
        assertTrue(next.expect(gen,udp))
        next.observeNew(gen,udp,"udp-id","vento-tun","tun","udp")
        next.invalidate()
        next.observeTerminal(gen,terminal(udp).copy(id="udp-id",network="udp"))
        assertNull(next.claimUdpCloseId(gen,udp))
        assertNull(next.consume(gen,udp))
    }
    @Test fun planMembersAreReadOnly() {
        assertTrue(runCatching { (plan.membersByTag as MutableMap<String,String>).clear() }.isFailure)
        assertEquals(2,plan.membersByTag.size)
    }
}
