package com.vento.vpn.platform

import com.vento.vpn.BuildConfig
import com.vento.vpn.core.profile.VpnShareLinkParser

/**
 * Disposable QA-only wiring, not a production feature. Register the exact
 * source and member identities before native startup. Source mutations run
 * native scope retirement while the catalog lock is held, before committing.
 * The callback must capture only the native command server, never the Android
 * engine owner or its lifecycle lock. Teardown remains the owner's duty.
 */
internal object NativeProviderFixtureMutationFence {
    class Token internal constructor()
    private class Lease(
        val token:Token,val sourceKey:String,val memberIds:Set<String>,val retireNative:()->Unit,
        var retired:Boolean=false
    )
    private var active:Lease?=null
    private fun locked()=check(Thread.holdsLock(SubscriptionMutationLock.lock))
    fun register(sourceKey:String,memberIds:Set<String>,current:()->Boolean,retireNative:()->Unit):Token =
        synchronized(SubscriptionMutationLock.lock) {
            check(BuildConfig.NATIVE_PROVIDER_RUNTIME_FIXTURE)
            require(sourceKey.matches(Regex("[0-9a-f]{32}")) && memberIds.isNotEmpty())
            check(active==null && current())
            Token().also{active=Lease(it,sourceKey,memberIds.toSet(),retireNative)}
        }
    fun release(token:Token?) {
        synchronized(SubscriptionMutationLock.lock) {
            if(token!=null && active?.token===token)active=null
        }
    }
    private fun retire(lease:Lease) {
        locked()
        if(lease.retired)return
        // Failure aborts catalog publication; don't mark a failed retirement as
        // successful. The owner must still stop. No credentials in diagnostics.
        lease.retireNative()
        lease.retired=true
    }
    fun beforeSourceMutation(url:String) {
        locked()
        active?.takeIf{it.sourceKey==SubscriptionKey.stable(url)}?.let(::retire)
    }
    fun beforeProfilesPersist(old:List<String>,next:List<String>) {
        locked()
        val lease=active?:return
        if(lease.retired || old==next)return
        fun records(links:List<String>):Map<String,List<String>> {
            val result=linkedMapOf<String,MutableList<String>>()
            for(link in links){
                val id=runCatching{VpnShareLinkParser.parse(link).identity}.getOrNull()?:continue
                if(id in lease.memberIds)result.getOrPut(id){mutableListOf()}.add(link)
            }
            return result
        }
        // Even shared identities may have a replaced raw profile. Compare the
        // selected member records only; unrelated sibling additions stay live.
        if(records(old)!=records(next))retire(lease)
    }
}
