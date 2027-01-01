"""Isolated test APK ONLY; never change product manifest or signed release."""
import re
from pathlib import Path
import shutil
root=Path("app/src/main")
here=Path(__file__).parent
platform=root/"java/com/vento/vpn/platform"
# The instrumentation APK is compiled separately from the optimized target APK.
# Put WorkManager calls in a fixture-only target-side bridge, so R8 can optimize
# WorkManager normally without breaking an external Kotlin Companion reference.
# Batch-save 500 distinct aliases only in the isolated target fixture.
# Use the actual parser and encrypted store without exposing extra product APIs.
(platform/"SourcePingLargeFixtureBridge.kt").write_text("""package com.vento.vpn.platform
import android.content.Context
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnShareLinkParser
object SourcePingLargeFixtureBridge {
    fun seed(context: Context): List<String> {
        val store = VpnProfileStore(context)
        val links = (1..501).map { n ->
            val port = if (n == 501) 38102 else if (n % 2 == 1) 38100 else 38101
            val uuid = "ab123456-1111-4444-8111-" + n.toString().padStart(12, '0')
            "vless://$uuid@10.0.2.2:$port?encryption=none&security=none&type=tcp#Large-Ping-$n"
        }
        val parsed = links.map { it to VpnShareLinkParser.parse(it) }
        val ids = parsed.map { it.second.identity }
        check(ids.toSet().size == 501)
        check(store.saveAll(parsed) == 501)
        check(store.profiles().map { it.identity }.toSet().containsAll(ids))
        return ids
    }
}
""")
(platform/"ScheduledWarningFixtureBridge.kt").write_text("""package com.vento.vpn.platform
import android.content.Context
import android.os.SystemClock
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit
object ScheduledWarningFixtureBridge {
    fun hasActivePeriodic(context: Context): Boolean = WorkManager.getInstance(context)
        .getWorkInfosForUniqueWork(SubscriptionWarningScheduler.WORK).get(10, TimeUnit.SECONDS)
        .any { !it.state.isFinished }
    fun awaitPeriodicCancellation(context: Context): Boolean {
        val deadline = SystemClock.elapsedRealtime() + 10_000
        while (hasActivePeriodic(context) && SystemClock.elapsedRealtime() < deadline) Thread.sleep(100)
        return !hasActivePeriodic(context)
    }
    fun runWorker(context: Context): Boolean {
        val manager = WorkManager.getInstance(context)
        val work = OneTimeWorkRequestBuilder<SubscriptionWarningWorker>().build()
        manager.enqueue(work).result.get(10, TimeUnit.SECONDS)
        val deadline = SystemClock.elapsedRealtime() + 20_000
        var state = manager.getWorkInfoById(work.id).get(5, TimeUnit.SECONDS)?.state
        while (state?.isFinished != true && SystemClock.elapsedRealtime() < deadline) {
            Thread.sleep(100)
            state = manager.getWorkInfoById(work.id).get(5, TimeUnit.SECONDS)?.state
        }
        return state == WorkInfo.State.SUCCEEDED
    }
}
""")
(platform/"LaunchRefreshFixtureBridge.kt").write_text("""package com.vento.vpn.platform
import android.content.Context
import android.os.SystemClock
import androidx.work.WorkManager
import androidx.work.WorkInfo
import java.util.concurrent.TimeUnit
object LaunchRefreshFixtureBridge {
    fun check(context: Context): Boolean {
        val prefs=context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val oldUrls=prefs.getStringSet("urls",null)?.toSet()
        check(!prefs.getBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,false))
        val now=System.currentTimeMillis()
        val stem="https://10.0.2.2:38094/refresh-launch/"+java.util.UUID.randomUUID()
        // A public-shaped literal is redirected exclusively to a local TLS
        // origin by the isolated runner firewall; the production SSRF check,
        // TLS trust and system-network binding remain unchanged.
        val positive="https://1.1.1.1:38094/refresh-success/"+java.util.UUID.randomUUID()
        val heldNonce=java.util.UUID.randomUUID().toString()
        val held="https://1.1.1.1:38094/refresh-hold/$heldNonce"
        val periodicPositive="https://1.1.1.1:38094/refresh-success/"+java.util.UUID.randomUUID()
        val periodicNonce=java.util.UUID.randomUUID().toString()
        val periodicHeld="https://1.1.1.1:38094/refresh-hold/$periodicNonce"
        val dualNonce=java.util.UUID.randomUUID().toString()
        val dual="https://1.1.1.1:38094/refresh-dual/$dualNonce"
        val manualHeldNonce=java.util.UUID.randomUUID().toString()
        val manualHeld="https://1.1.1.1:38094/refresh-hold/$manualHeldNonce"
        val nestedNonce=java.util.UUID.randomUUID().toString()
        val nestedUrl="https://1.1.1.1:38094/nested-catalog/$nestedNonce"
        val urls=listOf("$stem/eligible","$stem/paused","$stem/fresh","$stem/due",positive,held,periodicPositive,periodicHeld,dual,manualHeld,nestedUrl)
        val store=com.vento.vpn.core.profile.VpnProfileStore(context)
        val beforeIds=store.profiles().map{it.identity}.toSet()
        val keys=urls.map(SubscriptionKey::stable)
        val manager=WorkManager.getInstance(context)
        fun jobs(url:String)=manager.getWorkInfosForUniqueWork(SubscriptionAutoRefresh.launchName(url)).get(5,TimeUnit.SECONDS)
        try {
            val editor=prefs.edit().putStringSet("urls",urls.toSet())
            keys.forEachIndexed { index,k ->
                editor.putBoolean("auto_refresh_$k",index!=1 && index<5)
                    .putLong("updated_$k",when(index){2->now-1000;3,6,7,8->now-7*3600_000L;else->now-3600_000L})
                    .putLong("interval_hours_$k",6L)
            }
            val positiveKey=keys[4]
            editor.putString("client_mode_$positiveKey","@vento")
            editor.putString("client_mode_${keys[5]}","@vento")
            editor.putString("client_mode_${keys[6]}","@vento")
            editor.putString("client_mode_${keys[7]}","@vento")
            editor.putString("client_mode_${keys[8]}","@vento")
            editor.putString("client_mode_${keys[9]}","@vento")
            editor.putString("client_mode_${keys[10]}","@vento")
            check(editor.commit())
            SubscriptionAutoRefresh.setLaunchEnabled(context,true)
            SubscriptionAutoRefresh.syncOnLaunch(context)
            val deadline=SystemClock.elapsedRealtime()+25_000
            var eligible=jobs(urls[0])
            while((eligible.isEmpty()||eligible.any{!it.state.isFinished})&&SystemClock.elapsedRealtime()<deadline){
                Thread.sleep(100);eligible=jobs(urls[0])
            }
            // A private upstream is deliberately forbidden by the production
            // subscription client. Admission must happen, no source changes.
            check(eligible.size==1&&eligible[0].state.isFinished)
            check(prefs.getLong("launch_attempt_${keys[0]}",0L)>=now)
            check(prefs.getLong("updated_${keys[0]}",0L)==now-3600_000L)
            for(url in urls.subList(1,4))check(jobs(url).isEmpty())
            var positiveJobs=jobs(positive)
            val successDeadline=SystemClock.elapsedRealtime()+25_000
            while((positiveJobs.isEmpty()||positiveJobs.any{!it.state.isFinished})&&SystemClock.elapsedRealtime()<successDeadline){
                Thread.sleep(100);positiveJobs=jobs(positive)
            }
            check(positiveJobs.size==1&&positiveJobs[0].state==WorkInfo.State.SUCCEEDED)
            check(prefs.getLong("launch_attempt_$positiveKey",0L)>=now)
            check(prefs.getLong("updated_$positiveKey",0L)>=now)
            check(prefs.getString("title_$positiveKey",null)=="Launch provider")
            check(prefs.getLong("upload_$positiveKey",-1L)==3L)
            check(prefs.getLong("download_$positiveKey",-1L)==4L)
            check(prefs.getLong("total_$positiveKey",-1L)==100L)
            val savedIds=prefs.getStringSet("profiles_$positiveKey",emptySet()).orEmpty()
            check(savedIds.size==2&&savedIds.intersect(beforeIds).isEmpty())
            val stored=store.profiles().filter{it.identity in savedIds}
            check(stored.map{it.name}.toSet()==setOf("Launch A","Launch B"))
            val names=com.vento.vpn.core.profile.decodeSubscriptionProfileNames(prefs.getString("profile_names_$positiveKey",null))
            check(names.values.toSet()==setOf("Launch A","Launch B"))
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_LAUNCH_REAL_HTTPS_COMMIT_PASS "+positive.substringAfterLast('/'))
            SubscriptionAutoRefresh.syncOnLaunch(context)
            check(jobs(urls[0]).size==1)
            val oldRevision=prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L)
            check(SubscriptionAutoRefresh.setLaunchEnabled(context,false))
            check(!prefs.getBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,true))
            check(SubscriptionAutoRefresh.setLaunchEnabled(context,true))
            check(prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L)>oldRevision)
            // Submit an old-revision queued job after re-enable. This source
            // now qualifies by time and availability, so only the stale
            // revision can prevent admission.
            val staleUrl=urls[1];val staleKey=keys[1]
            check(prefs.edit().putBoolean("auto_refresh_$staleKey",true).commit())
            val stale=androidx.work.OneTimeWorkRequest.Builder(SubscriptionRefreshWorker::class.java)
                .setInputData(androidx.work.Data.Builder()
                    .putString(SubscriptionRefreshWorker.KEY_URL,staleUrl)
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_AT,System.currentTimeMillis())
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_REVISION,oldRevision)
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_UPDATED,prefs.getLong("updated_$staleKey",0L))
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_GENERATION,SubscriptionMutationLock.generation(prefs,staleUrl)).build())
                .build()
            manager.enqueue(stale).result.get(5,TimeUnit.SECONDS)
            val staleDeadline=SystemClock.elapsedRealtime()+15_000
            var staleState=manager.getWorkInfoById(stale.id).get(5,TimeUnit.SECONDS)?.state
            while(staleState?.isFinished!=true&&SystemClock.elapsedRealtime()<staleDeadline){
                Thread.sleep(100);staleState=manager.getWorkInfoById(stale.id).get(5,TimeUnit.SECONDS)?.state
            }
            check(staleState==WorkInfo.State.SUCCEEDED)
            check(!prefs.contains("launch_attempt_$staleKey"))
            check(prefs.getLong("updated_$staleKey",0L)==now-3600_000L)
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_LAUNCH_STALE_REVISION_PASS")
            // Unlike the previous stale global revision, this work carries the
            // current global revision and catalog generation, but an obsolete
            // per-source schedule. Off/on must never resurrect that job.
            val oldSourceRevision=SubscriptionAutoRefresh.sourceRevision(prefs,staleKey)
            val oldGeneration=SubscriptionMutationLock.generation(prefs,staleUrl)
            SubscriptionAutoRefresh.applySourceSettings(context,staleUrl,false,6L,false)
            SubscriptionAutoRefresh.applySourceSettings(context,staleUrl,true,6L,false)
            check(SubscriptionAutoRefresh.sourceRevision(prefs,staleKey)==oldSourceRevision+2L)
            check(SubscriptionMutationLock.generation(prefs,staleUrl)==oldGeneration)
            SubscriptionAutoRefresh.applySourceSettings(context,staleUrl,true,6L,false)
            check(SubscriptionAutoRefresh.sourceRevision(prefs,staleKey)==oldSourceRevision+2L)
            val staleSource=androidx.work.OneTimeWorkRequest.Builder(SubscriptionRefreshWorker::class.java)
                .setInputData(androidx.work.Data.Builder()
                    .putString(SubscriptionRefreshWorker.KEY_URL,staleUrl)
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_AT,System.currentTimeMillis())
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_REVISION,prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L))
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_UPDATED,prefs.getLong("updated_$staleKey",0L))
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_GENERATION,oldGeneration)
                    .putLong(SubscriptionRefreshWorker.KEY_SOURCE_REVISION,oldSourceRevision).build())
                .build()
            manager.enqueue(staleSource).result.get(5,TimeUnit.SECONDS)
            val sourceDeadline=SystemClock.elapsedRealtime()+15_000
            var sourceState=manager.getWorkInfoById(staleSource.id).get(5,TimeUnit.SECONDS)?.state
            while(sourceState?.isFinished!=true&&SystemClock.elapsedRealtime()<sourceDeadline){
                Thread.sleep(100);sourceState=manager.getWorkInfoById(staleSource.id).get(5,TimeUnit.SECONDS)?.state
            }
            check(sourceState==WorkInfo.State.SUCCEEDED)
            check(!prefs.contains("launch_attempt_$staleKey"))
            check(prefs.getLong("updated_$staleKey",0L)==now-3600_000L)
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_LAUNCH_STALE_SOURCE_REVISION_PASS")
            // Start the actual production HTTPS Worker with an independently
            // witnessed, stalled body; then toggle just its source off/on.
            val heldKey=keys[5]
            SubscriptionAutoRefresh.applySourceSettings(context,held,true,6L,false)
            val heldUpdated=prefs.getLong("updated_$heldKey",0L)
            val heldWork=androidx.work.OneTimeWorkRequest.Builder(SubscriptionRefreshWorker::class.java)
                .setInputData(androidx.work.Data.Builder()
                    .putString(SubscriptionRefreshWorker.KEY_URL,held)
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_AT,System.currentTimeMillis())
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_REVISION,prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L))
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_UPDATED,heldUpdated)
                    .putLong(SubscriptionRefreshWorker.KEY_LAUNCH_GENERATION,SubscriptionMutationLock.generation(prefs,held))
                    .putLong(SubscriptionRefreshWorker.KEY_SOURCE_REVISION,SubscriptionAutoRefresh.sourceRevision(prefs,heldKey)).build())
                .build()
            manager.enqueueUniqueWork(SubscriptionAutoRefresh.launchName(held),androidx.work.ExistingWorkPolicy.KEEP,heldWork).result.get(5,TimeUnit.SECONDS)
            val readyDeadline=SystemClock.elapsedRealtime()+12_000L
            var ready=false
            while(!ready&&SystemClock.elapsedRealtime()<readyDeadline) {
                val status=runCatching {
                    val connection=java.net.URL("https://10.0.2.2:38094/refresh-ready/$heldNonce")
                        .openConnection(java.net.Proxy.NO_PROXY) as javax.net.ssl.HttpsURLConnection
                    try {
                        connection.connectTimeout=1000
                        connection.readTimeout=1000
                        connection.instanceFollowRedirects=false
                        connection.responseCode
                    } finally { connection.disconnect() }
                }.getOrDefault(0)
                ready=status==204
                if(!ready)Thread.sleep(150)
            }
            check(ready) { "Actual held HTTPS prefix not witnessed" }
            check(manager.getWorkInfoById(heldWork.id).get(5,TimeUnit.SECONDS)?.state==WorkInfo.State.RUNNING)
            check(prefs.getLong("launch_attempt_$heldKey",0L)>=now)
            val started=SystemClock.elapsedRealtime()
            val heldRevision=SubscriptionAutoRefresh.sourceRevision(prefs,heldKey)
            SubscriptionAutoRefresh.applySourceSettings(context,held,false,6L,false)
            SubscriptionAutoRefresh.applySourceSettings(context,held,true,6L,false)
            check(SubscriptionAutoRefresh.sourceRevision(prefs,heldKey)==heldRevision+2L)
            val endedDeadline=SystemClock.elapsedRealtime()+5_000L
            var ended=manager.getWorkInfoById(heldWork.id).get(5,TimeUnit.SECONDS)?.state
            while(ended?.isFinished!=true&&SystemClock.elapsedRealtime()<endedDeadline) {
                Thread.sleep(100)
                ended=manager.getWorkInfoById(heldWork.id).get(5,TimeUnit.SECONDS)?.state
            }
            check(ended==WorkInfo.State.CANCELLED || ended==WorkInfo.State.SUCCEEDED)
            check(prefs.getLong("updated_$heldKey",0L)==heldUpdated)
            check(!prefs.contains("profiles_$heldKey")&&!prefs.contains("title_$heldKey"))
            check(prefs.getStringSet("profiles_$positiveKey",emptySet()).orEmpty()==savedIds)
            check(prefs.getString("title_$positiveKey",null)=="Launch provider")
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_LAUNCH_HELD_SOURCE_CANCEL_PASS nonce=$heldNonce ms="+(SystemClock.elapsedRealtime()-started))
            check(SubscriptionAutoRefresh.setLaunchEnabled(context,false))
            // Actual due periodic WorkManager requests created by the production
            // schedule helper, with launch refresh disabled throughout.
            val periodicKey=keys[6]
            val periodicHeldKey=keys[7]
            val periodicOldUpdate=prefs.getLong("updated_$periodicKey",0L)
            val periodicHeldUpdate=prefs.getLong("updated_$periodicHeldKey",0L)
            fun periodicJobs(url:String)=manager.getWorkInfosForUniqueWork(SubscriptionAutoRefresh.uniqueName(url)).get(5,TimeUnit.SECONDS)
            SubscriptionAutoRefresh.applySourceSettings(context,periodicPositive,true,6L,false)
            val periodicSuccessDeadline=SystemClock.elapsedRealtime()+25_000L
            while(prefs.getLong("updated_$periodicKey",0L)==periodicOldUpdate &&
                SystemClock.elapsedRealtime()<periodicSuccessDeadline)Thread.sleep(100)
            check(prefs.getLong("updated_$periodicKey",0L)>=now) {"Due periodic WorkManager did not commit"}
            check(periodicJobs(periodicPositive).any{!it.state.isFinished})
            check(!prefs.contains("launch_attempt_$periodicKey"))
            check(prefs.getString("title_$periodicKey",null)=="Launch provider")
            val periodicIds=prefs.getStringSet("profiles_$periodicKey",emptySet()).orEmpty().toSet()
            check(periodicIds.size==2&&periodicIds.intersect(savedIds+beforeIds).isEmpty())
            check(store.profiles().filter{it.identity in periodicIds}.map{it.name}.toSet()==setOf("Launch A","Launch B"))
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_PERIODIC_REAL_HTTPS_COMMIT_PASS "+periodicPositive.substringAfterLast('/'))
            SubscriptionAutoRefresh.applySourceSettings(context,periodicHeld,true,6L,false)
            val periodicReadyDeadline=SystemClock.elapsedRealtime()+25_000L
            var periodicReady=false
            while(!periodicReady&&SystemClock.elapsedRealtime()<periodicReadyDeadline) {
                val status=runCatching {
                    val connection=java.net.URL("https://10.0.2.2:38094/refresh-ready/$periodicNonce")
                        .openConnection(java.net.Proxy.NO_PROXY) as javax.net.ssl.HttpsURLConnection
                    try {
                        connection.connectTimeout=1000
                        connection.readTimeout=1000
                        connection.instanceFollowRedirects=false
                        connection.responseCode
                    } finally { connection.disconnect() }
                }.getOrDefault(0)
                periodicReady=status==204
                if(!periodicReady)Thread.sleep(150)
            }
            check(periodicReady) {"Due periodic WorkManager never reached actual held HTTPS body"}
            val periodicWork=periodicJobs(periodicHeld).single{it.state==WorkInfo.State.RUNNING}
            check(!prefs.contains("launch_attempt_$periodicHeldKey"))
            val periodicStarted=SystemClock.elapsedRealtime()
            val periodicRevision=SubscriptionAutoRefresh.sourceRevision(prefs,periodicHeldKey)
            // Keep the worker enabled: UPDATE retains the unique work identity.
            // Retire the now stale permit without relying on WorkManager onStopped.
            val periodicGeneration=SubscriptionMutationLock.generation(prefs,periodicHeld)
            SubscriptionAutoRefresh.applySourceSettings(context,periodicHeld,true,24L,true)
            check(SubscriptionAutoRefresh.sourceRevision(prefs,periodicHeldKey)==periodicRevision+1L)
            check(SubscriptionMutationLock.generation(prefs,periodicHeld)==periodicGeneration)
            check(prefs.getBoolean("auto_refresh_$periodicHeldKey",false))
            check(prefs.getLong("interval_hours_$periodicHeldKey",0L)==24L)
            val periodicEndDeadline=SystemClock.elapsedRealtime()+5_000L
            var periodicState=manager.getWorkInfoById(periodicWork.id).get(5,TimeUnit.SECONDS)?.state
            while(periodicState!=WorkInfo.State.ENQUEUED &&
                SystemClock.elapsedRealtime()<periodicEndDeadline) {
                Thread.sleep(100)
                periodicState=manager.getWorkInfoById(periodicWork.id).get(5,TimeUnit.SECONDS)?.state
            }
            check(periodicState==WorkInfo.State.ENQUEUED &&
                periodicJobs(periodicHeld).filter{!it.state.isFinished}.map{it.id}==listOf(periodicWork.id)) {
                "Interval UPDATE did not retire active request and preserve identity: $periodicState"
            }
            check(prefs.getLong("updated_$periodicHeldKey",0L)==periodicHeldUpdate)
            check(!prefs.contains("profiles_$periodicHeldKey")&&!prefs.contains("title_$periodicHeldKey"))
            check(prefs.getStringSet("profiles_$periodicKey",emptySet()).orEmpty()==periodicIds)
            check(prefs.getStringSet("profiles_$positiveKey",emptySet()).orEmpty()==savedIds)
            check(!prefs.getBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,true))
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_PERIODIC_HELD_SOURCE_CANCEL_PASS nonce=$periodicNonce ms="+(SystemClock.elapsedRealtime()-periodicStarted))
            android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_PERIODIC_INTERVAL_ONLY_UPDATE_PASS")
            // The very same source: real automatic request is held, then
            // the production Home refresh transaction begins independently.
            // A schedule-only change must retire automatic I/O but allow
            // the user's manual transaction to publish the complete catalog.
            val dualKey=keys[8]
            val dualOldUpdate=prefs.getLong("updated_$dualKey",0L)
            val dualGeneration=SubscriptionMutationLock.generation(prefs,dual)
            fun dualControl(stage:String):Boolean {
                val deadline=SystemClock.elapsedRealtime()+10_000L
                while(SystemClock.elapsedRealtime()<deadline) {
                    val status=runCatching {
                        val conn=java.net.URL("https://10.0.2.2:38094/refresh-dual-control/$stage/$dualNonce")
                            .openConnection(java.net.Proxy.NO_PROXY) as javax.net.ssl.HttpsURLConnection
                        try {
                            conn.connectTimeout=1000
                            conn.readTimeout=1000
                            conn.instanceFollowRedirects=false
                            conn.responseCode
                        } finally { conn.disconnect() }
                    }.getOrDefault(0)
                    if(status==204)return true
                    Thread.sleep(100)
                }
                return false
            }
            SubscriptionAutoRefresh.applySourceSettings(context,dual,true,6L,false)
            check(dualControl("auto")) {"Actual periodic dual prefix not witnessed"}
            val dualWork=periodicJobs(dual).single{it.state==WorkInfo.State.RUNNING}
            val manual=java.util.concurrent.FutureTask<Int> {
                com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,dual).getOrThrow()
            }
            Thread(manual,"fixture-manual-subscription").apply{isDaemon=true;start()}
            try {
                check(dualControl("both")) {"Actual manual and periodic requests did not overlap"}
                check(!manual.isDone)
                val dualRevision=SubscriptionAutoRefresh.sourceRevision(prefs,dualKey)
                SubscriptionAutoRefresh.applySourceSettings(context,dual,true,24L,true)
                check(SubscriptionAutoRefresh.sourceRevision(prefs,dualKey)==dualRevision+1L)
                check(SubscriptionMutationLock.generation(prefs,dual)==dualGeneration)
                check(dualControl("retired")) {"Automatic socket did not retire independently"}
                check(!manual.isDone) {"Manual refresh was incorrectly retired"}
                check(prefs.getLong("updated_$dualKey",0L)==dualOldUpdate)
                check(!prefs.contains("profiles_$dualKey")&&!prefs.contains("title_$dualKey"))
                check(dualControl("release")) {"Manual body not released"}
                check(manual.get(10,TimeUnit.SECONDS)==2)
                check(SubscriptionMutationLock.generation(prefs,dual)==dualGeneration+1L)
                check(prefs.getLong("updated_$dualKey",0L)>=now)
                check(prefs.getLong("interval_hours_$dualKey",0L)==24L)
                check(prefs.getBoolean("custom_interval_hours_$dualKey",false))
                check(prefs.getBoolean("auto_refresh_$dualKey",false))
                check(prefs.getString("title_$dualKey",null)=="Manual provider")
                val manualIds=prefs.getStringSet("profiles_$dualKey",emptySet()).orEmpty()
                check(manualIds.size==2&&manualIds.intersect(savedIds+periodicIds+beforeIds).isEmpty())
                check(store.profiles().filter{it.identity in manualIds}.map{it.name}.toSet()==setOf("Manual A","Manual B"))
                val manualNames=com.vento.vpn.core.profile.decodeSubscriptionProfileNames(prefs.getString("profile_names_$dualKey",null))
                check(manualNames.values.toSet()==setOf("Manual A","Manual B"))
                val dualDeadline=SystemClock.elapsedRealtime()+5_000L
                while(manager.getWorkInfoById(dualWork.id).get(5,TimeUnit.SECONDS)?.state!=WorkInfo.State.ENQUEUED &&
                    SystemClock.elapsedRealtime()<dualDeadline)Thread.sleep(100)
                check(periodicJobs(dual).filter{!it.state.isFinished}.map{it.id}==listOf(dualWork.id))
                check(prefs.getStringSet("profiles_$periodicKey",emptySet()).orEmpty()==periodicIds)
                check(prefs.getStringSet("profiles_$positiveKey",emptySet()).orEmpty()==savedIds)
                android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_MANUAL_WITH_PERIODIC_UPDATE_PASS nonce=$dualNonce")
            } finally {
                if(!manual.isDone)manual.cancel(true)
            }
            // Deleting and immediately re-adding the same URL is different
            // from changing its schedule. The old foreground socket must
            // retire and cannot overwrite the new source's metadata.
            val manualHeldKey=keys[9]
            val manualGeneration=SubscriptionMutationLock.generation(prefs,manualHeld)
            val manualRevision=SubscriptionAutoRefresh.sourceRevision(prefs,manualHeldKey)
            val obsolete=java.util.concurrent.FutureTask<Boolean> {
                com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,manualHeld).isFailure
            }
            Thread(obsolete,"fixture-manual-obsolete").apply{isDaemon=true;start()}
            try {
                val deadline=SystemClock.elapsedRealtime()+12_000L
                var observed=false
                while(!observed&&SystemClock.elapsedRealtime()<deadline){
                    val status=runCatching {
                        val conn=java.net.URL("https://10.0.2.2:38094/refresh-ready/$manualHeldNonce")
                            .openConnection(java.net.Proxy.NO_PROXY) as javax.net.ssl.HttpsURLConnection
                        try {
                            conn.connectTimeout=1000
                            conn.readTimeout=1000
                            conn.instanceFollowRedirects=false
                            conn.responseCode
                        } finally { conn.disconnect() }
                    }.getOrDefault(0)
                    observed=status==204
                    if(!observed)Thread.sleep(100)
                }
                check(observed&&!obsolete.isDone) {"Actual foreground held body not witnessed"}
                val started=SystemClock.elapsedRealtime()
                val readdedAt=System.currentTimeMillis()
                synchronized(SubscriptionMutationLock.lock) {
                    check(prefs.edit().putStringSet("urls",prefs.getStringSet("urls",emptySet()).orEmpty()-manualHeld)
                        .remove("updated_$manualHeldKey").remove("client_mode_$manualHeldKey")
                        .putLong("auto_refresh_revision_$manualHeldKey",manualRevision+1L).commit())
                    SubscriptionMutationLock.invalidate(prefs,manualHeld)
                    check(prefs.edit().putStringSet("urls",prefs.getStringSet("urls",emptySet()).orEmpty()+manualHeld)
                        .putLong("updated_$manualHeldKey",readdedAt)
                        .putString("client_mode_$manualHeldKey","@vento")
                        .putString("title_$manualHeldKey","Re-added source")
                        .putBoolean("auto_refresh_$manualHeldKey",false).commit())
                }
                check(obsolete.get(5,TimeUnit.SECONDS)) {"Old manual update unexpectedly succeeded"}
                check(SubscriptionMutationLock.generation(prefs,manualHeld)==manualGeneration+1L)
                check(prefs.getLong("updated_$manualHeldKey",0L)==readdedAt)
                check(prefs.getString("title_$manualHeldKey",null)=="Re-added source")
                check(!prefs.contains("profiles_$manualHeldKey"))
                check(prefs.getStringSet("profiles_$dualKey",emptySet()).orEmpty().size==2)
                check(prefs.getStringSet("profiles_$periodicKey",emptySet()).orEmpty()==periodicIds)
                check(prefs.getStringSet("profiles_$positiveKey",emptySet()).orEmpty()==savedIds)
                android.util.Log.i("ProviderMetadataFixture","SUBSCRIPTION_MANUAL_HELD_SOURCE_CANCEL_PASS nonce=$manualHeldNonce ms="+(SystemClock.elapsedRealtime()-started))
            } finally {
                if(!obsolete.isDone)obsolete.cancel(true)
            }
            // Exercise the real network-bound nested-provider loader, not just
            // the parser. The peer returns plain URI and Base64 URI providers
            // as two same-origin TLS requests in provider declaration order.
            val nestedKey=keys[10]
            val generation=SubscriptionMutationLock.generation(prefs,nestedUrl)
            check(com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,nestedUrl).getOrThrow()==4)
            check(SubscriptionMutationLock.generation(prefs,nestedUrl)==generation+1L)
            val nestedIds=prefs.getStringSet("profiles_$nestedKey",emptySet()).orEmpty()
            check(nestedIds.size==4&&nestedIds.intersect(savedIds+periodicIds+beforeIds).isEmpty())
            val storedNames=com.vento.vpn.core.profile.decodeSubscriptionProfileNames(prefs.getString("profile_names_$nestedKey",null))
            val expectedNames=listOf("Nested Plain A","Nested Plain B","Nested Base64 A","Nested Base64 B")
            check(storedNames.values.toSet()==expectedNames.toSet())
            check(store.profiles().filter{it.identity in nestedIds}.map{it.name}.toSet()==expectedNames.toSet())
            val group=com.vento.vpn.core.profile.SingBoxConfigImporter.decodeGroups(
                prefs.getString("groups_$nestedKey",null)).single { it.name=="AUTO Mobile" }
            check(group.type=="fallback:ordered"&&group.memberTags.map{storedNames[it]}==expectedNames)
            check(group.defaultTag==group.memberTags.first())
            val nestedSnapshot=prefs.all.filterKeys{it.endsWith("_$nestedKey")}
            val catalogSnapshot=store.profiles().map{it.identity to it.name}.toSet()
            // The second root response advertises the same providers, but the
            // encoded provider now fails. No partial catalog or new metadata.
            check(com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,nestedUrl).isFailure)
            check(prefs.all.filterKeys{it.endsWith("_$nestedKey")}==nestedSnapshot)
            check(store.profiles().map{it.identity to it.name}.toSet()==catalogSnapshot)
            check(SubscriptionMutationLock.generation(prefs,nestedUrl)==generation+1L)
            android.util.Log.i("ProviderMetadataFixture","NESTED_URI_PROVIDER_REFRESH_PASS nonce=$nestedNonce profiles=4 ordered=1 retained=1")
            return true
        } finally {
            SubscriptionAutoRefresh.setLaunchEnabled(context,false)
            urls.forEach{SubscriptionAutoRefresh.cancel(context,it)}
            store.removeAll(store.profiles().filter{it.identity !in beforeIds})
            val editor=prefs.edit().remove(SubscriptionAutoRefresh.LAUNCH_ENABLED).remove(SubscriptionAutoRefresh.LAUNCH_REVISION)
            keys.forEach{k->prefs.all.keys.filter{it.endsWith("_$k")}.forEach{editor.remove(it)}}
            if(oldUrls==null)editor.remove("urls") else editor.putStringSet("urls",oldUrls)
            check(editor.commit())
        }
    }
}
""")
shutil.copyfile(here/"NativeProviderFixtureService.kt",platform/"NativeProviderFixtureService.kt")
shutil.copyfile(here/"NativeProviderRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/NativeProviderRuntimeFixtureTest.kt"))
shutil.copyfile(here/"ProviderMetadataRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/ProviderMetadataRuntimeFixtureTest.kt"))
shutil.copyfile(here/"AutoScanDnsRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/AutoScanDnsRuntimeFixtureTest.kt"))
shutil.copyfile(here/"AppRoutingUiFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/AppRoutingUiFixtureTest.kt"))
shutil.copyfile(here/"SourcePingUiFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/SourcePingUiFixtureTest.kt"))
p=root/"AndroidManifest.xml"
s=p.read_text()
# Android 11+ hides the disposable device-owner package because it has
# no launcher activity. Expose only this fixture peer to the fixture APK;
# the production manifest and its launcher-app visibility are unchanged.
assert s.count("</queries>")==1
s=s.replace("</queries>",'<package android:name="com.vento.fixture.admin" /></queries>')
s,n=re.subn(r'<service\s+android:name="\.platform\.VentoVpnService"[^>]*>.*?</service>',"",s,flags=re.S)
assert n==1
assert s.count("</application>")==1
s=s.replace("</application>",'''<activity android:name=".platform.NativeProviderFixtureConsentActivity" android:exported="false" />
    <service android:name=".platform.NativeProviderFixtureService" android:exported="false"
    android:permission="android.permission.BIND_VPN_SERVICE" android:foregroundServiceType="specialUse">
    <intent-filter><action android:name="android.net.VpnService" /></intent-filter>
    <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" android:value="Isolated TUN instrumentation fixture" />
    </service>
</application>''')
assert s.count('android:name="android.net.VpnService"')==1
p.write_text(s)
p=Path("app/proguard-runtime-smoke.pro")
with p.open("a") as f:f.write("""
-keep class com.vento.vpn.platform.NativeProviderFixtureConsentActivity { *; }
-keep class com.vento.vpn.platform.NativeProviderFixtureService** { *; }
-keep class com.vento.vpn.platform.NativeProviderSourceSnapshot** { *; }
-keep class com.vento.vpn.platform.NativeProviderCatalogPlan** { *; }
-keep class com.vento.vpn.platform.NativeProviderStartupGuard** { *; }
-keep class com.vento.vpn.platform.NativeGroupTerminalWitness** { *; }
-keep class com.vento.vpn.platform.SingBoxEngine$StagedGroupProbe { *; }
-keep class com.vento.vpn.platform.SubscriptionMutationLock { *; }
-keep class com.vento.vpn.core.profile.VpnSubscriptionParser { *; }
-keep class com.vento.vpn.core.profile.VlessSubscriptionClient { *; }
-keep class com.vento.vpn.core.profile.SubscriptionFetchResult { *; }
# Headers are constructed by the separate release instrumentation APK.
-keep class okhttp3.Headers { *; }
-keep class okhttp3.Headers$Builder { *; }
-keep class okhttp3.OkHttpClient { *; }
-keep class okhttp3.OkHttpClient$Builder { *; }
-keep class okhttp3.Request { *; }
-keep class okhttp3.Request$Builder { *; }
-keep interface okhttp3.Call { *; }
-keep class okhttp3.Response { *; }
-keep class okhttp3.ResponseBody { *; }
-keep class com.vento.vpn.platform.SubscriptionMetadataPersistenceKt { *; }
-keep class com.vento.vpn.ui.SubscriptionAlertNotifier { *; }
-keep class com.vento.vpn.ui.SubscriptionWarningPolicy** { *; }
-keep class com.vento.vpn.platform.SubscriptionWarningScheduler** { *; }
-keep class com.vento.vpn.platform.SubscriptionWarningWorker { *; }
-keep class com.vento.vpn.platform.ScheduledWarningFixtureBridge { *; }
-keep class com.vento.vpn.platform.LaunchRefreshFixtureBridge { *; }
-keep class com.vento.vpn.platform.SourcePingLargeFixtureBridge { *; }
-keep class com.vento.vpn.platform.SubscriptionRefreshPermit** { *; }
-keep class com.vento.vpn.platform.SubscriptionNetworkBinding** { *; }
-keep class com.vento.vpn.core.profile.SubscriptionHttpBinding** { *; }
-keep class com.vento.vpn.platform.AutoScanDnsBatch** { *; }
-keep interface com.vento.vpn.platform.AutoScanDnsRequest { *; }
-keep class com.vento.vpn.platform.Api29AutoDns** { *; }
-keep class com.vento.vpn.platform.AndroidAutoScanDnsKt { *; }
-keep class com.vento.vpn.core.protocol.TunnelOptions { *; }
""")

