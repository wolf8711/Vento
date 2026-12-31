package org.vento.xraylab;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import java.io.IOException;
import java.util.ArrayList;

/** One due-source invocation under a manual fixture or opted-in scheduler generation.
 * Explicitly requires an established verified own VPN; never falls back to a
 * physical/default network and never requests alternative subscription formats.
 * Run on a background worker; no activity or view references. */
final class TestRefreshEngine {
    enum Outcome { UPDATED, BUSY, NO_ROUTE, NOT_DUE, STALE, INCOMPLETE, FAILED }
    private TestRefreshEngine(){}
    private static boolean verified(ConnectivityManager cm,Network network,long session){
        if(network==null||session<=0||!TestVpnService.active||TestVpnService.busy
                ||session!=TestVpnService.connectedAtElapsed||!TestVpnService.status.endsWith("HTTPS доступен")
                ||!network.equals(TestVpnService.ownVpn(cm)))return false;
        try{TestVpnService.requireProof(network);return true;}catch(IOException rejected){return false;}
    }
    static Outcome runOne(Context context,String snapshotId,long interval,long now){
        return runOne(context,snapshotId,interval,now,null);
    }
    static Outcome runOne(Context context,String snapshotId,long interval,long now,TestRefreshSchedule.Run run){
        if(run!=null&&!run.valid())return Outcome.STALE;
        Context app=context.getApplicationContext();
        TestRefreshOwnership owner=TestRefreshOwnership.SHARED;
        TestRefreshOwnership.Permit permit=owner.beginAutomatic(snapshotId);
        if(permit==null)return Outcome.BUSY;
        try{
            ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
            long session=TestVpnService.connectedAtElapsed;
            Network vpn=TestVpnService.ownVpn(cm);
            if(!verified(cm,vpn,session))return Outcome.NO_ROUTE;
            TestSubscriptions.Snapshot snapshot=TestSubscriptions.snapshot(app);
            int found=-1;
            for(int i=0;i<snapshot.groups.size();i++)if(snapshotId.equals(snapshot.groups.get(i).snapshotId)){found=i;break;}
            if(found<0)return Outcome.STALE;
            final int index=found;
            TestSubscriptions.Group old=snapshot.groups.get(index);
            if(old.url.isEmpty())return Outcome.NOT_DUE;
            if(!old.autoRefresh){TestDiagnostics.event("SCHEDULED_REFRESH_SOURCE_DISABLED");return Outcome.NOT_DUE;}
            // Do not reinterpret a historical/unknown export as a BASE request.
            if(!old.format.equals("BASE")&&!old.format.equals("XRAY_JSON")&&!old.format.equals("SINGBOX_JSON"))return Outcome.INCOMPLETE;
            SubscriptionLease exact=new SubscriptionLease(cm,vpn,session,()->run==null||run.valid());
            try(SubscriptionLease lease=exact){
                if(run!=null&&!run.attach(lease))return Outcome.STALE;
                if(!owner.attach(permit,lease::retire))return Outcome.STALE;
                owner.requireCurrent(permit);
                if(!verified(cm,vpn,session))return Outcome.NO_ROUTE;
                lease.requireCurrent();
                // Persist before the request. Even cancellation, crash or refusal consumes
                // the attempt interval. Re-added sources inherit their existing cooldown.
                if(!TestRefreshAttempts.claim(app,old,now,interval)){TestDiagnostics.event("SCHEDULED_REFRESH_COOLDOWN");return Outcome.NOT_DUE;}
                owner.requireCurrent(permit);lease.requireCurrent();
                if(!verified(cm,vpn,session))return Outcome.NO_ROUTE;
                TestDiagnostics.event("SCHEDULED_REFRESH_START route=VPN");
                TestSubscriptionFetch.Selected selected=TestSubscriptionFetch.fetchSelected(app,old.url,old.format,lease);
                owner.requireCurrent(permit);lease.requireCurrent();
                if(!TestRefreshPolicy.acceptsScheduled(selected.parsed,selected.format,old))return Outcome.INCOMPLETE;
                ArrayList<TestSubscriptions.Group> next=new ArrayList<>(snapshot.groups);
                next.set(index,TestRefreshPolicy.scheduledReplacement(selected.parsed,selected.format,selected.provider,old));
                TestRefreshOwnership.Commit save=()->{
                    lease.requireCurrent();
                    if(!verified(cm,vpn,session))throw new IOException("Verified VPN retired");
                    return TestSubscriptions.saveIfCurrent(app,next,snapshot.revision);
                };
                owner.commit(permit,()->run==null?save.run():TestRefreshSchedule.commit(run,save));
                // Remap persisted row only against the exact old selected snapshot.
                TestSelection.remapSaved(app,index,old,next.get(index));
                TestPing.forget(old.snapshotId);TestHttpsBatch.forget(old.snapshotId);
                TestRefreshEvents.changed();
                TestDiagnostics.event("SCHEDULED_REFRESH_COMMITTED");
                return Outcome.UPDATED;
            }finally{if(run!=null)run.clear(exact);}
        }catch(TestSubscriptions.StaleWriteException stale){return Outcome.STALE;}
        catch(Exception rejected){
            TestDiagnostics.event("SCHEDULED_REFRESH_REJECTED category="+TestSubscriptionFetch.failureCategory(rejected));
            return owner.valid(permit)&&(run==null||run.valid())?Outcome.FAILED:Outcome.STALE;
        }finally{owner.finish(permit);}
    }
}
