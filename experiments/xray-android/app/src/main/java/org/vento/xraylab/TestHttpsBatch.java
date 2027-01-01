package org.vento.xraylab;

import android.content.*;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Explicit HTTPS checks, through one exact profile and isolated native lease at a time.
 * Cache by immutable subscription snapshot, original row and method, never by endpoint.
 * A bounded pass resumes its remaining rows on the next explicit request. */
final class TestHttpsBatch {
    static final int BUDGET_MS=25_000, PER_ROW_MS=6000;
    static final class Measurement {
        final TestHttpsProbe.Result result;
        final long at=SystemClock.elapsedRealtime();
        Measurement(TestHttpsProbe.Result result){this.result=result;}
        boolean fresh(){return SystemClock.elapsedRealtime()-at<TestPing.FRESH_MS;}
    }
    static final class Batch {
        final Network network;
        final TestHttpsProbe.Method method;
        final Map<Integer,Measurement> values;
        final int eligible,unsupported;
        final boolean cancelled,partial;
        Batch(Network n,TestHttpsProbe.Method m,Map<Integer,Measurement> v,int e,int u,boolean c){
            this(n,m,v,e,u,c,false);
        }
        Batch(Network n,TestHttpsProbe.Method m,Map<Integer,Measurement> v,int e,int u,boolean c,boolean partial){
            network=n;method=m;values=Collections.unmodifiableMap(new LinkedHashMap<>(v));eligible=e;unsupported=u;cancelled=c;this.partial=partial;
        }
        Measurement lookup(int row){Measurement m=values.get(row);return m!=null&&m.fresh()?m:null;}
    }
    private static final LinkedHashMap<String,Batch> cache=new LinkedHashMap<>(16,0.75f,true);
    private static String key(String snapshot,TestHttpsProbe.Method method){return snapshot+":"+method.name();}
    static synchronized Batch cached(String snapshot,TestHttpsProbe.Method method){
        return snapshot==null||method==null?null:cache.get(key(snapshot,method));
    }
    static synchronized void remember(String snapshot,Batch batch){
        if(snapshot==null||batch==null||(batch.cancelled&&!batch.partial))return;
        cache.put(key(snapshot,batch.method),batch);
        while(cache.size()>2*TestSubscriptions.MAX_GROUPS)cache.remove(cache.keySet().iterator().next());
    }
    static synchronized void forgetFailures(){
        cache.replaceAll((id,batch)->{
            Map<Integer,Measurement> fresh=new LinkedHashMap<>();
            for(Map.Entry<Integer,Measurement> e:batch.values.entrySet())
                if(e.getValue().result.ok&&e.getValue().fresh())fresh.put(e.getKey(),e.getValue());
            return new Batch(batch.network,batch.method,fresh,batch.eligible,batch.unsupported,false);
        });
    }
    static synchronized void forget(String snapshot){
        if(snapshot!=null)for(TestHttpsProbe.Method m:TestHttpsProbe.Method.values())cache.remove(key(snapshot,m));
    }
    static String serialized(TestProfiles.Row row){
        if(!TestHttpsProbe.eligible(row))return null;
        try{
            String link=row.profile.serialized().toString();
            if(link.length()>8192)return null;
            // Do not advertise a numeric IPv6 endpoint as a working IPv4-only
            // private-worker capability. Domains use its bound TYPE_A resolver.
            String host=row.profile.outbound.getJSONObject("settings").getString("address");
            if(host.indexOf(':')>=0)return null;
            return link;
        }catch(Exception e){return null;}
    }
    static final class Check {
        final Context context;final ConnectivityManager manager;final Network network;
        final TestHttpsProbe.Method method;
        final TestPingSettings limits;
        final AtomicBoolean cancelled=new AtomicBoolean(),retired=new AtomicBoolean(),explicit=new AtomicBoolean();
        final AtomicInteger completed=new AtomicInteger();
        final AtomicReference<TestProbeAuthority.Permit> permit=new AtomicReference<>();
        final CompletableFuture<IBinder> service=new CompletableFuture<>();
        final String fixtureCert;
        Check(Context c,ConnectivityManager manager,Network network,TestHttpsProbe.Method method,String fixtureCert){
            this(c,manager,network,method,fixtureCert,TestPingSettings.DEFAULT);
        }
        Check(Context c,ConnectivityManager manager,Network network,TestHttpsProbe.Method method,String fixtureCert,TestPingSettings limits){
            this.context=c.getApplicationContext();this.manager=manager;this.network=network;this.method=method;this.fixtureCert=fixtureCert;this.limits=Objects.requireNonNull(limits);
        }
        void cancel(){retired.set(true);stop();}
        void cancelExplicit(){explicit.set(true);stop();}
        boolean explicitStillValid(){return explicit.get()&&!retired.get()&&network.equals(TestPing.physical(manager));}
        private void stop(){
            cancelled.set(true);
            TestProbeAuthority.Permit p=permit.get();if(p!=null)p.close();
            service.cancel(false);
        }
        boolean valid(){return !cancelled.get()&&network.equals(TestPing.physical(manager));}
        private TestHttpsProbe.Result measure(IBinder remote,String link,int timeout)throws Exception{
            TestProbeAuthority.Permit p=TestProbeAuthority.issue(manager);
            if(p==null)return null;
            permit.set(p);
            boolean acquired=false;
            try{
                if(!valid()||!network.equals(p.physical))return null;
                TestProbeReservationService.Result admission=TestProbeReservationService.request(remote,TestProbeReservationService.ACQUIRE_AUTHORIZED,p);
                acquired=admission.status==TestProbeReservationService.OK;
                if(!acquired||!network.equals(admission.physical)||!valid())return null;
                TestHttpsProbe.Result result=TestProbeReservationService.requestMeasurement(remote,p,link,method.ordinal(),timeout,fixtureCert);
                if(!valid()||result.cancelled||Arrays.asList("OWNER","INVALID","INELIGIBLE","CLEANUP","RETIRED","NO_ENDPOINT_WITNESS","FIXTURE_DENIED").contains(result.stage))return null;
                return result;
            }finally{
                p.close();permit.compareAndSet(p,null);
                // Admission may have succeeded but MEASURE may have been denied
                // before installing its worker. Release only this exact owner.
                if(acquired)try{TestProbeReservationService.request(remote,TestProbeReservationService.RELEASE,p);}catch(Exception ignored){}
            }
        }
        Batch run(List<TestProfiles.Row> rows,Batch previous){
            LinkedHashMap<Integer,String> candidates=new LinkedHashMap<>();
            int unsupported=0;
            for(int i=0;i<rows.size();i++){
                String spec=serialized(rows.get(i));
                if(spec!=null)candidates.put(i,spec);
                else if(TestNetworkRows.marker(rows.get(i).name)==0)unsupported++;
            }
            LinkedHashMap<Integer,Measurement> values=new LinkedHashMap<>();
            if(previous!=null&&network.equals(previous.network)&&method==previous.method)
                for(int index:candidates.keySet()){Measurement m=previous.lookup(index);if(m!=null)values.put(index,m);}
            if(values.size()==candidates.size())values.clear();
            if(!valid()||candidates.isEmpty())return new Batch(network,method,values,candidates.size(),unsupported,!valid());
            boolean bound=false,failed=false;
            ServiceConnection connection=new ServiceConnection(){
                @Override public void onServiceConnected(ComponentName n,IBinder binder){service.complete(binder);}
                @Override public void onServiceDisconnected(ComponentName n){cancel();}
                @Override public void onBindingDied(ComponentName n){cancel();}
                @Override public void onNullBinding(ComponentName n){cancel();}
            };
            long end=SystemClock.elapsedRealtime()+limits.budgetMs;
            try{
                bound=context.bindService(new Intent(context,TestProbeReservationService.class),connection,Context.BIND_AUTO_CREATE);
                if(!bound)throw new IllegalStateException("Private HTTPS service unavailable");
                IBinder remote=service.get(4000,TimeUnit.MILLISECONDS);
                for(Map.Entry<Integer,String> item:candidates.entrySet()){
                    if(!valid())break;
                    if(values.containsKey(item.getKey()))continue;
                    long remaining=end-SystemClock.elapsedRealtime();
                    if(remaining<1500)break;
                    TestHttpsProbe.Result r=measure(remote,item.getValue(),(int)Math.min(limits.httpsMs,remaining-500));
                    if(r==null){failed=true;break;}
                    values.put(item.getKey(),new Measurement(r));completed.incrementAndGet();
                }
            }catch(Exception e){failed=true;}
            finally{if(bound)try{context.unbindService(connection);}catch(RuntimeException ignored){}}
            boolean invalid=failed||!valid();
            boolean partial=invalid&&explicitStillValid();
            if(partial&&previous!=null&&network.equals(previous.network)&&method==previous.method)
                for(int index:candidates.keySet()){Measurement old=previous.lookup(index);if(old!=null)values.putIfAbsent(index,old);}
            if(invalid&&!partial)values.clear();
            return new Batch(network,method,values,candidates.size(),unsupported,invalid,partial);
        }
    }
}
