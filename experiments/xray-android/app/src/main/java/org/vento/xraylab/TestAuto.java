package org.vento.xraylab;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.net.URL;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

/** One bounded explicit AUTO session; no subscription fetching or cross-group candidates. */
final class TestAuto {
    static final long BUDGET_MS=45_000L;
    static final int MAX_ATTEMPTS=8;
    static final class Candidate {
        final int index;
        final TestProfiles.Profile profile;
        final int rank,latency;
        Candidate(int index,TestProfiles.Profile profile,TestPing.Measurement hint){
            this.index=index;this.profile=profile;
            rank=hint==null?1:hint.ms>0?0:2;
            latency=hint!=null&&hint.ms>0?hint.ms:Integer.MAX_VALUE;
        }
    }
    static final class Plan {
        final List<Candidate> candidates;
        final boolean mobile,ordinaryFallback;
        Plan(List<Candidate> candidates,boolean mobile,boolean ordinaryFallback){
            this.candidates=Collections.unmodifiableList(new ArrayList<>(candidates));this.mobile=mobile;this.ordinaryFallback=ordinaryFallback;
        }
        Plan remaining(Set<Integer> tried){
            List<Candidate> untried=new ArrayList<>();
            for(Candidate c:candidates)if(!tried.contains(c.index))untried.add(c);
            return untried.isEmpty()?this:new Plan(untried,mobile,ordinaryFallback);
        }
        String label(){return mobile?(ordinaryFallback?"Мобильная сеть · нет LTE-меток, обычные серверы":"Мобильная сеть · LTE-серверы"):"Wi-Fi / обычная сеть";}
    }
    static Plan plan(List<TestProfiles.Row> providerRows,boolean mobile,TestPing.Batch previous){
        List<TestNetworkRows.Role> roles=TestNetworkRows.roles(providerRows);
        ArrayList<Candidate> ordinary=new ArrayList<>(),cell=new ArrayList<>();boolean publishedMobile=false;
        for(int i=0;i<providerRows.size();i++){
            TestProfiles.Row row=providerRows.get(i);
            if(roles.get(i)==TestNetworkRows.Role.MOBILE)publishedMobile=true;
            if(!TestNetworkRows.connectable(row))continue;
            Candidate candidate=new Candidate(i,row.profile,previous==null?null:previous.lookup(row));
            if(roles.get(i)==TestNetworkRows.Role.MOBILE)cell.add(candidate);else ordinary.add(candidate);
        }
        // An explicitly mobile section is authoritative, regardless of how many rows it has.
        boolean fallback=mobile&&!publishedMobile;
        ArrayList<Candidate> chosen=mobile&&!fallback?cell:ordinary;
        // Generic provider balancers remain one selectable row. Prefer independently
        // published rows for AUTO if available, so a hidden balancer cannot silently
        // select a member from the opposite network class.
        boolean hasPhysical=false;for(Candidate c:chosen)if(c.profile.group==null){hasPhysical=true;break;}
        if(hasPhysical)chosen.removeIf(c->c.profile.group!=null);
        chosen.sort(Comparator.comparingInt((Candidate c)->c.rank).thenComparingInt(c->c.latency).thenComparingInt(c->c.index));
        return new Plan(chosen,mobile,fallback);
    }
    static boolean cellular(ConnectivityManager cm,Network network){
        NetworkCapabilities caps=network==null?null:cm.getNetworkCapabilities(network);
        return caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }
    interface Probe {
        boolean verify(Network vpn,AtomicReference<HttpsURLConnection> current)throws Exception;
    }
    static Probe defaultProbe(){
        return (vpn,current)->https204(vpn,new URL("https://connectivitycheck.gstatic.com/generate_204"),null,current);
    }
    static boolean https204(Network vpn,URL url,SSLSocketFactory trusted,AtomicReference<HttpsURLConnection> current)throws Exception{
        if(!"https".equals(url.getProtocol()))return false;
        // Retrying only a health probe that never sent HTTP avoids turning
        // a transient TLS transport failure into a false unavailable server. Keep the
        // exact same TUN generation, close the first socket, and re-witness
        // a new tuple; never replay a provider request or weaken TLS trust.
        TestVpnProof proof=TestVpnService.requireProof(vpn);
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(8500);
        for(int attempt=0;attempt<2;attempt++){
            proof.requireCurrent();
            long remaining=java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(end-System.nanoTime());
            if(remaining<=0||!proof.matches(vpn))return false;
            HttpsURLConnection conn=proof.https(url);
            if(trusted!=null)conn.setSSLSocketFactory(trusted); // pinned local CI context only
            int timeout=(int)Math.min(5000,remaining);
            conn.setConnectTimeout(timeout);conn.setReadTimeout(timeout);conn.setUseCaches(false);conn.setInstanceFollowRedirects(false);
            current.set(conn);
            try{return !Thread.currentThread().isInterrupted()&&conn.getResponseCode()==204;}
            catch(TestProofHttps.BeforeRequestTlsTransport e){
                if(attempt!=0||Thread.currentThread().isInterrupted()||!proof.matches(vpn)
                    ||java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(end-System.nanoTime())<500)throw e;
            }finally{current.compareAndSet(conn,null);conn.disconnect();}
            TestDiagnostics.event("AUTO_PROBE_TLS_RETRY");
        }
        return false;
    }
    static final class Request {
        final String token=UUID.randomUUID().toString();
        final Plan plan;final Network physical;final Probe probe;
        Request(Plan plan,Network physical,Probe probe){this.plan=plan;this.physical=physical;this.probe=probe;}
    }
    static final class Report {
        final String token;final Network physical;final Set<Integer> tried;
        final boolean success,continueNext;
        Report(Request request,Set<Integer> tried,boolean success,boolean continueNext){
            this.token=request.token;this.physical=request.physical;
            this.tried=Collections.unmodifiableSet(new LinkedHashSet<>(tried));
            this.success=success;this.continueNext=continueNext;
        }
    }
    private static final AtomicReference<Request> pending=new AtomicReference<>();
    static String offer(Request request){return pending.compareAndSet(null,request)?request.token:null;}
    static Request take(String token){
        Request current=pending.get();
        return current!=null&&current.token.equals(token)&&pending.compareAndSet(current,null)?current:null;
    }
    static void discard(Request request){pending.compareAndSet(request,null);}
}
