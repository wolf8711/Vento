package org.vento.xraylab;

import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.InetAddresses;
import android.os.CancellationSignal;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import org.json.JSONObject;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Explicit direct TCP or IPv4 ICMP host check, never a tunnel/protocol latency measurement. */
final class TestPing {
    enum Method { TCP, ICMP }
    static final long FRESH_MS=15*60_000L;
    static final int TIME_BUDGET_MS=25_000, PER_ENDPOINT_MS=2500;
    private static final ExecutorService sockets=Executors.newFixedThreadPool(8,r->{
        Thread t=new Thread(r,"vento-tcp-check");t.setDaemon(true);return t;
    });
    static Network physical(ConnectivityManager cm){
        return TestVpnService.systemWaiting()||TestVpnService.lockdownConfirmed()?null:connectionPhysical(cm);
    }
    // The VPN owner may resolve/dial the selected upstream while Android locks
    // down all other traffic. This is NOT a direct diagnostic/fetch permission.
    static Network connectionPhysical(ConnectivityManager cm){
        if(cm==null||TestVpnService.hasTunnelingPolicy())return null;
        Network n=cm.getActiveNetwork();
        NetworkCapabilities caps=n==null?null:cm.getNetworkCapabilities(n);
        return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)?n:null;
    }
    static final class Endpoint {
        final String host;final int port;
        Endpoint(String host,int port){this.host=host;this.port=port;}
        @Override public boolean equals(Object other){return other instanceof Endpoint&&port==((Endpoint)other).port&&host.equals(((Endpoint)other).host);}
        @Override public int hashCode(){return Objects.hash(host,port);}
    }
    static Endpoint endpoint(TestProfiles.Row row){return endpoint(row,Method.TCP);}
    static Endpoint endpoint(TestProfiles.Row row,Method method){
        TestProfiles.Profile p=row.profile;
        if(!TestNetworkRows.connectable(row)||p.group!=null||p.dependencies.length()>0)return null;
        JSONObject s=p.outbound.optJSONObject("settings"),stream=p.outbound.optJSONObject("streamSettings");
        if(s==null)return null;
        if(method==Method.ICMP){
            String host=s.optString("address","");
            if(host.isEmpty())return null;
            // Host-only measurement: no port dependence or TCP fallback.
            // IPv4 is the only actually demonstrated echo family so far.
            if(InetAddresses.isNumericAddress(host)&&!(InetAddresses.parseNumericAddress(host) instanceof Inet4Address))return null;
            return new Endpoint(host.toLowerCase(Locale.ROOT),0);
        }
        if(stream==null||"hysteria".equals(p.outbound.optString("protocol")))return null;
        int port=s.optInt("port",0);String address=s.optString("address","");
        if(address.isEmpty()||port<1||port>65535)return null;
        return new Endpoint(address,port);
    }
    static final class Measurement {
        final int ms;final long at;
        // -1 means no TCP answer, not that the VPN server is unusable.
        Measurement(int ms){this.ms=ms;this.at=SystemClock.elapsedRealtime();}
        boolean fresh(){return SystemClock.elapsedRealtime()-at<FRESH_MS;}
    }
    static final class Batch {
        final Network network;
        final Method method;
        final Map<Endpoint,Measurement> values;
        final boolean cancelled,partial;
        final int eligible,unsupported;
        Batch(Network network,Map<Endpoint,Measurement> values,boolean cancelled,int eligible,int unsupported){
            this(network,values,cancelled,false,eligible,unsupported,Method.TCP);
        }
        Batch(Network network,Map<Endpoint,Measurement> values,boolean cancelled,boolean partial,int eligible,int unsupported){
            this(network,values,cancelled,partial,eligible,unsupported,Method.TCP);
        }
        Batch(Network network,Map<Endpoint,Measurement> values,boolean cancelled,boolean partial,int eligible,int unsupported,Method method){
            this.network=network;this.method=Objects.requireNonNull(method);this.values=Collections.unmodifiableMap(new LinkedHashMap<>(values));
            this.cancelled=cancelled;this.partial=partial;this.eligible=eligible;this.unsupported=unsupported;
        }
        Measurement lookup(TestProfiles.Row row){Measurement m=values.get(endpoint(row,method));return m!=null&&m.fresh()?m:null;}
    }
    // Process-only bounded cache. A new import/refresh receives a new encrypted
    // snapshot ID; no measurement data is written to disk or shared with providers.
    private static final LinkedHashMap<String,Batch> cache=new LinkedHashMap<>(16,0.75f,true);
    private static String key(String id,Method method){return id+'|'+method.name();}
    static synchronized Batch cached(String id){return cached(id,Method.TCP);}
    static synchronized Batch cached(String id,Method method){return id==null?null:cache.get(key(id,method));}
    static synchronized void remember(String id,Batch batch){
        if(id==null||batch==null||(batch.cancelled&&!batch.partial))return;
        cache.put(key(id,batch.method),batch);
        while(cache.size()>TestSubscriptions.MAX_GROUPS*Method.values().length)cache.remove(cache.keySet().iterator().next());
    }
    static synchronized void forget(String id){if(id!=null)for(Method method:Method.values())cache.remove(key(id,method));}
    static synchronized void forgetFailures(){
        cache.replaceAll((id,batch)->{
            Map<Endpoint,Measurement> fresh=new LinkedHashMap<>();
            for(Map.Entry<Endpoint,Measurement> e:batch.values.entrySet())
                if(e.getValue().ms>0&&e.getValue().fresh())fresh.put(e.getKey(),e.getValue());
            return new Batch(batch.network,fresh,false,false,batch.eligible,batch.unsupported,batch.method);
        });
    }
    static final class Check {
        final ConnectivityManager cm;
        final Network network;
        final TestPingSettings limits;
        final Method method;
        final AtomicBoolean cancelled=new AtomicBoolean(),retired=new AtomicBoolean(),explicit=new AtomicBoolean();
        final java.util.concurrent.atomic.AtomicInteger completed=new java.util.concurrent.atomic.AtomicInteger();
        final Set<Socket> open=Collections.newSetFromMap(new ConcurrentHashMap<Socket,Boolean>());
        final ConcurrentHashMap<String,Lookup> lookups=new ConcurrentHashMap<>();
        // Android 10+ offers a network-scoped, explicitly cancellable resolver.
        // Future.cancel alone does not stop Network.getAllByName.
        static final class Lookup {
            final CancellationSignal signal=new CancellationSignal();
            final CompletableFuture<InetAddress[]> result=new CompletableFuture<>();
            void cancel(){signal.cancel();result.cancel(false);}
        }
        interface Resolver {
            void query(Network network,String host,CancellationSignal signal,DnsResolver.Callback<List<InetAddress>> callback);
        }
        private final Resolver resolver;
        Check(ConnectivityManager cm,Network network){this(cm,network,TestPingSettings.DEFAULT);}
        Check(ConnectivityManager cm,Network network,TestPingSettings limits){
            this(cm,network,limits,Method.TCP);
        }
        Check(ConnectivityManager cm,Network network,TestPingSettings limits,Method method){
            this(cm,network,limits,method,(n,host,signal,callback)->DnsResolver.getInstance().query(n,host,
                DnsResolver.FLAG_NO_CACHE_LOOKUP|DnsResolver.FLAG_NO_CACHE_STORE,Runnable::run,signal,callback));
        }
        // Fixture seam; production always uses Android's network-bound resolver.
        Check(ConnectivityManager cm,Network network,Resolver resolver){this(cm,network,TestPingSettings.DEFAULT,resolver);}
        Check(ConnectivityManager cm,Network network,TestPingSettings limits,Resolver resolver){this(cm,network,limits,Method.TCP,resolver);}
        Check(ConnectivityManager cm,Network network,TestPingSettings limits,Method method,Resolver resolver){this.cm=cm;this.network=network;this.limits=Objects.requireNonNull(limits);this.method=Objects.requireNonNull(method);this.resolver=resolver;}
        void cancel(){retired.set(true);stop();}
        void cancelExplicit(){explicit.set(true);stop();}
        boolean explicitStillValid(){return explicit.get()&&!retired.get()&&network.equals(physical(cm));}
        private void stop(){
            cancelled.set(true);
            for(Socket s:open)try{s.close();}catch(Exception ignored){}
            for(Lookup task:lookups.values())task.cancel();
        }
        private boolean valid(){return !cancelled.get()&&network.equals(physical(cm));}
        private InetAddress[] resolve(String host,long deadline)throws Exception{
            if(!valid())throw new CancellationException();
            if(InetAddresses.isNumericAddress(host))return new InetAddress[]{InetAddresses.parseNumericAddress(host)};
            Lookup candidate=new Lookup();
            Lookup shared=lookups.putIfAbsent(host,candidate);
            if(shared==null){
                shared=candidate;
                // Published before query: cancellation can close even a lookup
                // racing its initial dispatch. Never retry through default DNS.
                if(!valid()){candidate.cancel();throw new CancellationException();}
                try{
                    resolver.query(network,host,candidate.signal,new DnsResolver.Callback<List<InetAddress>>(){
                            @Override public void onAnswer(List<InetAddress> answer,int rcode){
                                if(!valid()||candidate.signal.isCanceled()){candidate.cancel();return;}
                                if(rcode!=0||answer.isEmpty())candidate.result.completeExceptionally(new UnknownHostException());
                                else candidate.result.complete(answer.toArray(new InetAddress[0]));
                            }
                            @Override public void onError(DnsResolver.DnsException error){candidate.result.completeExceptionally(error);}
                        });
                }catch(RuntimeException e){candidate.result.completeExceptionally(e);}
            }
            if(!valid()){shared.cancel();throw new CancellationException();}
            long left=deadline-SystemClock.elapsedRealtime();
            if(left<=0){shared.cancel();throw new TimeoutException();}
            try {
                InetAddress[] addresses=shared.result.get(left,TimeUnit.MILLISECONDS);
                if(!valid())throw new CancellationException();
                return addresses;
            }catch(TimeoutException|InterruptedException e){shared.cancel();throw e;}
        }
        private Measurement measure(Endpoint ep,long deadline){
            if(!valid()||Thread.currentThread().isInterrupted()||SystemClock.elapsedRealtime()>=deadline)return null;
            long end=Math.min(deadline,SystemClock.elapsedRealtime()+limits.tcpMs);
            if(method==Method.ICMP)return measureICMP(ep,end);
            try{
                InetAddress[] addresses=resolve(ep.host,end).clone();
                // One failed family/address must not occupy the entire endpoint budget.
                // IPv4 is preferred; both families remain valid where available.
                java.util.Arrays.sort(addresses,java.util.Comparator.comparingInt(a->a instanceof Inet4Address?0:1));
                for(int index=0;index<Math.min(4,addresses.length);index++){
                    InetAddress addr=addresses[index];
                    long left=end-SystemClock.elapsedRealtime();
                    if(left<=0||!valid()||Thread.currentThread().isInterrupted())break;
                    Socket socket=new Socket(Proxy.NO_PROXY);
                    open.add(socket);
                    try(Socket ignored=socket){
                        if(!valid())return null;
                        network.bindSocket(socket);
                        long start=SystemClock.elapsedRealtime();
                        long remainingAddresses=Math.min(4,addresses.length)-index;
                        socket.connect(new InetSocketAddress(addr,ep.port),(int)Math.min(left,Math.max(250,left/remainingAddresses)));
                        if(!valid())return null;
                        return new Measurement((int)Math.max(1,SystemClock.elapsedRealtime()-start));
                    }catch(java.io.IOException e){/* try the next address within the shared deadline */}
                    finally{open.remove(socket);}
                }
            }catch(Exception e){/* keep diagnostics free of endpoint addresses */}
            return valid()&&!Thread.currentThread().isInterrupted()&&SystemClock.elapsedRealtime()<deadline?new Measurement(-1):null;
        }
        private Measurement measureICMP(Endpoint ep,long end){
            boolean attempted=false;
            try{
                ArrayList<InetAddress> v4=new ArrayList<>();
                for(InetAddress addr:resolve(ep.host,end))if(addr instanceof Inet4Address&&!v4.contains(addr))v4.add(addr);
                int count=Math.min(4,v4.size());
                for(int index=0;index<count;index++){
                    long left=end-SystemClock.elapsedRealtime();
                    if(left<100||!valid()||Thread.currentThread().isInterrupted())break;
                    int timeout=(int)Math.min(left,Math.max(100,left/(count-index)));
                    TestIcmpEcho.Result echo=TestIcmpEcho.measure(cm,network,v4.get(index),timeout,this::valid);
                    if(echo.status==TestIcmpEcho.Status.CANCELLED)return null;
                    if(echo.status==TestIcmpEcho.Status.REPLY)return valid()?new Measurement(echo.ms):null;
                    if(echo.status==TestIcmpEcho.Status.NO_REPLY)attempted=true;
                }
            }catch(Exception ignored){/* do not retain DNS/IP diagnostics */}
            // Unavailable native capability / no IPv4 address is not a failed
            // server. Only a genuine no-reply observation can be cached.
            return attempted&&valid()&&!Thread.currentThread().isInterrupted()?new Measurement(-1):null;
        }
        Batch run(List<TestProfiles.Row> rows,Batch previous){
            if(previous!=null&&previous.method!=method)previous=null;
            LinkedHashSet<Endpoint> pending=new LinkedHashSet<>();
            int unsupported=0;
            for(TestProfiles.Row row:rows){Endpoint ep=endpoint(row,method);if(ep==null)unsupported++;else pending.add(ep);}
            int eligible=pending.size();
            Map<Endpoint,Measurement> values=new LinkedHashMap<>();
            // A second explicit run prioritizes any endpoints that were not yet measured.
            if(previous!=null&&network.equals(previous.network)){
                for(Endpoint ep:pending){Measurement m=previous.values.get(ep);if(m!=null&&m.fresh())values.put(ep,m);}
                if(values.size()<eligible)pending.removeAll(values.keySet());
                else values.clear(); // all measured: remeasure them
            }
            Set<Future<Map.Entry<Endpoint,Measurement>>> submitted=new HashSet<>();
            Iterator<Endpoint> iterator=pending.iterator();
            ExecutorCompletionService<Map.Entry<Endpoint,Measurement>> completion=new ExecutorCompletionService<>(sockets);
            long deadline=SystemClock.elapsedRealtime()+limits.budgetMs;
            boolean invalid,partial;
            try{
                while(valid()&&SystemClock.elapsedRealtime()<deadline){
                    while(iterator.hasNext()&&submitted.size()<8){
                        Endpoint ep=iterator.next();
                        submitted.add(completion.submit(()->new AbstractMap.SimpleImmutableEntry<>(ep,measure(ep,deadline))));
                    }
                    if(submitted.isEmpty())break;
                    Future<Map.Entry<Endpoint,Measurement>> f=completion.poll(50,TimeUnit.MILLISECONDS);
                    if(f==null)continue;submitted.remove(f);
                    try{
                        Map.Entry<Endpoint,Measurement> value=f.get();
                        if(value.getValue()!=null){values.put(value.getKey(),value.getValue());completed.incrementAndGet();}
                    }catch(ExecutionException|CancellationException ignored){}
                }
            }catch(InterruptedException e){Thread.currentThread().interrupt();}
            finally{
                invalid=!valid()||Thread.currentThread().isInterrupted();
                partial=invalid&&explicitStillValid()&&!Thread.currentThread().isInterrupted();
                // Only already completed, exact observations may survive the
                // user's STOP. Invalidation by lifecycle/network never publishes.
                stop();
                for(Future<?> f:submitted)f.cancel(true);
            }
            if(invalid&&!partial)values.clear();
            if(partial&&previous!=null&&network.equals(previous.network))
                for(TestProfiles.Row row:rows){Endpoint ep=endpoint(row,method);Measurement old=previous.lookup(row);if(ep!=null&&old!=null)values.putIfAbsent(ep,old);}
            return new Batch(network,values,invalid,partial,eligible,unsupported,method);
        }
    }
}
