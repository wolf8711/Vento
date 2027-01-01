package org.vento.xraylab;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.system.Os;
import java.net.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import libXray.LibXray;
import org.json.*;

public final class TestVpnService extends VpnService {
    static final String START="org.vento.xraylab.START";
    static final String STOP="org.vento.xraylab.STOP";
    static final String AUTO="org.vento.xraylab.AUTO";
    static final String EXTRA_AUTO="autoToken";
    static volatile int autoSelected=-1;
    static volatile TestAuto.Report autoReport;
    static final String STATUS="org.vento.xraylab.STATUS";
    static final String LAN_STATUS="org.vento.xraylab.LAN_STATUS";
    static final String EXTRA_OUTBOUND="outbound", EXTRA_LABEL="label";
    static volatile long connectedAtElapsed=0;
    static volatile String connectedName="";
    static volatile String status="Отключено";
    static volatile boolean busy=false, active=false;
    private static final String CHANNEL="vento_xray_test";
    private static final AtomicReference<TestVpnService> owner=new AtomicReference<>();
    private static final AtomicReference<TestVpnService> live=new AtomicReference<>();
    private static final Object lifecycleLock=new Object();
    private static final AtomicBoolean controllerInstalled=new AtomicBoolean(false);
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final AtomicBoolean wanted=new AtomicBoolean(false);
    private final AtomicBoolean closed=new AtomicBoolean(false);
    private final AtomicBoolean protectionFailed=new AtomicBoolean(false);
    private volatile Network vpnNetwork;
    private volatile TestVpnProof proofGeneration;
    private volatile boolean lanEgressSafe;
    private TestAppRouting.Policy routingPolicy=TestAppRouting.Policy.all();
    private boolean fragmentRequested;
    private volatile boolean fragmentApplied;
    static boolean fragmentEnabled(Context context){
        return context.getSharedPreferences("network-options",Context.MODE_PRIVATE).getBoolean("tls-fragment",false);
    }
    static void setFragmentEnabled(Context context,boolean enabled){
        context.getSharedPreferences("network-options",Context.MODE_PRIVATE).edit().putBoolean("tls-fragment",enabled).apply();
    }
    static boolean fragmentActive(){
        TestVpnService service=owner.get();
        return service!=null&&active&&!busy&&service.fragmentApplied;
    }
    private final AtomicReference<TestLanShare> lanShare=new AtomicReference<>();
    private volatile boolean waitingForSystem;
    private final Object stateLock=new Object();
    private volatile Future<Boolean> autoProbeFuture;
    private volatile Future<?> manualHealthFuture;
    private final AtomicReference<javax.net.ssl.HttpsURLConnection> manualHealthConnection=new AtomicReference<>();
    private static final ExecutorService probes=Executors.newFixedThreadPool(2,r->{Thread t=new Thread(r,"vento-auto-https");t.setDaemon(true);return t;});
    private static final ExecutorService closers=Executors.newFixedThreadPool(2,r->{Thread t=new Thread(r,"vento-health-close");t.setDaemon(true);return t;});
    private String lastError="Не удалось подключиться";
    private volatile ParcelFileDescriptor tun;
    private volatile boolean startedCore=false;
    private TestNativeLease nativeLease; // only the serial worker owns this reservation
    private volatile boolean awaitProbeRelease;
    private boolean cleanupPoisoned;

    private static final java.util.concurrent.atomic.AtomicLong tileRevision=new java.util.concurrent.atomic.AtomicLong();
    static long tileRevision(){return tileRevision.get();}
    static boolean tileServiceLive(){return live.get()!=null;}
    private boolean trafficCurrent(long session,long revision){
        return live.get()==this&&owner.get()==this&&!closed.get()&&wanted.get()&&!protectionFailed.get()
            &&active&&!busy&&startedCore&&tun!=null&&session>0&&session==connectedAtElapsed&&revision==tileRevision();
    }
    static TestTraffic.Sample trafficSample(){
        TestVpnService s=owner.get();
        long session=connectedAtElapsed,revision=tileRevision();
        if(s==null||!s.trafficCurrent(session,revision))return null;
        try{
            String counts=LibXray.tunTrafficCounters();
            long elapsed=SystemClock.elapsedRealtime();
            return s.trafficCurrent(session,revision)?TestTraffic.parse(counts,session,revision,elapsed):null;
        }catch(RuntimeException|LinkageError unavailable){return null;}
    }
    // Explicit, current-connection recording in RAM. The main-looper sampler
    // has no Activity reference, no network requests and no file writes. Stop
    // on a missing/stale sample or generation change, never resume implicitly.
    private static final TestTraffic.History measuredHistory=new TestTraffic.History();
    private static final Handler historyHandler=new Handler(Looper.getMainLooper());
    private static final Runnable historyTick=new Runnable(){
        @Override public void run(){
            if(measuredHistory.recording()&&measuredHistory.observe(trafficSample()))
                historyHandler.postDelayed(this,1000);
        }
    };
    static boolean startTrafficHistory(){
        if(Looper.myLooper()!=Looper.getMainLooper()||!measuredHistory.start(trafficSample()))return false;
        historyHandler.removeCallbacks(historyTick);historyHandler.postDelayed(historyTick,1000);return true;
    }
    static void stopTrafficHistory(){
        if(Looper.myLooper()!=Looper.getMainLooper())return;
        historyHandler.removeCallbacks(historyTick);
        if(measuredHistory.recording())measuredHistory.observe(trafficSample());
        measuredHistory.finish();
    }
    static void clearTrafficHistory(){
        if(Looper.myLooper()!=Looper.getMainLooper())return;
        historyHandler.removeCallbacks(historyTick);measuredHistory.clear();
    }
    static boolean trafficHistoryRecording(){return measuredHistory.recording();}
    static java.util.List<TestTraffic.Interval> trafficHistory(){return measuredHistory.snapshot();}
    static TestTraffic.Interval trafficHistoryObserved(){return measuredHistory.observed();}
    // Runtime-only counters for the one generated local TUN. No API/listener,
    // route or provider edits; source-proof authority stays the canonical cfg.
    static JSONObject withTrafficCounters(JSONObject original)throws JSONException{
        JSONObject clone=new JSONObject(original.toString());
        JSONArray inbounds=clone.getJSONArray("inbounds");
        if(inbounds.length()!=1||!"tun-in".equals(inbounds.getJSONObject(0).optString("tag"))
            ||!"tun".equals(inbounds.getJSONObject(0).optString("protocol")))throw new JSONException("Invalid TUN for counters");
        if(!clone.has("stats"))clone.put("stats",new JSONObject());
        else clone.getJSONObject("stats");
        if(!clone.has("policy"))clone.put("policy",new JSONObject());
        JSONObject policy=clone.getJSONObject("policy");
        if(!policy.has("system"))policy.put("system",new JSONObject());
        policy.getJSONObject("system").put("statsInboundUplink",true).put("statsInboundDownlink",true);
        return clone;
    }

    // Called only by trusted same-process UI entry points (SystemUI tile or private widget Activity).
    // No action/extra is exposed to the exported Activity or any external caller.
    static boolean stopFromTile(long expectedRevision){
        TestVpnService s=live.get();
        if(s==null)return false;
        synchronized(s.stateLock){
            if(live.get()!=s||s.closed.get()||!active||busy||expectedRevision!=tileRevision())return false;
            s.cancel();
            return true;
        }
    }
    // LAN sharing is a process/session-scoped opt-in, never a persisted preference
    // or an exported Service start action. Do not start it from tile/widget/boot.
    private boolean lanVerified(ConnectivityManager cm,Network network,long session,long revision){
        TestVpnProof generation=proofGeneration;
        return live.get()==this&&owner.get()==this&&!closed.get()&&wanted.get()&&!protectionFailed.get()
            &&active&&!busy&&session>0&&session==connectedAtElapsed&&revision==tileRevision()
            &&lanEgressSafe&&status.endsWith("HTTPS доступен")&&network!=null&&network.equals(ownVpn(cm))
            &&generation!=null&&generation.matches(network);
    }
    static boolean lanAvailable(){
        TestVpnService s=live.get();
        if(s==null)return false;
        ConnectivityManager cm=s.getSystemService(ConnectivityManager.class);
        return s.lanVerified(cm,ownVpn(cm),connectedAtElapsed,tileRevision());
    }
    static TestLanShare.Info lanInfo(){
        TestVpnService s=live.get();TestLanShare share=s==null?null:s.lanShare.get();
        return share==null?null:share.info();
    }
    static boolean startLan(TestLanShare.Endpoint endpoint){
        TestVpnService s=live.get();
        if(s==null||endpoint==null)return false;
        synchronized(s.stateLock){
            if(s.lanShare.get()!=null)return false;
            ConnectivityManager cm=s.getSystemService(ConnectivityManager.class);
            Network network=ownVpn(cm);long session=connectedAtElapsed,revision=tileRevision();
            if(!s.lanVerified(cm,network,session,revision))return false;
            boolean found=false;
            for(TestLanShare.Endpoint e:TestLanShare.endpoints(s))
                if(e.sameIdentity(endpoint)){found=true;break;}
            if(!found)return false;
            final TestVpnProof route=s.proofGeneration;if(route==null||!route.matches(network))return false;
            TestLanShare.Lease lease=new TestLanShare.Lease(){
                public Network network(){return network;}
                public InetAddress[] resolve(String host)throws java.io.IOException{if(!current())throw new java.io.IOException("LAN lease changed");return route.resolve(host);}
                public Socket newSocket()throws java.io.IOException{if(!current())throw new java.io.IOException("LAN lease changed");return route.socket();}
                public boolean current(){return route.matches(network)&&s.proofGeneration==route&&s.lanVerified(cm,network,session,revision);}
                public boolean protectIngress(java.io.FileDescriptor fd){
                    if(!current())return false;
                    try(android.os.ParcelFileDescriptor duplicate=android.os.ParcelFileDescriptor.dup(fd)){
                        return s.protect(duplicate.getFd())&&current();
                    }catch(Exception e){return false;}
                }
                public boolean coreRunning(){
                    if(!current())return false;
                    Future<Boolean> query;
                    try{query=s.worker.submit(()->{
                        if(!current())return false;
                        try{return invoke("getXrayState",null).optBoolean("running");}catch(Exception e){return false;}
                    });}catch(RejectedExecutionException e){return false;}
                    // Local native state query only, not a DNS/HTTPS/network health probe.
                    try{return query.get(1500,TimeUnit.MILLISECONDS)&&current();}
                    catch(Exception e){return false;}finally{query.cancel(true);}
                }
            };
            try{
                TestLanShare share=TestLanShare.create(lease,endpoint,closedShare->{
                    if(s.lanShare.compareAndSet(closedShare,null)){
                        TestDiagnostics.event("LAN_SHARE_STOP");s.signalLan();
                    }
                });
                s.lanShare.set(share);
                share.start();
                if(share.info()==null)return false;
                TestDiagnostics.event("LAN_SHARE_START");s.signalLan();return true;
            }catch(Exception e){s.stopLanInternal();return false;}
        }
    }
    static void stopLan(){TestVpnService s=live.get();if(s!=null)s.stopLanInternal();}
    // Debug emulator instrumentation simulates a silent native stop while the
    // Java TUN/lifecycle flags remain, proving the independent local state monitor.
    static boolean stopCoreForLanFixture(){
        TestVpnService s=live.get();
        if(s==null||!BuildConfig.DEBUG||!("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE))
                ||s.lanShare.get()==null)return false;
        try{
            s.worker.execute(()->{
                try{invoke("stopXray",null);}catch(Exception ignored){}
            });
            return true;
        }catch(RejectedExecutionException e){return false;}
    }
    private void signalLan(){
        sendBroadcast(new Intent(LAN_STATUS).setPackage(getPackageName()));
        if(active)try{getSystemService(NotificationManager.class).notify(9,notification(status));}catch(RuntimeException ignored){}
    }
    private void stopLanInternal(){
        TestLanShare share=lanShare.getAndSet(null);
        if(share!=null){share.close();TestDiagnostics.event("LAN_SHARE_STOP");signalLan();}
    }
    private void tileChanged(){tileRevision.incrementAndGet();XrayQuickTile.signal(this);}
    @Override public void onCreate(){super.onCreate();synchronized(lifecycleLock){live.set(this);tileChanged();}}
    static boolean lockdownConfirmed(){
        TestVpnService s=live.get();
        if(s==null)return false;
        try{return s.isAlwaysOn()&&s.isLockdownEnabled();}catch(RuntimeException e){return false;}
    }
    // While the system starts an Always-on provider the public status flags can
    // lag. An idle service invoked by Android must not authorize direct UI
    // diagnostics/subscription requests until the state is known.
    static boolean systemWaiting(){
        TestVpnService s=live.get();
        return s!=null&&s.waitingForSystem;
    }
    static boolean protectedReady(ConnectivityManager manager){
        return lockdownConfirmed()&&active&&!busy&&connectedAtElapsed>0&&ownVpn(manager)!=null;
    }
    @Override public int onStartCommand(Intent intent,int flags,int startId) {
        if(intent==null||intent.getAction()==null||VpnService.SERVICE_INTERFACE.equals(intent.getAction())){
            // Android Always-on may start us without a selected profile. Keep the
            // system block if enabled, but never invent a profile or report ready.
            // The public always-on/lockdown flags can be false before establish.
            // Every foreground-service invocation must promote even while waiting.
            if(closed.get()){
                startForeground(9,notification("Отключено"));stopForeground(true);stopSelf();
            }else if(wanted.get()){
                startForeground(9,notification(status));
            }else{
                waitingForSystem=true;
                TestProbeAuthority.revoke();
                String value=lockdownConfirmed()?"Блокировка Android · выберите сервер":"VPN ожидает выбора сервера · блокировка не подтверждена";
                startForeground(9,notification(value));update(value,false,false);
            }
            return START_NOT_STICKY;
        }
        if(STOP.equals(intent.getAction())) { cancel(); return START_NOT_STICKY; }
        boolean automatic=AUTO.equals(intent.getAction());
        if(!START.equals(intent.getAction())&&!automatic) {stopSelf();return START_NOT_STICKY;}
        TestAuto.Request request=automatic?TestAuto.take(intent.getStringExtra(EXTRA_AUTO)):null;
        if(closed.get()||automatic&&request==null||!wanted.compareAndSet(false,true)){
            // In particular, do not stop an already running session on a repeated START.
            if(!wanted.get()&&!closed.get()){startForeground(9,notification("Подключение"));finishConnection("Нет запроса AUTO");}
            return START_NOT_STICKY;
        }
        awaitProbeRelease=TestProbeAuthority.revoke();
        waitingForSystem=false;
        // A single immutable preference for this start, including AUTO retries,
        // widget and quick-tile starts. A settings edit never restarts a VPN.
        fragmentRequested=fragmentEnabled(this);
        autoSelected=-1;autoReport=null;connectedAtElapsed=0;connectedName="";
        startForeground(9,notification("Подключение"));
        update(automatic?"AUTO: поиск…":"Подключение…",true,false);
        String raw=intent.getStringExtra(EXTRA_OUTBOUND),label=intent.getStringExtra(EXTRA_LABEL);
        // Freeze one explicit per-app policy for this connection and all AUTO
        // retries. An edit does not mutate an established Android VPN.
        try{routingPolicy=TestAppRouting.read(this);}
        catch(Exception invalid){worker.execute(()->finishConnection("Ошибка: настройки выбора приложений"));return START_NOT_STICKY;}
        worker.execute(()->{if(automatic)autoConnect(request);else connect(raw,label);});
        return START_NOT_STICKY;
    }
    private void update(String value,boolean working,boolean running) {
        synchronized(lifecycleLock){
            if(live.get()!=this)return; // late teardown cannot publish over a successor
            updateCurrent(value,working,running);
        }
    }
    // Caller holds lifecycleLock. For a destroyed service only a final stopped
    // notification is allowed, and only before a successor is created.
    private void updateCurrent(String value,boolean working,boolean running){
        if(working||!running||!value.endsWith("HTTPS доступен"))stopLanInternal();
        boolean transition=busy!=working||active!=running;
        status=value;busy=working;active=running;
        if(transition)tileChanged();else XrayQuickTile.signal(this);
        sendBroadcast(new Intent(STATUS).setPackage(getPackageName()));
        if((working||running)&&live.get()==this) ((NotificationManager)getSystemService(NOTIFICATION_SERVICE)).notify(9,notification(value));
    }
    private Notification notification(String value) {
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL,"Vento Xray TEST",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,TestActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,TestVpnService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Vento Xray TEST").setContentText(value+(lanShare.get()==null?"":" · LAN")).setOngoing(true).setContentIntent(open)
            .addAction(new Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel,"Отключить",stop).build()).build();
    }
    private static JSONObject invoke(String method,JSONObject payload) throws Exception {
        JSONObject req=new JSONObject().put("apiVersion",3).put("method",method);
        if(payload!=null)req.put("payload",payload);
        JSONObject result=new JSONObject(LibXray.invoke(req.toString()));
        if(!result.optBoolean("success"))throw new IllegalStateException(method+" failed");
        return result.optJSONObject("data");
    }
    private static void ensureController() {
        if(controllerInstalled.compareAndSet(false,true)) {
            try {
                LibXray.registerDialerController(socket -> {
                    TestVpnService service=owner.get();
                    return service!=null && service.protectOutbound((int)socket);
                });
            } catch(RuntimeException | Error e){controllerInstalled.set(false);throw e;}
        }
    }
    private boolean protectOutbound(int socket) {
        if(!wanted.get()||protectionFailed.get())return false;
        boolean protectedSocket;
        try{protectedSocket=protect(socket);}catch(RuntimeException e){protectedSocket=false;}
        if(!protectedSocket&&wanted.get()&&protectionFailed.compareAndSet(false,true)){
            TestDiagnostics.event("VPN_PROTECT_FAILED");
            try{worker.execute(this::holdAfterProtectionFailure);}catch(RejectedExecutionException ignored){}
        }
        return protectedSocket&&!protectionFailed.get();
    }
    // Xray owns a duplicate of the descriptor. Keep the Java TUN open if the
    // outbound socket cannot be protected; otherwise closing it would restore
    // physical routing. Only explicit stop/revoke releases this blocked tunnel.
    private boolean holdAfterProtectionFailure(){
        if(!protectionFailed.get()||!wanted.get()||closed.get()||tun==null)return false;
        stopLanInternal();cancelManualHealth();invalidateProof();
        // Preserve the lease and running flag if native stop cannot be proven.
        if(!stopNativeCore())TestDiagnostics.event("VPN_NATIVE_STOP_UNCONFIRMED");
        synchronized(stateLock){
            if(!wanted.get()||closed.get()||tun==null)return false;
            if(connectedAtElapsed<=0)connectedAtElapsed=SystemClock.elapsedRealtime();
            autoSelected=-1;update("Ошибка защиты сокета · TUN заблокирован",false,true);
            return true;
        }
    }
    // Package-private native fixture only; no exported entry point.
    static boolean invalidProtectForFixture(){TestVpnService s=owner.get();return s!=null&&!s.protectOutbound(-1);}
    static boolean hasTunnelingPolicy(){TestVpnService s=live.get();return busy||active||owner.get()!=null||TestNativeLease.heldInProcess()||(s!=null&&s.wanted.get());}
    static boolean matchesVpn(ConnectivityManager manager,Network network){
        if(manager==null||network==null||!network.equals(manager.getActiveNetwork()))return false;
        NetworkCapabilities caps=manager.getNetworkCapabilities(network);
        LinkProperties links=manager.getLinkProperties(network);
        if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||links==null)return false;
        boolean ipv4=false,ipv6=false,route4=false,route6=false;
        InetAddress local4,local6;
        try{local4=InetAddress.getByName("10.78.0.2");local6=InetAddress.getByName("fd78::2");}catch(UnknownHostException impossible){return false;}
        for(LinkAddress address:links.getLinkAddresses()){
            ipv4|=local4.equals(address.getAddress())&&address.getPrefixLength()==30;
            ipv6|=local6.equals(address.getAddress())&&address.getPrefixLength()==64;
        }
        for(RouteInfo route:links.getRoutes())if(route.isDefaultRoute()){
            route4|=route.getDestination().getAddress() instanceof Inet4Address;
            route6|=route.getDestination().getAddress() instanceof Inet6Address;
        }
        return ipv4&&ipv6&&route4&&route6;
    }
    static Network ownVpn(ConnectivityManager manager){
        TestVpnService s=owner.get();
        if(s==null||!s.wanted.get()||s.protectionFailed.get()||s.tun==null)return null;
        Network n=s.vpnNetwork;
        return matchesVpn(manager,n)?n:null;
    }
    static TestVpnProof requireProof(Network vpn)throws java.io.IOException{
        TestVpnService s=owner.get();
        TestVpnProof generation=s==null?null:s.proofGeneration;
        if(generation==null||!generation.matches(vpn))throw new java.io.IOException("Protected TUN proof unavailable");
        return generation;
    }
    static javax.net.ssl.HttpsURLConnection proofConnection(Network vpn,URL url)throws java.io.IOException{
        return requireProof(vpn).https(url);
    }
    private void invalidateProof(){
        TestVpnProof generation=proofGeneration;proofGeneration=null;
        if(generation!=null)generation.close();
    }
    private Network physicalNetwork() throws Exception {
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        Network net=manager.getActiveNetwork();
        NetworkCapabilities caps=net==null?null:manager.getNetworkCapabilities(net);
        if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IllegalStateException("Нет обычной сети. Отключите другой VPN.");
        return net;
    }
    private JSONObject resolvedConfig(String raw,Network physical) throws Exception {
        if(raw==null||raw.length()>500_000)throw new IllegalArgumentException("No profile");
        TestProfiles.Result checked=TestProfiles.parse(raw);
        if(checked.profiles.size()!=1)throw new IllegalArgumentException("Invalid profile");
        TestProfiles.Profile profile=checked.profiles.get(0);
        if(profile.group!=null){
            JSONObject group=new JSONObject(profile.group.toString());
            JSONArray members=group.getJSONArray("outbounds"),outbounds=new JSONArray();
            // Fail closed until the provider's balancer has a live member. The
            // default route and implicit fallback can never become direct.
            outbounds.put(new JSONObject().put("protocol","blackhole").put("tag","vento-group-block"));
            for(int i=0;i<members.length();i++){
                JSONObject member=members.getJSONObject(i);prepareHop(member,true,physical);outbounds.put(member);
            }
            JSONObject routing=group.getJSONObject("routing"),balance=routing.getJSONArray("balancers").getJSONObject(0);
            // Xray random/roundRobin requires an observatory if fallbackTag is set.
            // Without one the first (blackhole) outbound remains the fail-closed default.
            if(group.has("observatory")&&balance.optString("fallbackTag").isEmpty())balance.put("fallbackTag","vento-group-block");
            JSONObject inbound=new JSONObject().put("protocol","tun").put("tag","tun-in").put("settings",new JSONObject().put("name","vento-test").put("mtu",1500));
            JSONObject cfg=new JSONObject().put("log",new JSONObject().put("loglevel","none")).put("inbounds",new JSONArray().put(inbound)).put("outbounds",outbounds).put("routing",routing);
            if(group.has("observatory"))cfg.put("observatory",group.getJSONObject("observatory"));
            return cfg;
        }
        JSONArray outbounds=new JSONArray().put(new JSONObject(profile.outbound.toString()));
        for(int i=0;i<profile.dependencies.length();i++)outbounds.put(new JSONObject(profile.dependencies.getJSONObject(i).toString()));
        // Resolve only the physically dialed proxy. Other endpoints remain exactly
        // as supplied and are carried through the declared preceding proxy.
        int physicalIndex=outbounds.length()-1;
        if("freedom".equals(outbounds.getJSONObject(physicalIndex).optString("protocol")))physicalIndex--;
        if(physicalIndex<0)throw new IllegalArgumentException("Invalid route");
        for(int i=0;i<outbounds.length();i++){
            JSONObject hop=outbounds.getJSONObject(i);
            if(!"freedom".equals(hop.optString("protocol")))prepareHop(hop,i==physicalIndex,physical);
        }
        JSONObject inbound=new JSONObject().put("protocol","tun").put("tag","tun-in").put("settings",
            new JSONObject().put("name","vento-test").put("mtu",1500));
        return new JSONObject().put("log",new JSONObject().put("loglevel","none"))
            .put("inbounds",new JSONArray().put(inbound)).put("outbounds",outbounds);
    }
    private void prepareHop(JSONObject outbound,boolean physicalDial,Network physical)throws Exception {
        JSONObject settings=outbound.getJSONObject("settings"),stream=outbound.getJSONObject("streamSettings");
        String hostname=settings.getString("address");
        if(physicalDial){
            InetAddress[] addresses=physical.getAllByName(hostname);
            if(addresses.length==0)throw new UnknownHostException();
            InetAddress chosen=addresses[0];
            for(InetAddress addr:addresses)if(addr instanceof Inet4Address){chosen=addr;break;}
            settings.put("address",chosen.getHostAddress());
        }
        if("ws".equals(stream.optString("network"))) {
            JSONObject ws=stream.optJSONObject("wsSettings");
            if(ws!=null&&ws.optString("host").isEmpty()&&(!ws.has("headers")||ws.optJSONObject("headers")==null||!ws.optJSONObject("headers").has("Host")))ws.put("host",hostname);
        }
        if("httpupgrade".equals(stream.optString("network"))) {
            JSONObject http=stream.optJSONObject("httpupgradeSettings");
            if(http!=null&&http.optString("host").isEmpty()){
                JSONObject tls=stream.optJSONObject("tlsSettings");
                http.put("host",tls==null?hostname:tls.optString("serverName",hostname));
            }
        }
        if("xhttp".equals(stream.optString("network"))) {
            JSONObject x=stream.optJSONObject("xhttpSettings");
            if(x!=null&&x.optString("host").isEmpty())x.put("host",hostname);
        }
    }
    private static boolean lanConfigSafe(JSONObject cfg){
        // Do not assume every verified TUN is an all-proxy egress. Restrict
        // sharing to a single audited proxy outbound: no route exemptions,
        // provider balancers, chain/dialer dependencies, direct/freedom path.
        try{
            JSONArray outbounds=cfg.getJSONArray("outbounds");
            if(cfg.has("routing")||outbounds.length()!=1)return false;
            JSONObject out=outbounds.getJSONObject(0),stream=out.getJSONObject("streamSettings");
            String protocol=out.getString("protocol");
            if(!java.util.Arrays.asList("vless","vmess","trojan","shadowsocks","hysteria").contains(protocol))return false;
            JSONObject sockopt=stream.optJSONObject("sockopt");
            return !out.has("proxySettings")&&!out.has("sendThrough")
                &&(sockopt==null||!sockopt.has("dialerProxy")&&!sockopt.has("mark"));
        }catch(Exception e){return false;}
    }
    // Only the canonical audited single proxy or generated all-member group.
    // Unknown route/chain or a physical freedom path cannot prove proxy
    // egress for app payload; ordinary manual TUN remains available.
    private static boolean proofConfigSafe(JSONObject cfg){
        if(lanConfigSafe(cfg))return true;
        try{
            JSONArray direct=cfg.getJSONArray("outbounds");
            if(!cfg.has("routing")&&direct.length()==1&&TestProfiles.simpleProxy(direct.getJSONObject(0).optString("protocol"))){
                // Validate the canonical single proxy again after physical endpoint resolution.
                // LAN sharing stays separately gated until its own tests are complete.
                TestProfiles.Result parsed=TestProfiles.parse(direct.getJSONObject(0).toString());
                return parsed.profiles.size()==1&&parsed.rows.size()==1&&parsed.profiles.get(0).dependencies.length()==0&&parsed.profiles.get(0).group==null;
            }
            JSONArray out=cfg.getJSONArray("outbounds");JSONObject routing=cfg.getJSONObject("routing");
            if(out.length()<2||out.length()>33||!"blackhole".equals(out.getJSONObject(0).optString("protocol"))
                ||!"vento-group-block".equals(out.getJSONObject(0).optString("tag")))return false;
            java.util.HashSet<String> tags=new java.util.HashSet<>();
            for(int i=1;i<out.length();i++){
                JSONObject member=out.getJSONObject(i);
                if(!lanConfigSafe(new JSONObject().put("outbounds",new JSONArray().put(member)))||
                    !member.optString("tag").matches("vg[0-9]{4}")||!tags.add(member.optString("tag")))return false;
            }
            JSONArray rules=routing.getJSONArray("rules"),groups=routing.getJSONArray("balancers");
            if(routing.length()!=2||rules.length()!=1||groups.length()!=1)return false;
            JSONObject rule=rules.getJSONObject(0),group=groups.getJSONObject(0);
            if(rule.length()!=3||!"field".equals(rule.optString("type"))||!"tcp,udp".equals(rule.optString("network"))
                ||!"vento-group".equals(rule.optString("balancerTag"))||!"vento-group".equals(group.optString("tag")))return false;
            JSONArray selectors=group.getJSONArray("selector");
            java.util.HashSet<String> selected=new java.util.HashSet<>();
            for(int i=0;i<selectors.length();i++)if(!selected.add(selectors.getString(i)))return false;
            String fallback=group.optString("fallbackTag","");
            return tags.equals(selected)&&(fallback.isEmpty()||tags.contains(fallback)||"vento-group-block".equals(fallback))
                &&(group.length()==3||group.length()==4&&group.has("fallbackTag"));
        }catch(Exception e){return false;}
    }
    private static boolean onlyFragmentKeys(JSONObject object,String... allowed){
        if(object==null)return false;
        java.util.HashSet<String> keys=new java.util.HashSet<>(java.util.Arrays.asList(allowed));
        for(java.util.Iterator<String> it=object.keys();it.hasNext();)if(!keys.contains(it.next()))return false;
        return true;
    }
    // Runtime-only, additive TLS record preference. Never mutate the canonical
    // resolved config or the provider's stored row. Transport and fingerprint
    // support are explicit: new combinations require independent wire tests.
    static JSONObject withFragmentPreference(JSONObject canonical,boolean enabled)throws Exception{
        if(!enabled||!onlyFragmentKeys(canonical,"log","inbounds","outbounds"))return canonical;
        JSONArray outbounds=canonical.optJSONArray("outbounds");
        if(outbounds==null||outbounds.length()!=1)return canonical;
        JSONObject outbound=outbounds.optJSONObject(0);
        if(!onlyFragmentKeys(outbound,"protocol","tag","settings","streamSettings"))return canonical;
        JSONObject settings=outbound.optJSONObject("settings"),stream=outbound.optJSONObject("streamSettings");
        String protocol=outbound.optString("protocol");
        if(settings==null||stream==null)return canonical;
        String network=stream.optString("network"),security=stream.optString("security");
        boolean reality="reality".equals(security);
        if(!reality&&!"tls".equals(security))return canonical;
        if(reality&&(!"vless".equals(protocol)||!"tcp".equals(network)))return canonical;
        switch(network){
        case "tcp":
            if(!onlyFragmentKeys(stream,"network","security",reality?"realitySettings":"tlsSettings"))return canonical;
            break;
        case "ws":
        case "httpupgrade":
            if(!java.util.Arrays.asList("vless","vmess","trojan").contains(protocol)||!onlyFragmentKeys(stream,"network","security","tlsSettings",network+"Settings")||
                !onlyFragmentKeys(stream.optJSONObject(network+"Settings"),"host","path"))return canonical;
            break;
        case "xhttp":
            // Only the explicit, locally verified TCP modes; auto/extra and
            // split download configurations are not a single proof scope.
            JSONObject xhttp=stream.optJSONObject("xhttpSettings");
            if(!"vless".equals(protocol)||!onlyFragmentKeys(stream,"network","security","tlsSettings","xhttpSettings")||
                !onlyFragmentKeys(xhttp,"host","path","mode")||
                !java.util.Arrays.asList("stream-one","stream-up","packet-up").contains(xhttp.optString("mode")))return canonical;
            break;
        case "grpc":
            if(!java.util.Arrays.asList("vless","vmess","trojan").contains(protocol)||!onlyFragmentKeys(stream,"network","security","tlsSettings","grpcSettings")||
                !onlyFragmentKeys(stream.optJSONObject("grpcSettings"),"serviceName","multiMode")||
                stream.optJSONObject("grpcSettings").optBoolean("multiMode",false))return canonical;
            break;
        default:return canonical;
        }
        boolean supported;
        switch(protocol){
        case "vless":supported=onlyFragmentKeys(settings,"address","port","id","encryption","flow","level","email")&&
            "none".equals(settings.optString("encryption","none"))&&
            (settings.optString("flow").isEmpty()||("tcp".equals(network)&&"xtls-rprx-vision".equals(settings.optString("flow"))));break;
        case "vmess":supported=onlyFragmentKeys(settings,"address","port","id","security","alterId","level","email");break;
        case "trojan":supported=onlyFragmentKeys(settings,"address","port","password","level","email");break;
        case "http":supported=onlyFragmentKeys(settings,"address","port","user","pass","level","email");break;
        default:supported=false;
        }
        if(!supported)return canonical;
        if(reality){
            JSONObject r=stream.optJSONObject("realitySettings");
            // Single audited TCP REALITY peer, Chrome only. No replacement
            // of key, SNI, short ID, custom spider path, or provider config.
            if(!onlyFragmentKeys(r,"serverName","fingerprint","password","shortId")||
                !"chrome".equals(r.optString("fingerprint"))||r.optString("serverName").isEmpty()||
                r.optString("password").isEmpty()||!r.optString("shortId").matches("(?i)[0-9a-f]{16}"))return canonical;
            return fragmentClone(canonical);
        }
        JSONObject tls=stream.optJSONObject("tlsSettings");
        if(!onlyFragmentKeys(tls,"serverName","fingerprint","alpn","allowInsecure",
            "pinnedPeerCertSha256","verifyPeerCertByName","minVersion","maxVersion")||
            (!tls.optString("fingerprint").isEmpty()&&!(java.util.Arrays.asList("vless","vmess","trojan").contains(protocol)&&"chrome".equals(tls.optString("fingerprint"))))||
            !java.util.Arrays.asList("false","0").contains(tls.optString("allowInsecure","false")))return canonical;
        if(tls.has("alpn")){
            JSONArray alpns=tls.optJSONArray("alpn");
            if(alpns==null||alpns.length()==0)return canonical;
            for(int i=0;i<alpns.length();i++)
                if(!java.util.Arrays.asList("h2","http/1.1").contains(alpns.optString(i)))return canonical;
        }
        if("xhttp".equals(network)){
            JSONArray alpns=tls.optJSONArray("alpn");
            if(alpns==null||alpns.length()!=1)return canonical;
        }
        if("xtls-rprx-vision".equals(settings.optString("flow"))&&
            (tls.has("alpn")||tls.has("minVersion")||tls.has("maxVersion")))return canonical;
        return fragmentClone(canonical);
    }
    private static JSONObject fragmentClone(JSONObject canonical)throws Exception{
        JSONObject runtime=new JSONObject(canonical.toString());
        runtime.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings")
            .put("finalmask",new JSONObject().put("tcp",new JSONArray().put(new JSONObject()
                .put("type","fragment").put("settings",new JSONObject().put("packets","tlshello").put("length","64").put("delay","0").put("maxSplit","2")))));
        return runtime;
    }
    private static final class AttemptResult {
        final Network vpn;
        AttemptResult(Network vpn){this.vpn=vpn;}
    }
    private AttemptResult attempt(String raw,Network required,long deadline) {
        lanEgressSafe=false;fragmentApplied=false;invalidateProof();
        long started=TestDiagnostics.now(),step=started;
        String phase="APP_ROUTING",result="Ошибка: выбранные приложения недоступны";
        TestDiagnostics.event("VPN_START");
        try {
            if(!wanted.get()||SystemClock.elapsedRealtime()>=deadline)return null;
            final TestAppRouting.Resolved selection=routingPolicy.resolve(this);
            phase="NETWORK";result="Ошибка: обычная сеть недоступна";
            Network physical=physicalNetwork();
            if(required!=null&&!required.equals(physical))throw new IllegalStateException("Physical network changed");
            ConnectivityManager cm=getSystemService(ConnectivityManager.class);
            NetworkCapabilities caps=cm.getNetworkCapabilities(physical);
            String transport=caps==null?"UNKNOWN":caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"CELLULAR":caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"WIFI":caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)?"ETHERNET":"OTHER";
            TestDiagnostics.elapsed("VPN_NETWORK_OK type="+transport,step);
            phase="PERMISSION";step=TestDiagnostics.now();
            result="Ошибка: разрешение VPN";
            if(VpnService.prepare(this)!=null)throw new IllegalStateException("VPN permission missing");
            TestDiagnostics.elapsed("VPN_PERMISSION_OK",step);phase="RESOLVE";step=TestDiagnostics.now();
            result="Ошибка: ядро занято или завершение не подтверждено";
            if(!acquireNative())throw new IllegalStateException("Native ownership unavailable");
            ensureController();
            result="Ошибка: разрешение адреса или параметры сервера";
            JSONObject cfg=resolvedConfig(raw,physical);
            lanEgressSafe=selection.includesOwn&&lanConfigSafe(cfg);
            final boolean proofSafe=proofConfigSafe(cfg);
            // The original canonical config remains the authority for source
            // witness admission. The clone changes only an audited TLS option.
            JSONObject runtime=proofSafe?withFragmentPreference(cfg,fragmentRequested):cfg;
            final boolean useFragment=runtime!=cfg;
            runtime=withTrafficCounters(runtime);
            TestDiagnostics.event("VPN_TLS_FRAGMENT requested="+(fragmentRequested?1:0)+" applied="+(useFragment?1:0));
            JSONObject out=cfg.getJSONArray("outbounds").getJSONObject(0);
            if(cfg.has("routing"))TestDiagnostics.elapsed("VPN_CONFIG_OK protocol=group transport=BALANCER security=MEMBERS nodes="+(cfg.getJSONArray("outbounds").length()-1),step);
            else {
                JSONObject stream=out.getJSONObject("streamSettings");
                TestDiagnostics.elapsed("VPN_CONFIG_OK protocol="+out.getString("protocol")+" transport="+stream.getString("network")+" security="+stream.getString("security")+" hops="+cfg.getJSONArray("outbounds").length(),step);
            }
            phase="VALIDATE";step=TestDiagnostics.now();
            JSONObject payload=new JSONObject().put("xrayJson",runtime.toString());
            result="Ошибка: ядро отклонило конфигурацию";
            invoke("testXray",payload);
            TestDiagnostics.elapsed("VPN_VALIDATE_OK",step);phase="TUN";step=TestDiagnostics.now();
            if(!wanted.get()||SystemClock.elapsedRealtime()>=deadline)return null;
            // Do not call allowBypass; protect only native outbound sockets.
            result="Ошибка: настройка TUN";
            Builder builder=new Builder().setSession("Vento Xray TEST")
                .addAddress("10.78.0.2",30).addAddress("fd78::2",64)
                .addRoute("0.0.0.0",0).addRoute("::",0)
                .addDnsServer("1.1.1.1").addDnsServer("2606:4700:4700::1111")
                .setUnderlyingNetworks(new Network[]{physical})
                .setMtu(1500).setBlocking(false);
            selection.apply(this,builder);
            ParcelFileDescriptor descriptor=builder.establish();
            if(descriptor==null)throw new IllegalStateException("No VPN descriptor");
            tun=descriptor;
            // Do not start the native worker if a selected package changed
            // UID during Builder setup. Never widen a rejected selection.
            selection.requireUnchanged(this);
            TestDiagnostics.event("VPN_APP_ROUTING mode="+routingPolicy.mode.name()+" count="+selection.count()+" own="+(selection.includesOwn?1:0));
            if(!wanted.get()||protectionFailed.get()||SystemClock.elapsedRealtime()>=deadline)return null;
            int fd=descriptor.getFd();
            Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
            LibXray.setAndroidTunFd(fd);
            if(!Integer.toString(fd).equals(LibXray.getAndroidTunFd()))throw new IllegalStateException("TUN fd");
            TestDiagnostics.elapsed("VPN_TUN_OK",step);phase="CORE";step=TestDiagnostics.now();
            // Register a generation-local exact flow witness before native start.
            // Unknown proxy policy keeps TUN manual but disables protected app payload.
            if(proofSafe&&selection.includesOwn){
                final TestVpnProof generation=new TestVpnProof(()->owner.get()==this&&wanted.get()&&!closed.get()&&!protectionFailed.get()&&tun!=null&&startedCore&&ownVpn(cm)!=null);
                proofGeneration=generation;
                LibXray.setTunFlowAdmission((proto,src,sp,dst,dp)->generation.observe(proto,src,sp,dst,dp));
                TestDiagnostics.event("VPN_NATIVE_FLOW_WITNESS_ARMED");
            }else{
                LibXray.setTunFlowAdmission(null);TestDiagnostics.event("VPN_PROTECTED_PROOF_POLICY_UNAVAILABLE");
            }
            // Attempted starts must be cleaned even if the native method fails halfway.
            result="Ошибка: запуск Xray";
            startedCore=true;
            invoke("runXray",payload);
            if(protectionFailed.get())return null;
            if(!invoke("getXrayState",null).optBoolean("running"))throw new IllegalStateException("Core stopped");
            TestDiagnostics.elapsed("VPN_CORE_OK",step);phase="ROUTE";step=TestDiagnostics.now();
            if(!wanted.get()||SystemClock.elapsedRealtime()>=deadline)return null;
            result="Ошибка: маршрут VPN не готов";
            Network vpn=null;
            if(selection.includesOwn)vpn=awaitVpnReady(deadline);
            else awaitScopedCoreReady(physical,deadline);
            if(!wanted.get()||protectionFailed.get()||SystemClock.elapsedRealtime()>=deadline)return null;
            selection.requireUnchanged(this);
            vpnNetwork=vpn;fragmentApplied=useFragment;
            TestVpnProof generation=proofGeneration;if(generation!=null)generation.activate(vpn);
            TestDiagnostics.elapsed(selection.includesOwn?"VPN_ROUTE_OK":"VPN_SCOPED_CORE_READY_NOT_HTTPS",step);
            TestDiagnostics.elapsed("VPN_READY",started);
            return new AttemptResult(vpn);
        } catch(Throwable e) {
            // Never disclose a profile, token, endpoint or native config in UI/logs.
            String category=e instanceof UnknownHostException?"DNS":e instanceof SecurityException?"PERMISSION":e instanceof java.io.IOException?"IO":"CONFIG_OR_CORE";
            TestDiagnostics.elapsed("VPN_FAILED phase="+phase+" category="+category,started);
            if(!wanted.get())result="Отключено";
        }
        lastError=result;
        return null;
    }
    // If the user excluded Vento itself, Android does not expose an own VPN
    // route to this UID. Never manufacture one or run protected probes directly.
    // The fd/core plus stable *physical* own route are startup evidence only;
    // selected apps' connectivity is not claimed.
    private void awaitScopedCoreReady(Network physical,long budgetDeadline)throws Exception{
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        long deadline=Math.min(budgetDeadline,SystemClock.elapsedRealtime()+10000),stable=0;
        while(wanted.get()&&!protectionFailed.get()&&tun!=null&&startedCore&&SystemClock.elapsedRealtime()<deadline){
            Network current=manager.getActiveNetwork();
            NetworkCapabilities caps=current==null?null:manager.getNetworkCapabilities(current);
            long now=SystemClock.elapsedRealtime();
            if(physical.equals(current)&&caps!=null&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){
                if(stable==0)stable=now;
                if(now-stable>=750){
                    if(!invoke("getXrayState",null).optBoolean("running"))throw new IllegalStateException("Core stopped");
                    return;
                }
            }else stable=0;
            SystemClock.sleep(50);
        }
        throw new IllegalStateException("Scoped core not ready");
    }
    private Network awaitVpnReady(long budgetDeadline) throws Exception {
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        long deadline=Math.min(budgetDeadline,SystemClock.elapsedRealtime()+10000);
        Network candidate=null;long stableSince=0;
        while(wanted.get()&&!protectionFailed.get()&&SystemClock.elapsedRealtime()<deadline){
            Network net=manager.getActiveNetwork();
            long now=SystemClock.elapsedRealtime();
            if(matchesVpn(manager,net)){
                if(!net.equals(candidate)){candidate=net;stableSince=now;}
                // Android may report the VPN Network before routing every fresh
                // unbound socket through it. This is a conservative readiness
                // interval, not a Kill Switch or a guarantee against OS leaks.
                if(now-stableSince>=750&&matchesVpn(manager,net))return net;
            }else{candidate=null;stableSince=0;}
            SystemClock.sleep(50);
        }
        throw new IllegalStateException("VPN route not ready");
    }
    private boolean publishConnected(String message,int selected,String label){
        synchronized(stateLock){
            if(!wanted.get()||closed.get()||protectionFailed.get())return false;
            String clean=label==null?"":label.replaceAll("[\\p{Cntrl}]"," ").trim();
            connectedName=clean.contains("://")?"":clean.substring(0,Math.min(clean.length(),120));
            connectedAtElapsed=SystemClock.elapsedRealtime();
            autoSelected=selected;update(message,false,true);return true;
        }
    }
    private void connect(String raw,String label){
        boolean keep=false;
        try{
            AttemptResult result=attempt(raw,null,Long.MAX_VALUE);
            keep=result!=null&&publishConnected(result.vpn!=null?"TUN запущен · интернет не проверен":"TUN для выбранных приложений · интернет не проверен",-1,label);
            if(keep&&result.vpn!=null)checkManualHealth(result.vpn);
            else if(!keep)keep=holdAfterProtectionFailure();
        }finally{if(!keep)finishConnection(wanted.get()?lastError:"Отключено");}
    }
    private void checkManualHealth(Network vpn){
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        if(!wanted.get()||!vpn.equals(ownVpn(manager)))return;
        final long session=connectedAtElapsed;
        if(proofGeneration==null){update("TUN запущен · защищённая HTTPS-проверка недоступна для конфигурации",false,true);return;}
        manualHealthFuture=probes.submit(()->{
            if(!wanted.get()||!vpn.equals(ownVpn(manager)))return;
            boolean ok=false;
            try{ok=TestAuto.defaultProbe().verify(vpn,manualHealthConnection);}catch(Exception ignored){}
            ConnectivityManager cm=getSystemService(ConnectivityManager.class);
            synchronized(stateLock){
                // Verification belongs to the exact established own VPN, never
                // accepts a different network or stops the manual TUN on failure.
                if(!wanted.get()||closed.get()||protectionFailed.get()||!active||session!=connectedAtElapsed||!vpn.equals(ownVpn(cm)))return;
                TestDiagnostics.event(ok?"VPN_BACKGROUND_HTTPS_OK":"VPN_BACKGROUND_HTTPS_FAILED");
                update(ok?"TUN запущен · HTTPS доступен":"TUN запущен · интернет недоступен / не проверен",false,true);
            }
        });
    }
    private void cancelManualHealth(){
        Future<?> f=manualHealthFuture;manualHealthFuture=null;
        if(f!=null)f.cancel(true);
        javax.net.ssl.HttpsURLConnection c=manualHealthConnection.getAndSet(null);
        if(c!=null)try{closers.execute(c::disconnect);}catch(RejectedExecutionException ignored){}
    }
    private boolean restorePhysical(Network expected,long deadline){
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        long limit=Math.min(deadline,SystemClock.elapsedRealtime()+3000);
        while(wanted.get()&&SystemClock.elapsedRealtime()<limit){
            Network current=manager.getActiveNetwork();
            NetworkCapabilities caps=current==null?null:manager.getNetworkCapabilities(current);
            if(caps!=null&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                return expected.equals(current);
            SystemClock.sleep(100);
        }
        return false;
    }
    private boolean physicalStillValid(TestAuto.Request request){
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps=cm.getNetworkCapabilities(request.physical);
        return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            &&TestAuto.cellular(cm,request.physical)==request.plan.mobile;
    }
    private boolean verifyAuto(TestAuto.Request request,Network vpn,long deadline){
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        NetworkCapabilities caps=cm.getNetworkCapabilities(vpn);
        if(caps==null||!vpn.equals(ownVpn(cm))||!wanted.get())return false;
        long remaining=Math.min(9000,deadline-SystemClock.elapsedRealtime());
        if(remaining<=0)return false;
        AtomicReference<javax.net.ssl.HttpsURLConnection> conn=new AtomicReference<>();
        Future<Boolean> future=probes.submit(()->request.probe.verify(vpn,conn));
        autoProbeFuture=future;
        if(!wanted.get())future.cancel(true);
        long start=TestDiagnostics.now();TestDiagnostics.event("AUTO_PROBE_START");
        try{
            boolean verified=future.get(remaining,TimeUnit.MILLISECONDS);
            boolean ok=false;
            if(!verified)TestDiagnostics.event("AUTO_PROBE_REASON response_not_verified");
            else if(!wanted.get())TestDiagnostics.event("AUTO_PROBE_REASON cancelled");
            else if(!vpn.equals(ownVpn(cm)))TestDiagnostics.event("AUTO_PROBE_REASON vpn_changed");
            else if(!physicalStillValid(request))TestDiagnostics.event("AUTO_PROBE_REASON physical_changed");
            else ok=true;
            TestDiagnostics.elapsed(ok?"AUTO_PROBE_OK":"AUTO_PROBE_FAILED",start);return ok;
        }catch(Exception e){
            TestDiagnostics.event("AUTO_PROBE_REASON "+TestProofHttps.failureKind(e));
            TestDiagnostics.elapsed("AUTO_PROBE_FAILED",start);return false;
        }
        finally{
            autoProbeFuture=null;future.cancel(true);
            javax.net.ssl.HttpsURLConnection connection=conn.getAndSet(null);if(connection!=null)connection.disconnect();
        }
    }
    private void autoConnect(TestAuto.Request request){
        long start=TestDiagnostics.now(),deadline=start+TestAuto.BUDGET_MS;
        boolean keep=false,cleanupFailed=false;int attempts=0;java.util.Set<Integer> tried=new java.util.LinkedHashSet<>();String outcome="AUTO: рабочий сервер не найден";
        try{
            // AUTO relies on a verified own-app TUN path. Never try to satisfy
            // it with a physical request when the app is explicitly excluded.
            if(!routingPolicy.resolve(this).includesOwn){outcome="AUTO недоступен: Vento исключён из VPN";return;}
            TestDiagnostics.event("AUTO_START eligible="+request.plan.candidates.size()+" mobile="+(request.plan.mobile?1:0)+" fallback="+(request.plan.ordinaryFallback?1:0));
            for(TestAuto.Candidate candidate:request.plan.candidates){
                if(!wanted.get()||SystemClock.elapsedRealtime()>=deadline||attempts>=TestAuto.MAX_ATTEMPTS)break;
                if(!physicalStillValid(request)||!restorePhysical(request.physical,deadline)){outcome="AUTO остановлен: сеть изменилась";break;}
                attempts++;tried.add(candidate.index);update(request.plan.label()+" · AUTO "+attempts+"/"+request.plan.candidates.size(),true,false);
                TestDiagnostics.event("AUTO_ATTEMPT number="+attempts);
                AttemptResult attempt=attempt(candidate.profile.serialized().toString(),request.physical,deadline);
                Network vpn=attempt==null?null:attempt.vpn;
                if(vpn!=null&&verifyAuto(request,vpn,deadline)){
                    autoReport=new TestAuto.Report(request,tried,true,false);
                    if(publishConnected("AUTO · HTTPS доступен",candidate.index,candidate.profile.name)){
                        keep=true;TestDiagnostics.elapsed("AUTO_ACCEPT attempts="+attempts+" index="+candidate.index,start);return;
                    }
                }
                if(protectionFailed.get()){keep=holdAfterProtectionFailure();if(keep)return;break;}
                if(!releaseResources(false)){cleanupFailed=true;outcome="Ошибка завершения ядра";break;}
            }
            if(!wanted.get()&&!cleanupFailed)outcome="AUTO отменён";
            else outcome+=" · проверено "+attempts+" из "+request.plan.candidates.size()+(attempts<request.plan.candidates.size()?" · повтор — оставшиеся":"");
        }catch(Exception e){outcome="AUTO: ошибка подключения";}
        finally{
            if(!keep){
                autoReport=new TestAuto.Report(request,tried,false,wanted.get()&&attempts>0);
                TestDiagnostics.elapsed("AUTO_FINISH attempts="+attempts+" cancelled="+(wanted.get()?0:1),start);finishConnection(outcome);
            }
        }
    }
    private void cancel() {
        synchronized(stateLock){
            if(closed.get())return;
            wanted.set(false);
            cancelManualHealth();invalidateProof();
            Future<Boolean> future=autoProbeFuture;if(future!=null)future.cancel(true);
            TestDiagnostics.event("VPN_STOP_REQUEST");
            update("Отключение…",true,false);
        }
        try {worker.execute(()->finishConnection("Отключено"));}
        catch(RejectedExecutionException ignored){}
    }
    private boolean acquireNative() throws java.io.IOException {
        if(nativeLease!=null)return owner.get()==this&&!cleanupPoisoned;
        if(!wanted.get()||closed.get()||live.get()!=this)return false;
        TestNativeLease lease=TestNativeLease.tryAcquire(getNoBackupFilesDir());
        if(lease==null&&awaitProbeRelease){
            // Only a main-issued reservation is eligible for this bounded
            // wait, on the serial VPN worker. The OS file lease is the proof.
            long deadline=SystemClock.elapsedRealtime()+2000;
            while(lease==null&&wanted.get()&&!closed.get()&&live.get()==this&&SystemClock.elapsedRealtime()<deadline){
                try{Thread.sleep(25);}catch(InterruptedException e){Thread.currentThread().interrupt();return false;}
                lease=TestNativeLease.tryAcquire(getNoBackupFilesDir());
            }
        }
        awaitProbeRelease=false;
        if(lease==null)return false;
        if(!wanted.get()||closed.get()||live.get()!=this){lease.close();return false;}
        if(!owner.compareAndSet(null,this)){
            lease.close();return false;
        }
        nativeLease=lease;
        TestDiagnostics.event("VPN_NATIVE_LEASE_ACQUIRED");
        return true;
    }
    private boolean stopNativeCore(){
        if(nativeLease==null||owner.get()!=this)return !startedCore;
        if(!startedCore)return true;
        try {
            // Even when stop reports an error, a documented stopped state can
            // prove cleanup. A missing state or unknown state never does.
            try{invoke("stopXray",null);}catch(Exception ignored){}
            JSONObject state=invoke("getXrayState",null);
            if(state==null||!Boolean.FALSE.equals(state.opt("running")))return false;
            startedCore=false;return true;
        }catch(Throwable ignored){return false;}
    }
    private boolean releaseResources(boolean finalStop){
        stopLanInternal();lanEgressSafe=false;fragmentApplied=false;invalidateProof();
        long start=TestDiagnostics.now();
        // A service which never obtained the lease must not clear global
        // admission or stop someone else's core.
        boolean owns=nativeLease!=null&&owner.get()==this;
        boolean clean=stopNativeCore();
        if(!clean){
            // A stop error is not authority to disable admission on a still
            // running core. Revoke future dials immediately and replace the
            // invalidated exact-flow observer with deny-all until cleanup.
            wanted.set(false);
            protectionFailed.set(true);
            if(owns)try{LibXray.setTunFlowAdmission((proto,src,sp,dst,dp)->false);}catch(Throwable ignored){cleanupPoisoned=true;}
        }else if(owns)try{LibXray.setTunFlowAdmission(null);}catch(Throwable ignored){cleanupPoisoned=true;}
        vpnNetwork=null;
        ParcelFileDescriptor fd=tun;tun=null;
        if(fd!=null)try{fd.close();}catch(Exception ignored){cleanupPoisoned=true;}
        clean=clean&&!cleanupPoisoned&&(owns||nativeLease==null);
        if(!clean){wanted.set(false);protectionFailed.set(true);}
        if(finalStop&&owns&&clean){
            try{
                // Clear the process-local owner before allowing another
                // process/service to acquire the file lease.
                if(!owner.compareAndSet(this,null))throw new IllegalStateException("Native owner changed");
                nativeLease.close();nativeLease=null;
                TestDiagnostics.event("VPN_NATIVE_LEASE_RELEASED");
            }catch(Throwable ignored){clean=false;}
        }
        // An unconfirmed stop leaves the exact ownership reservation in place
        // until a verified cleanup or process death. It cannot authorize dials.
        TestDiagnostics.elapsed(clean?"VPN_CLOSED":"VPN_NATIVE_CLEANUP_UNCONFIRMED",start);
        return clean;
    }
    private void finishConnection(String message) {
        if(!closed.compareAndSet(false,true))return;
        wanted.set(false);cancelManualHealth();boolean clean=releaseResources(true);
        synchronized(lifecycleLock){
            TestVpnService current=live.get();
            if(current==this||current==null){
                autoSelected=-1;connectedAtElapsed=0;connectedName="";
                updateCurrent(clean?message:"Ошибка завершения ядра · повторный запуск заблокирован",false,false);
                if(current==this){stopForeground(true);stopSelf();}
            }
        }
    }
    @Override public void onRevoke(){cancel();super.onRevoke();}
    @Override public void onDestroy(){
        stopLanInternal();wanted.set(false);cancelManualHealth();invalidateProof();
        synchronized(lifecycleLock){
            boolean removed=live.compareAndSet(this,null);
            if(removed&&!closed.get())updateCurrent("Отключение…",true,false);
            tileChanged();
        }
        try {worker.execute(()->finishConnection("Отключено"));}catch(RejectedExecutionException ignored){}
        worker.shutdown();
        super.onDestroy();
    }
}


