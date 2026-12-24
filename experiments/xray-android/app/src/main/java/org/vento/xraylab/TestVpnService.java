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
    static final String STATUS="org.vento.xraylab.STATUS";
    static final String EXTRA_OUTBOUND="outbound";
    static volatile String status="Отключено";
    static volatile boolean busy=false, active=false;
    private static final String CHANNEL="vento_xray_test";
    private static final AtomicReference<TestVpnService> owner=new AtomicReference<>();
    private static final AtomicBoolean controllerInstalled=new AtomicBoolean(false);
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final AtomicBoolean wanted=new AtomicBoolean(false);
    private volatile ParcelFileDescriptor tun;
    private boolean startedCore=false;

    @Override public int onStartCommand(Intent intent,int flags,int startId) {
        if(intent==null || STOP.equals(intent.getAction())) { cancel(); return START_NOT_STICKY; }
        if(!START.equals(intent.getAction())) {stopSelf();return START_NOT_STICKY;}
        if(!wanted.compareAndSet(false,true))return START_NOT_STICKY;
        startForeground(9,notification("Подключение"));
        update("Подключение…",true,false);
        String raw=intent.getStringExtra(EXTRA_OUTBOUND);
        worker.execute(()->connect(raw));
        return START_NOT_STICKY;
    }
    private void update(String value,boolean working,boolean running) {
        status=value;busy=working;active=running;
        sendBroadcast(new Intent(STATUS).setPackage(getPackageName()));
        if(working||running) ((NotificationManager)getSystemService(NOTIFICATION_SERVICE)).notify(9,notification(value));
    }
    private Notification notification(String value) {
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL,"Vento Xray TEST",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,TestActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,TestVpnService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Vento Xray TEST").setContentText(value).setOngoing(true).setContentIntent(open)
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
            LibXray.registerDialerController(socket -> {
                TestVpnService service=owner.get();
                return service!=null && service.protect((int)socket);
            });
        }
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
    private void connect(String raw) {
        long started=TestDiagnostics.now(),step=started;
        String phase="NETWORK",result="Ошибка: обычная сеть недоступна";
        TestDiagnostics.event("VPN_START");
        try {
            if(!wanted.get())return;
            Network physical=physicalNetwork();
            ConnectivityManager cm=getSystemService(ConnectivityManager.class);
            NetworkCapabilities caps=cm.getNetworkCapabilities(physical);
            String transport=caps==null?"UNKNOWN":caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"CELLULAR":caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"WIFI":caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)?"ETHERNET":"OTHER";
            TestDiagnostics.elapsed("VPN_NETWORK_OK type="+transport,step);
            phase="PERMISSION";step=TestDiagnostics.now();
            result="Ошибка: разрешение VPN";
            if(VpnService.prepare(this)!=null)throw new IllegalStateException("VPN permission missing");
            TestDiagnostics.elapsed("VPN_PERMISSION_OK",step);phase="RESOLVE";step=TestDiagnostics.now();
            ensureController();
            owner.set(this);
            result="Ошибка: разрешение адреса или параметры сервера";
            JSONObject cfg=resolvedConfig(raw,physical);
            JSONObject out=cfg.getJSONArray("outbounds").getJSONObject(0);
            if(cfg.has("routing"))TestDiagnostics.elapsed("VPN_CONFIG_OK protocol=group transport=BALANCER security=MEMBERS nodes="+(cfg.getJSONArray("outbounds").length()-1),step);
            else {
                JSONObject stream=out.getJSONObject("streamSettings");
                TestDiagnostics.elapsed("VPN_CONFIG_OK protocol="+out.getString("protocol")+" transport="+stream.getString("network")+" security="+stream.getString("security")+" hops="+cfg.getJSONArray("outbounds").length(),step);
            }
            phase="VALIDATE";step=TestDiagnostics.now();
            JSONObject payload=new JSONObject().put("xrayJson",cfg.toString());
            result="Ошибка: ядро отклонило конфигурацию";
            invoke("testXray",payload);
            TestDiagnostics.elapsed("VPN_VALIDATE_OK",step);phase="TUN";step=TestDiagnostics.now();
            if(!wanted.get())return;
            // Do not call allowBypass; protect only native outbound sockets.
            result="Ошибка: настройка TUN";
            ParcelFileDescriptor descriptor=new Builder().setSession("Vento Xray TEST")
                .addAddress("10.78.0.2",30).addAddress("fd78::2",64)
                .addRoute("0.0.0.0",0).addRoute("::",0)
                .addDnsServer("1.1.1.1").addDnsServer("2606:4700:4700::1111")
                .setUnderlyingNetworks(new Network[]{physical})
                .setMtu(1500).setBlocking(false).establish();
            if(descriptor==null)throw new IllegalStateException("No VPN descriptor");
            tun=descriptor;
            if(!wanted.get())return;
            int fd=descriptor.getFd();
            Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
            LibXray.setAndroidTunFd(fd);
            if(!Integer.toString(fd).equals(LibXray.getAndroidTunFd()))throw new IllegalStateException("TUN fd");
            TestDiagnostics.elapsed("VPN_TUN_OK",step);phase="CORE";step=TestDiagnostics.now();
            // Attempted starts must be cleaned even if the native method fails halfway.
            result="Ошибка: запуск Xray";
            startedCore=true;
            invoke("runXray",payload);
            if(!invoke("getXrayState",null).optBoolean("running"))throw new IllegalStateException("Core stopped");
            TestDiagnostics.elapsed("VPN_CORE_OK",step);phase="ROUTE";step=TestDiagnostics.now();
            if(!wanted.get())return;
            result="Ошибка: маршрут VPN не готов";
            awaitVpnReady();
            if(!wanted.get())return;
            TestDiagnostics.elapsed("VPN_ROUTE_OK",step);TestDiagnostics.elapsed("VPN_READY",started);
            update("VPN запущен · проверьте интернет",false,true);
            return;
        } catch(Throwable e) {
            // Never disclose a profile, token, endpoint or native config in UI/logs.
            String category=e instanceof UnknownHostException?"DNS":e instanceof SecurityException?"PERMISSION":e instanceof java.io.IOException?"IO":"CONFIG_OR_CORE";
            TestDiagnostics.elapsed("VPN_FAILED phase="+phase+" category="+category,started);
            if(!wanted.get())result="Отключено";
        } finally {
            if(!active||!wanted.get())finishConnection(result);
        }
    }
    private void awaitVpnReady() throws Exception {
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        long deadline=SystemClock.elapsedRealtime()+10000;
        while(wanted.get()&&SystemClock.elapsedRealtime()<deadline){
            Network net=manager.getActiveNetwork();
            NetworkCapabilities caps=net==null?null:manager.getNetworkCapabilities(net);
            if(caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){
                LinkProperties links=manager.getLinkProperties(net);
                if(links!=null&&links.getRoutes().stream().anyMatch(r->r.isDefaultRoute()&&r.getDestination().getAddress() instanceof Inet4Address)
                    &&links.getRoutes().stream().anyMatch(r->r.isDefaultRoute()&&r.getDestination().getAddress() instanceof Inet6Address)){
                    SystemClock.sleep(750);
                    if(net.equals(manager.getActiveNetwork()))return;
                }
            }
            SystemClock.sleep(100);
        }
        throw new IllegalStateException("VPN route not ready");
    }
    private void cancel() {
        wanted.set(false);
        TestDiagnostics.event("VPN_STOP_REQUEST");
        update("Отключение…",true,false);
        try {worker.execute(()->finishConnection("Отключено"));}
        catch(RejectedExecutionException ignored){}
    }
    private void finishConnection(String message) {
        wanted.set(false);
        long start=TestDiagnostics.now();
        try {
            if(startedCore)invoke("stopXray",null);
        } catch(Throwable ignored) {}
        finally {
            startedCore=false;
            ParcelFileDescriptor fd=tun;tun=null;
            if(fd!=null)try{fd.close();}catch(Exception ignored){}
            owner.compareAndSet(this,null);
            TestDiagnostics.elapsed("VPN_CLOSED",start);
            update(message,false,false);
            stopForeground(true);
            stopSelf();
        }
    }
    @Override public void onRevoke(){cancel();super.onRevoke();}
    @Override public void onDestroy(){
        wanted.set(false);
        try {worker.execute(()->{if(tun!=null||startedCore)finishConnection("Отключено");});}catch(RejectedExecutionException ignored){}
        worker.shutdown();
        super.onDestroy();
    }
}
