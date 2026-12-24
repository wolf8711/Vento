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
        JSONObject outbound=new JSONObject(checked.profiles.get(0).outbound.toString());
        JSONObject settings=outbound.getJSONObject("settings"),stream=outbound.getJSONObject("streamSettings");
        String hostname=settings.getString("address");
        InetAddress[] addresses=physical.getAllByName(hostname);
        if(addresses.length==0)throw new UnknownHostException();
        InetAddress chosen=addresses[0];
        // Choose IPv4 when available; the TUN still captures IPv6 application traffic.
        for(InetAddress addr:addresses)if(addr instanceof Inet4Address){chosen=addr;break;}
        settings.put("address",chosen.getHostAddress());
        if("ws".equals(stream.optString("network"))) {
            JSONObject ws=stream.optJSONObject("wsSettings");
            if(ws!=null&&ws.optString("host").isEmpty()&&(!ws.has("headers")||ws.optJSONObject("headers")==null||!ws.optJSONObject("headers").has("Host")))ws.put("host",hostname);
        }
        if("xhttp".equals(stream.optString("network"))) {
            JSONObject x=stream.optJSONObject("xhttpSettings");
            if(x!=null&&x.optString("host").isEmpty())x.put("host",hostname);
        }
        JSONObject inbound=new JSONObject().put("protocol","tun").put("tag","tun-in").put("settings",
            new JSONObject().put("name","vento-test").put("mtu",1500));
        return new JSONObject().put("log",new JSONObject().put("loglevel","none"))
            .put("inbounds",new JSONArray().put(inbound)).put("outbounds",new JSONArray().put(outbound));
    }
    private void connect(String raw) {
        String result="Ошибка: обычная сеть недоступна";
        try {
            if(!wanted.get())return;
            Network physical=physicalNetwork();
            result="Ошибка: разрешение VPN";
            if(VpnService.prepare(this)!=null)throw new IllegalStateException("VPN permission missing");
            ensureController();
            owner.set(this);
            result="Ошибка: разрешение адреса или параметры сервера";
            JSONObject cfg=resolvedConfig(raw,physical);
            JSONObject payload=new JSONObject().put("xrayJson",cfg.toString());
            result="Ошибка: ядро отклонило конфигурацию";
            invoke("testXray",payload);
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
            // Attempted starts must be cleaned even if the native method fails halfway.
            result="Ошибка: запуск Xray";
            startedCore=true;
            invoke("runXray",payload);
            if(!invoke("getXrayState",null).optBoolean("running"))throw new IllegalStateException("Core stopped");
            if(!wanted.get())return;
            result="Ошибка: маршрут VPN не готов";
            awaitVpnReady();
            if(!wanted.get())return;
            update("VPN запущен · проверьте интернет",false,true);
            return;
        } catch(Throwable e) {
            // Never disclose a profile, token, endpoint or native config in UI/logs.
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
        update("Отключение…",true,false);
        try {worker.execute(()->finishConnection("Отключено"));}
        catch(RejectedExecutionException ignored){}
    }
    private void finishConnection(String message) {
        wanted.set(false);
        try {
            if(startedCore)invoke("stopXray",null);
        } catch(Throwable ignored) {}
        finally {
            startedCore=false;
            ParcelFileDescriptor fd=tun;tun=null;
            if(fd!=null)try{fd.close();}catch(Exception ignored){}
            owner.compareAndSet(this,null);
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
