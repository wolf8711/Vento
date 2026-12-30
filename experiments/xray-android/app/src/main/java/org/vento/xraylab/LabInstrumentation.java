package org.vento.xraylab;

import android.app.Instrumentation;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.ComponentName;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import android.os.SystemClock;
import android.os.Bundle;
import android.os.IBinder;
import android.system.Os;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import libXray.LibXray;
import org.json.*;

public final class LabInstrumentation extends Instrumentation {
    private static final String UUID = "b020a110-e78c-4c64-a819-dfcd29b82ea8";
    private static final String HOST = "10.0.2.2";
    private static final String MARKER = "VENTO_XRAY_FIXTURE_OK";
    private final StringBuilder report = new StringBuilder();
    private int failures = 0;
    private final AtomicBoolean protectEnabled = new AtomicBoolean(false);
    private final AtomicInteger protectedCount = new AtomicInteger(0);
    private String realityKey, certPin, probeCertDer;
    private interface Step { void run() throws Exception; }
    @Override public void onCreate(Bundle args) { super.onCreate(args); realityKey=args.getString("realityKey", ""); certPin=args.getString("certPin", ""); probeCertDer=args.getString("probeCertDer", ""); start(); }
    private void check(String name, Step step) {
        try { step.run(); line("PASS " + name); }
        catch(Throwable e) { failures++; line("FAIL " + name + ": " + e); }
    }
    private void line(String s) { report.append(s).append('\n'); android.util.Log.i("XrayLab", s); }
    private static void require(boolean value, String message) { if(!value) throw new AssertionError(message); }
    private static JSONObject invoke(String method, JSONObject payload) throws Exception {
        JSONObject request = new JSONObject().put("apiVersion", 3).put("method", method);
        if (payload != null) request.put("payload", payload);
        JSONObject result = new JSONObject(LibXray.invoke(request.toString()));
        require(result.getBoolean("success"), method + ": " + result.optString("error"));
        return result.optJSONObject("data");
    }
    private static JSONObject config(String protocol, String network, int port, boolean tun) throws Exception {
        JSONObject stream = new JSONObject().put("network", network);
        if ("xhttp".equals(network)) stream.put("xhttpSettings", new JSONObject().put("path", "/fixture").put("mode","auto"));
        JSONObject remote = new JSONObject().put("address",HOST).put("port",port).put("id",UUID).put("encryption","none");
        JSONObject outbound = new JSONObject().put("protocol", protocol)
            .put("settings", remote).put("streamSettings",stream);
        JSONObject inbound = tun ? new JSONObject().put("protocol","tun").put("tag","tun-in").put("settings",new JSONObject().put("name","vento-lab").put("mtu",1500)) :
            new JSONObject().put("listen","127.0.0.1").put("port",10808).put("protocol","socks").put("settings",new JSONObject().put("udp",true));
        return new JSONObject().put("log",new JSONObject().put("loglevel","info")).put("inbounds",new JSONArray().put(inbound)).put("outbounds", new JSONArray().put(outbound));
    }
    private JSONObject secureConfig(String network, int port, String security, boolean tun) throws Exception {
        JSONObject cfg=config("vless",network,port,tun);
        JSONObject stream=cfg.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").put("security",security);
        if("reality".equals(security)) {
            require(!realityKey.isEmpty(),"Missing fixture public key");
            stream.put("realitySettings",new JSONObject().put("serverName","fixture.test").put("fingerprint","chrome").put("password",realityKey).put("shortId","0123456789abcdef"));
        } else {
            require(!certPin.isEmpty(),"Missing fixture pin");
            stream.put("tlsSettings",new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",certPin).put("verifyPeerCertByName","fixture.test"));
        }
        if("hysteria".equals(network)) {
            JSONObject out=cfg.getJSONArray("outbounds").getJSONObject(0);
            out.put("protocol","hysteria").put("settings",new JSONObject().put("version",2).put("address",HOST).put("port",port));
            stream.put("hysteriaSettings",new JSONObject().put("version",2).put("auth","fixture-password"));
        }
        return cfg;
    }
    private static void run(JSONObject cfg) throws Exception {
        JSONObject payload = new JSONObject().put("xrayJson",cfg.toString());
        invoke("testXray",payload);
        invoke("runXray",payload);
        require(invoke("getXrayState",null).optBoolean("running",false),"Core not running");
    }
    private static void stop() throws Exception {
        if(invoke("getXrayState",null).optBoolean("running",false)) invoke("stopXray",null);
        require(!invoke("getXrayState",null).optBoolean("running",false),"Core still running");
    }
    private static void request(boolean viaSocks) throws Exception {
        Proxy p = viaSocks ? new Proxy(Proxy.Type.SOCKS,new InetSocketAddress("127.0.0.1",10808)) : Proxy.NO_PROXY;
        HttpURLConnection conn = (HttpURLConnection)new URL("http://198.18.0.1:18080/check").openConnection(p);
        conn.setConnectTimeout(10000); conn.setReadTimeout(10000); conn.setRequestProperty("Connection","close");
        try {
            require(conn.getResponseCode()==200,"HTTP status "+conn.getResponseCode());
            try (InputStream in=conn.getInputStream(); ByteArrayOutputStream out=new ByteArrayOutputStream()) {
                byte[] buf=new byte[512]; int n; while((n=in.read(buf))!=-1) out.write(buf,0,n);
                require(MARKER.equals(new String(out.toByteArray(),StandardCharsets.UTF_8)), "Wrong fixture response");
            }
        } finally { conn.disconnect(); }
    }
    private Network awaitNetwork(boolean wantVpn) throws Exception {
        ConnectivityManager manager = getTargetContext().getSystemService(ConnectivityManager.class);
        InetAddress target=InetAddress.getByName("198.18.0.1");
        long deadline=SystemClock.elapsedRealtime()+10000;
        Network stable=null;long stableSince=0;
        while(SystemClock.elapsedRealtime()<deadline) {
            Network active = manager.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : manager.getNetworkCapabilities(active);
            boolean ready=caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==wantVpn;
            if(ready&&wantVpn){
                LinkProperties links=manager.getLinkProperties(active);
                ready=links!=null&&links.getLinkAddresses().stream().anyMatch(x -> "10.78.0.2".equals(x.getAddress().getHostAddress()))
                    &&links.getRoutes().stream().anyMatch(x -> x.matches(target));
            }
            if(ready){
                long now=SystemClock.elapsedRealtime();
                if(!active.equals(stable)){stable=active;stableSince=now;}
                else if(now-stableSince>=500){
                    if(wantVpn)line("Android active VPN network: "+active);
                    return active;
                }
            }else{stable=null;stableSince=0;}
            SystemClock.sleep(100);
        }
        throw new AssertionError("Android did not apply "+(wantVpn?"VPN":"physical")+" network");
    }
    private void requestTun(Network network) throws Exception { requestTunAt(network,"198.18.0.1","10.78.0.2"); }
    private void requestTunAt(Network network,String destination,String local) throws Exception {
        // Bind only to Android's real VPN network (never to SOCKS or the physical network).
        try(Socket socket=new Socket(Proxy.NO_PROXY)) {
            if(network!=null) network.bindSocket(socket);
            socket.connect(new InetSocketAddress(destination,18080),10000);
            line("TUN test "+(network==null?"default":"bound")+" source: "+socket.getLocalAddress());
            require(InetAddress.getByName(local).equals(socket.getLocalAddress()),"Unexpected "+(network==null?"default":"bound")+" local address: "+socket.getLocalAddress());
            socket.setSoTimeout(10000);
            socket.getOutputStream().write("GET /check HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            FixtureHttp.requireResponse(socket.getInputStream(),MARKER);
        }
    }
    private void tunTraffic(LabVpn vpn, JSONObject cfg, boolean requireDefault) throws Exception {
        require(vpn != null,"No VPN service");
        protectedCount.set(0);
        protectEnabled.set(true);
        try {
            int fd = vpn.openTun();
            Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
            LibXray.setAndroidTunFd(fd);
            require(Integer.toString(fd).equals(LibXray.getAndroidTunFd()),"Go TUN fd mismatch");
            run(cfg);
            Network network=awaitNetwork(true);
            // Android's per-UID route update can lag ConnectivityManager notification.
            SystemClock.sleep(750);
            require(network.equals(awaitNetwork(true)),"VPN network changed before traffic");
            requestTun(network);
            requestTun(network);
            if(requireDefault) requestTun(null);
            require(protectedCount.get()>0,"No protected core socket");
            line("Protected sockets: "+protectedCount.get());
        } finally {
            try { stop(); } finally { vpn.closeTun(); protectEnabled.set(false); awaitNetwork(false); }
        }
    }
    private void dnsIpv6Traffic(LabVpn vpn) throws Exception {
        require(vpn!=null,"No VPN service");
        protectedCount.set(0);
        protectEnabled.set(true);
        try {
            int fd=vpn.openTun(true);
            Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
            LibXray.setAndroidTunFd(fd);
            require(Integer.toString(fd).equals(LibXray.getAndroidTunFd()),"Go TUN fd mismatch");
            run(config("vless","tcp",18443,true));
            Network network=awaitNetwork(true);
            SystemClock.sleep(750);
            require(network.equals(awaitNetwork(true)),"VPN changed before DNS/IPv6");
            check("TUN IPv6 HTTP fixture", () -> requestTunAt(network,"2001:db8:78::1","fd78::2"));
            check("Android VPN DNS resolution", () -> {
                InetAddress[] answers=network.getAllByName("vento-fixture.test");
                require(java.util.Arrays.asList(answers).contains(InetAddress.getByName("198.18.0.1")),
                    "DNS did not return fixture IPv4: "+java.util.Arrays.toString(answers));
                line("VPN DNS answers: "+java.util.Arrays.toString(answers));
            });
            require(protectedCount.get()>0,"No protected core socket during dual stack");
        } finally {
            try { stop(); } finally { vpn.closeTun(); protectEnabled.set(false); awaitNetwork(false); }
        }
    }
    private static int freeProbePort()throws Exception{
        try(ServerSocket listener=new ServerSocket(0,1,InetAddress.getByAddress(new byte[]{127,0,0,1}))){return listener.getLocalPort();}
    }
    private void isolatedHttpsProbe()throws Exception{
        Network before=awaitNetwork(false);
        require(!protectEnabled.get(),"VPN controller still active");
        java.security.cert.Certificate certificate=java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(java.util.Base64.getDecoder().decode(probeCertDer)));
        java.security.KeyStore trust=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        trust.load(null,null);trust.setCertificateEntry("fixture",certificate);
        javax.net.ssl.TrustManagerFactory managers=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trust);
        javax.net.ssl.SSLContext context=javax.net.ssl.SSLContext.getInstance("TLS");
        context.init(null,managers.getTrustManagers(),null);
        javax.net.ssl.SSLSocketFactory factory=context.getSocketFactory();
        TestHttpsProbe.Target get=new TestHttpsProbe.Target("198.18.0.1",18456,"/probe-get");
        TestHttpsProbe.Target head=new TestHttpsProbe.Target("198.18.0.1",18456,"/probe-head");
        TestHttpsProbe.Target forbidden=new TestHttpsProbe.Target("198.18.0.1",18456,"/probe-forbidden");
        InetAddress peer=InetAddress.getByAddress(new byte[]{10,0,2,2});
        // Fixture-only pass-through outside this isolated probe section.
        // Production will register solely in the private worker and fail closed
        // whenever no exact authorized probe generation exists.
        AtomicInteger allowedPort=new AtomicInteger(0), allowed=new AtomicInteger(), denied=new AtomicInteger();
        ConnectivityManager manager=getTargetContext().getSystemService(ConnectivityManager.class);
        LibXray.registerProbeEndpointController((network,ip,remotePort,fd)->{
            int expected=allowedPort.get();
            if(expected==0)return true;
            if(!network.startsWith("tcp")||!peer.getHostAddress().equals(ip)||remotePort!=expected||
                !before.equals(manager.getActiveNetwork())){denied.incrementAndGet();return false;}
            NetworkCapabilities caps=manager.getNetworkCapabilities(before);
            if(caps==null||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){denied.incrementAndGet();return false;}
            try(android.os.ParcelFileDescriptor duplicate=android.os.ParcelFileDescriptor.fromFd((int)fd)){
                before.bindSocket(duplicate.getFileDescriptor());
                if(!before.equals(manager.getActiveNetwork())||allowedPort.get()!=expected){denied.incrementAndGet();return false;}
                allowed.incrementAndGet();return true;
            }catch(Exception e){denied.incrementAndGet();return false;}
        });
        String[] links={"vless://"+UUID+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#Probe",
            "socks5://fixture:test%3Asecret@10.0.2.2:18461#Probe"};
        for(int i=0;i<links.length;i++){
            TestProfiles.Row row=TestProfiles.parse(links[i]).rows.get(0);
            require(TestHttpsProbe.eligible(row),"Canonical probe ineligible: "+row.protocol);
            TestHttpsProbe.Credentials auth=TestHttpsProbe.Credentials.create();int port=freeProbePort();
            JSONObject cfg=TestHttpsProbe.configuration(row,peer,port,auth);
            try{
                require(!invoke("getXrayState",null).optBoolean("running",false),"Worker not exclusive");
                allowedPort.set(i==0?18443:18461);
                run(cfg);
                if(i==0){
                    // Actual native dial: reject exact peer due to wrong expected port.
                    // Verify callback observed rejection and no affirmative result.
                    int rejectedBefore=denied.get(), acceptedBefore=allowed.get();
                    allowedPort.set(18444);
                    TestHttpsProbe.Result blocked=TestHttpsProbe.measure(port,auth,forbidden,TestHttpsProbe.Method.GET,new TestHttpsProbe.Control(),1500,factory);
                    require(!blocked.ok&&denied.get()>rejectedBefore&&allowed.get()==acceptedBefore,"Wrong native endpoint was not blocked");
                    stop(); // no retry from the denied generation may survive
                    allowedPort.set(18443);
                    run(cfg);
                }
                for(TestHttpsProbe.Method method:TestHttpsProbe.Method.values()){
                    TestHttpsProbe.Result r=TestHttpsProbe.measure(port,auth,method==TestHttpsProbe.Method.GET?get:head,method,new TestHttpsProbe.Control(),5000,factory);
                    require(r.ok&&r.ms>=0&&"OK".equals(r.stage),row.protocol+" "+method+" stage="+r.stage);
                    line("ISOLATED_PROBE_OK "+row.protocol+" "+method+" "+r.ms+" ms");
                }
                if(i==0){
                    TestHttpsProbe.Result wrongAuth=TestHttpsProbe.measure(port,TestHttpsProbe.Credentials.create(),forbidden,TestHttpsProbe.Method.GET,new TestHttpsProbe.Control(),3000,factory);
                    require(!wrongAuth.ok&&"SOCKS".equals(wrongAuth.stage),"Wrong local auth accepted");
                    TestHttpsProbe.Result untrusted=TestHttpsProbe.measure(port,auth,forbidden,TestHttpsProbe.Method.GET,new TestHttpsProbe.Control(),5000);
                    require(!untrusted.ok&&"TLS".equals(untrusted.stage),"Untrusted certificate accepted");
                    TestHttpsProbe.Result wrongName=TestHttpsProbe.measure(port,auth,new TestHttpsProbe.Target("198.18.0.7",18456,"/probe-forbidden"),TestHttpsProbe.Method.GET,new TestHttpsProbe.Control(),5000,factory);
                    require(!wrongName.ok&&"TLS".equals(wrongName.stage),"Wrong certificate identity accepted");
                    for(String path:new String[]{"/probe-status","/probe-redirect"}){
                        TestHttpsProbe.Result status=TestHttpsProbe.measure(port,auth,new TestHttpsProbe.Target("198.18.0.1",18456,path),TestHttpsProbe.Method.GET,new TestHttpsProbe.Control(),5000,factory);
                        require(!status.ok&&"STATUS".equals(status.stage),"Invalid HTTPS result accepted: "+status.stage);
                    }
                }
            }finally{stop();allowedPort.set(0);}
        }
        require(allowed.get()>=4&&denied.get()>0,"Missing actual pre-connect endpoint evidence");
        line("NATIVE_PROBE_ENDPOINT_BINDING_PASS allowed="+allowed.get()+" denied="+denied.get());
        // WS/TLS is now part of the exact-probe allowlist. XHTTP still is not.
        TestProfiles.Row ws=TestProfiles.parse("vless://"+UUID+"@10.0.2.2:18450?encryption=none&type=ws&path=%2Ffixture&security=tls#Supported").rows.get(0);
        require(TestHttpsProbe.eligible(ws),"Supported WS transport rejected");
        TestProfiles.Row xhttp=TestProfiles.parse("vless://"+UUID+"@10.0.2.2:18448?encryption=none&type=xhttp&path=%2Ffixture&security=tls#Unsupported").rows.get(0);
        require(!TestHttpsProbe.eligible(xhttp),"Unsupported XHTTP transport admitted");
        require(!TestHttpsProbe.eligible(new TestProfiles.Row("unsupported","WIREGUARD","PROTOCOL")),"Unsupported row admitted");
        for(boolean cancel:new boolean[]{true,false}){
            TestHttpsProbe.Control control=new TestHttpsProbe.Control();TestHttpsProbe.Credentials auth=TestHttpsProbe.Credentials.create();
            CountDownLatch greeting=new CountDownLatch(1);
            ExecutorService threads=Executors.newFixedThreadPool(2);
            try(ServerSocket listener=new ServerSocket(0,1,InetAddress.getByAddress(new byte[]{127,0,0,1}))){
                listener.setSoTimeout(2000);
                Future<?> peerSocket=threads.submit(()->{try(Socket socket=listener.accept()){
                    socket.setSoTimeout(2500);InputStream in=socket.getInputStream();
                    for(int j=0;j<3;j++)require(in.read()!=-1,"Missing SOCKS greeting");
                    greeting.countDown();require(in.read()==-1,"Cancelled/deadline socket not closed");
                }catch(Exception e){throw new RuntimeException(e);}});
                Future<TestHttpsProbe.Result> measurement=threads.submit(()->TestHttpsProbe.measure(listener.getLocalPort(),auth,forbidden,TestHttpsProbe.Method.GET,control,cancel?5000:600,factory));
                require(greeting.await(2,TimeUnit.SECONDS),"No greeting");
                if(cancel)control.cancel();
                TestHttpsProbe.Result result=measurement.get(2,TimeUnit.SECONDS);
                require(!result.ok&&result.cancelled==cancel,"Cancellation/deadline outcome");
                peerSocket.get(2,TimeUnit.SECONDS);
            }finally{control.cancel();threads.shutdownNow();require(threads.awaitTermination(2,TimeUnit.SECONDS),"Worker stuck");}
        }
        require(before.equals(awaitNetwork(false)),"Physical network changed");
        line("ISOLATED_PROBE_NEGATIVES_PASS auth trust hostname status redirect cancellation deadline");
    }
    @Override public void onStart() {
        Context ctx = getTargetContext();
        AtomicReference<LabVpn> vpn = new AtomicReference<>();
        CountDownLatch bound = new CountDownLatch(1);
        ServiceConnection link = new ServiceConnection() {
            public void onServiceConnected(ComponentName n,IBinder b) { vpn.set(((LabVpn.Local)b).service()); bound.countDown(); }
            public void onServiceDisconnected(ComponentName n) { vpn.set(null); }
        };
        boolean didBind = false;
        try {
            check("Native lease exclusive and stale close harmless", () -> {
                File directory=ctx.getNoBackupFilesDir();
                TestNativeLease first=TestNativeLease.tryAcquire(directory);
                require(first!=null&&TestNativeLease.heldInProcess(),"First lease unavailable");
                try {
                    require(TestNativeLease.tryAcquire(directory)==null,"Overlap admitted");
                    ExecutorService other=Executors.newSingleThreadExecutor();
                    try{require(other.submit(()->TestNativeLease.tryAcquire(directory)).get(3,TimeUnit.SECONDS)==null,"Concurrent overlap admitted");}
                    finally{other.shutdownNow();}
                } finally{first.close();}
                require(!TestNativeLease.heldInProcess(),"Lease not released");
                try(TestNativeLease successor=TestNativeLease.tryAcquire(directory)){
                    require(successor!=null,"Successor not admitted");
                    first.close();
                    require(TestNativeLease.tryAcquire(directory)==null,"Stale close released successor");
                }
                require(!TestNativeLease.heldInProcess(),"Successor not released");
                require(new File(directory,"xray-native-owner.lock").isFile(),"Ownership inode removed");
            });
            check("Provider AWG inventory and inert routing entries", () -> {
                String vless="vless://"+UUID+"@127.0.0.1:18443#First";
                String trojan="trojan://fixture-password@127.0.0.1:18443#Last";
                String conf="# Name=Fixture AWG\n[Device]\nJc = 4\n[Interface]\nPrivateKey = synthetic-never-store\n[Peer]\nEndpoint=127.0.0.1:51820";
                String encoded=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(conf.getBytes(StandardCharsets.UTF_8));
                JSONObject envelope=new JSONObject().put("type","amneziawg").put("version",1)
                    .put("servers",new JSONArray().put(new JSONObject().put("name","AWG One").put("config",encoded))
                        .put(new JSONObject().put("name","Broken AWG")));
                TestProfiles.Result mixed=TestProfiles.parse(new JSONArray().put(vless).put(envelope)
                    .put("incy://routing/untrusted").put(trojan).toString());
                require(mixed.rows.size()==4&&mixed.profiles.size()==2&&mixed.ignored==1,"Lost mixed provider rows");
                require("First".equals(mixed.rows.get(0).name)&&"AWG One".equals(mixed.rows.get(1).name)&&
                    "Broken AWG".equals(mixed.rows.get(2).name)&&"Last".equals(mixed.rows.get(3).name),"Lost provider order or name");
                require(mixed.rows.get(1).profile==null&&"AMNEZIAWG".equals(mixed.rows.get(1).protocol)&&
                    "PROTOCOL".equals(mixed.rows.get(1).reason)&&"MALFORMED".equals(mixed.rows.get(2).reason),
                    "Unavailable AWG must not be connectable");
                TestProfiles.Result raw=TestProfiles.parse(conf), encodedResult=TestProfiles.parse(encoded);
                for(TestProfiles.Result r:java.util.Arrays.asList(raw,encodedResult)){
                    require(r.rows.size()==1&&r.profiles.isEmpty()&&"AMNEZIAWG".equals(r.rows.get(0).protocol)&&
                        "Fixture AWG".equals(r.rows.get(0).name)&&!r.report().contains("synthetic-never-store"),"AWG conf inventory");
                }
                TestProfiles.Result wg=TestProfiles.parse("[Interface]\nPrivateKey=synthetic\n[Peer]\nEndpoint=127.0.0.1:51820");
                require(wg.rows.size()==1&&wg.profiles.isEmpty()&&"WIREGUARD".equals(wg.rows.get(0).protocol),"WG inventory");
                String commands="://autorouting/untrusted\n://routing/untrusted\n://onadd/untrusted\n"+
                    "happ://routing/untrusted\nhapp://autorouting/untrusted\nhapp://onadd/untrusted\n"+
                    "incy://routing/untrusted\nincy://autorouting/untrusted\nincy://onadd/untrusted";
                String games=vless.replace("#First","#AUTO%20%D0%98%D0%B3%D1%80%D1%8B");
                String wifi=trojan.replace("#Last","#only%20Wi-Fi");
                String mobile=vless.replace("#First","#only%20Mobile");
                String input=games+"\n"+commands+"\n"+wifi+"\n"+mobile;
                for(String provider:java.util.Arrays.asList(input,java.util.Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8)))){
                    TestProfiles.Result text=TestProfiles.parse(provider);
                    require(text.rows.size()==3&&text.profiles.size()==3&&text.ignored==9,"Routing directives must remain inert");
                    require("AUTO Игры".equals(text.rows.get(0).name)&&"only Wi-Fi".equals(text.rows.get(1).name)&&
                        "only Mobile".equals(text.rows.get(2).name),"Literal provider names/order changed");
                }
                JSONArray commandJson=new JSONArray().put(games).put(wifi).put(mobile);
                for(String command:commands.split("\\n"))commandJson.put(new JSONObject().put("url",command));
                TestProfiles.Result jsonCommands=TestProfiles.parse(commandJson.toString());
                require(jsonCommands.rows.size()==3&&jsonCommands.profiles.size()==3&&jsonCommands.ignored==9,
                    "JSON provider commands must remain inert");
                String metadataBody="#profile-title: body title\n#announce: inline notice\n#support-url: https://support.example.invalid/help\n#support-email: body@example.invalid\n"+
                    "#homepage: https://site.example.invalid/\n#announce-url: https://site.example.invalid/news\n"+
                    "#profile-update-interval: 6\n#sort-order: name\n#subscription-userinfo: upload=1; download=2; total=100; expire=1799000000000\n"+vless;
                java.util.Map<String,String> headers=new java.util.HashMap<>();
                headers.put("profile-title","base64:"+java.util.Base64.getEncoder().encodeToString("Header title\nDetails".getBytes(StandardCharsets.UTF_8)));
                headers.put("announce","Header notice");
                headers.put("homepage","https://header.example.invalid/");
                headers.put("support-email","header+help@example.invalid");
                headers.put("sort-order","ping");
                headers.put("subscription-userinfo","upload=3; download=4; total=200; expire=1799000000000");
                for(String provider:java.util.Arrays.asList(metadataBody,java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(metadataBody.getBytes(StandardCharsets.UTF_8)))){
                    TestProviderMetadata m=TestProviderMetadata.read(provider,headers::get,123L);
                    TestSubscriptions.ProviderInfo p=m.info;
                    require("Header title".equals(m.title)&&"Details".equals(p.description)&&"Header notice".equals(p.notice),"Header title/description precedence");
                    require(p.upload==3&&p.download==4&&p.total==200&&p.expire==1799000000L&&p.interval==6&&p.received==123L,"Quota/expiry/interval");
                    require("https://support.example.invalid/help".equals(p.supportUrl)&&"https://header.example.invalid/".equals(p.websiteUrl)&&
                        "https://site.example.invalid/news".equals(p.announceUrl),"Provider link precedence");
                    TestSubscriptions.ProviderInfo loaded=TestSubscriptions.ProviderInfo.read(p.json());
                    require(loaded.hasLinks()&&loaded.websiteUrl.equals(p.websiteUrl)&&loaded.description.equals(p.description),"Metadata persistence");
                    require("header+help@example.invalid".equals(p.supportEmail)&&p.supportEmail.equals(loaded.supportEmail)&&loaded.hasContacts(),"Contact metadata persistence/precedence");
                    require("ping".equals(p.sortOrder)&&"ping".equals(loaded.sortOrder),"Sort metadata persistence/precedence");
                    require(TestProfiles.parse(provider).rows.size()==1,"Metadata must not become server rows");
                }
                String[][] dispositionCases={
                    {"attachment; filename=\"Provider+Pro.v2.json\"","Provider+Pro.v2"},
                    {"attachment; filename=\"Semi; colon.YAML\"","Semi; colon"},
                    {"inline; filename=domain.example","domain.example"},
                    {"attachment; filename=Fallback.txt; filename*=UTF-8'ru'%D0%A2%D0%B5%D1%81%D1%82+Pro.json","Тест+Pro"},
                    {"attachment; filename=Fallback.conf; filename*=UTF-8''%ZZ","Fallback"},
                    {"attachment; filename=Fallback.txt; filename*=UTF-8''%FF.json","Fallback"},
                    {"attachment; filename=Fallback.txt; filename*=UTF-8''bad%E2%80%AE.json","Fallback"},
                    {"attachment; filename=\"../unsafe.txt\"",""},
                    {"attachment; filename*=UTF-8''bad%00.txt",""},
                    {"attachment; filename=one.txt; filename=two.txt",""}
                };
                for(String[] pair:dispositionCases){
                    TestProviderMetadata metadata=TestProviderMetadata.read(vless,
                        key->"content-disposition".equals(key)?pair[0]:null,1);
                    require(pair[1].equals(metadata.title),"Content-Disposition title mismatch");
                }
                headers.put("content-disposition","attachment; filename=Fallback.json");
                require("Header title".equals(TestProviderMetadata.read(metadataBody,headers::get,1).title),"Header title precedence over fallback");
                require("body title".equals(TestProviderMetadata.read(metadataBody,
                    key->"content-disposition".equals(key)?"attachment; filename=Fallback.json":null,1).title),"Inline title precedence over fallback");
                TestProviderMetadata empty=TestProviderMetadata.read(vless,key->"subscription-userinfo".equals(key)?"0":null,1);
                require(empty.info.total==-1&&empty.info.expire==-1&&!empty.info.hasContacts(),"Absent metadata did not clear");
                for(String invalid:java.util.Arrays.asList("file:///etc/example","https://user:pass@example.invalid/","https://example.invalid/a b",
                        "https://example.invalid/\u202E","https://example.invalid:99999/")){
                    require(TestProviderMetadata.safeUrl(invalid).isEmpty(),"Unsafe provider URL accepted");
                }
                for(String invalid:java.util.Arrays.asList("Support <a@example.invalid>","mailto:a@example.invalid","a@example.invalid?subject=x","a@example.invalid,b@example.invalid","a@example.invalid\r\nBcc: other@example.invalid","a@-example.invalid","a@localhost","a@evil\u202e.com","a@a..b"))require(TestProviderMetadata.safeEmail(invalid).isEmpty(),"Unsafe provider email accepted");
                require(TestSubscriptions.ProviderInfo.read(new JSONObject()).supportEmail.isEmpty(),"Old contact schema");
                TestProviderMetadata local=TestProviderMetadata.read(metadataBody,key->null,0);
                require("body@example.invalid".equals(local.info.supportEmail),"Inline email missing");
                require("name".equals(local.info.sortOrder)&&empty.info.sortOrder.isEmpty(),"Inline or removed sort metadata");
                require(TestCatalogSort.valid("anything else").isEmpty()&&"none".equals(TestCatalogSort.effective("none","ping"))&&"name".equals(TestCatalogSort.effective("","name")),"Explicit local sort override");
                require(TestSubscriptions.ProviderInfo.read(new JSONObject()).sortOrder.isEmpty(),"Old sort schema");
                require("body title".equals(local.title)&&"inline notice".equals(local.info.notice)&&local.info.received==0,"Local-file metadata");
                TestProfiles.Result uri=TestProfiles.parse("awg://"+encoded+"#AWG");
                require(uri.rows.size()==1&&uri.profiles.isEmpty()&&"AMNEZIAWG".equals(uri.rows.get(0).protocol),"AWG URI inventory");
            });
            didBind=ctx.bindService(new Intent(ctx,LabVpn.class).setAction("org.vento.xraylab.BIND"),link,Context.BIND_AUTO_CREATE);
            final boolean binding=didBind;
            check("Android VpnService / TUN descriptor", () -> {
                require(binding && bound.await(10,TimeUnit.SECONDS),"VPN service binding failed");
                require(VpnService.prepare(ctx)==null,"VPN app-op not granted");
                try {
                    int fd=vpn.get().openTun();
                    Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
                    LibXray.setAndroidTunFd(fd);
                    require(Integer.toString(fd).equals(LibXray.getAndroidTunFd()),"Go TUN fd mismatch");
                    line("TUN fd established and visible from Go: "+fd);
                    // Let ConnectivityService actually publish this descriptor-only
                    // VPN before closing it. Otherwise a delayed CONNECTED callback
                    // can briefly masquerade as the next traffic fixture's VPN.
                    awaitNetwork(true);
                } finally { vpn.get().closeTun(); awaitNetwork(false); }
            });
            check("Native AAR version", () -> line("Xray version: "+invoke("xrayVersion",null).getString("version")));
            LibXray.registerDialerController(socket -> {
                if (!protectEnabled.get()) return true;
                LabVpn service = vpn.get();
                boolean ok = service != null && service.protect((int)socket);
                if(ok) protectedCount.incrementAndGet();
                return ok;
            });
            check("Actual VPN TUN + VLESS/TCP + HTTP fixture", () -> tunTraffic(vpn.get(),config("vless","tcp",18443,true),false));
            check("Actual VPN TUN + VLESS/XHTTP", () -> tunTraffic(vpn.get(),config("vless","xhttp",18444,true),false));
            check("Actual VPN TUN + VLESS/TCP/REALITY", () -> tunTraffic(vpn.get(),secureConfig("tcp",18446,"reality",true),false));
            check("Actual VPN TUN + VLESS/XHTTP/REALITY", () -> tunTraffic(vpn.get(),secureConfig("xhttp",18447,"reality",true),false));
            check("Actual VPN TUN + VLESS/XHTTP/TLS", () -> tunTraffic(vpn.get(),secureConfig("xhttp",18448,"tls",true),false));
            check("Actual VPN TUN + Hysteria2/QUIC/TLS", () -> tunTraffic(vpn.get(),secureConfig("hysteria",18449,"tls",true),false));
            check("VPN restart after switching transports", () -> tunTraffic(vpn.get(),config("vless","tcp",18443,true),true));
            check("VPN default route after another reconnect", () -> tunTraffic(vpn.get(),config("vless","tcp",18443,true),true));
            check("Dual-stack VPN lifecycle", () -> dnsIpv6Traffic(vpn.get()));
            // No VPN during isolated SOCKS probes; the single callback is now in pass-through mode.
            if(!probeCertDer.isEmpty())check("Isolated authenticated HTTPS GET HEAD with strict certificates and cancellation", () -> isolatedHttpsProbe());
            check("VLESS TCP SOCKS traffic and stop", () -> {
                try { run(config("vless","tcp",18443,false)); request(true); } finally { stop(); }
            });
            check("VLESS XHTTP SOCKS traffic and stop", () -> {
                try { run(config("vless","xhttp",18444,false)); request(true); } finally { stop(); }
            });
            check("VLESS TCP REALITY traffic", () -> {
                try { run(secureConfig("tcp",18446,"reality",false)); request(true); } finally { stop(); }
            });
            check("VLESS XHTTP REALITY traffic", () -> {
                try { run(secureConfig("xhttp",18447,"reality",false)); request(true); } finally { stop(); }
            });
            check("VLESS XHTTP TLS pinned traffic", () -> {
                try { run(secureConfig("xhttp",18448,"tls",false)); request(true); } finally { stop(); }
            });
            check("Hysteria2 QUIC TLS pinned traffic", () -> {
                try { run(secureConfig("hysteria",18449,"tls",false)); request(true); } finally { stop(); }
            });
            check("Core restart after secure transports", () -> {
                try { run(config("vless","tcp",18443,false)); request(true); } finally { stop(); }
            });
            check("Reject invalid config", () -> {
                JSONObject bad=new JSONObject().put("outbounds",new JSONArray().put(new JSONObject().put("protocol","definitely-invalid")));
                JSONObject r=new JSONObject(LibXray.invoke(new JSONObject().put("apiVersion",3).put("method","testXray").put("payload",new JSONObject().put("xrayJson",bad.toString())).toString()));
                require(!r.getBoolean("success"),"Invalid config accepted");
            });
        } catch(Throwable t) { failures++; line("FAIL unexpected: "+t); }
        finally {
            if(vpn.get()!=null) vpn.get().closeTun();
            if(didBind) ctx.unbindService(link);
            Bundle result=new Bundle();
            result.putString("stream","\n"+report.toString()+"FAILURES="+failures+"\n");
            finish(failures==0 ? Activity.RESULT_OK : Activity.RESULT_CANCELED,result);
        }
    }
}

