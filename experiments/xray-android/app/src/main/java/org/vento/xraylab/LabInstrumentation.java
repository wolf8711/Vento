package org.vento.xraylab;

import android.app.Instrumentation;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.ComponentName;
import android.net.VpnService;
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
    private interface Step { void run() throws Exception; }
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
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
        JSONObject user = new JSONObject().put("id", UUID).put("encryption", "none");
        JSONObject remote = new JSONObject().put("address", HOST).put("port", port).put("users", new JSONArray().put(user));
        JSONObject outbound = new JSONObject().put("protocol", protocol)
            .put("settings", new JSONObject().put("vnext", new JSONArray().put(remote))).put("streamSettings",stream);
        JSONObject inbound = tun ? new JSONObject().put("protocol","tun").put("tag","tun-in").put("settings",new JSONObject().put("name","vento-lab").put("mtu",1500)) :
            new JSONObject().put("listen","127.0.0.1").put("port",10808).put("protocol","socks").put("settings",new JSONObject().put("udp",true));
        return new JSONObject().put("log",new JSONObject().put("loglevel","warning")).put("inbounds",new JSONArray().put(inbound)).put("outbounds", new JSONArray().put(outbound));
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
        conn.setConnectTimeout(5000); conn.setReadTimeout(5000);
        try {
            require(conn.getResponseCode()==200,"HTTP status "+conn.getResponseCode());
            try (InputStream in=conn.getInputStream(); ByteArrayOutputStream out=new ByteArrayOutputStream()) {
                byte[] buf=new byte[512]; int n; while((n=in.read(buf))!=-1) out.write(buf,0,n);
                require(MARKER.equals(new String(out.toByteArray(),StandardCharsets.UTF_8)), "Wrong fixture response");
            }
        } finally { conn.disconnect(); }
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
            didBind=ctx.bindService(new Intent(ctx,LabVpn.class).setAction("org.vento.xraylab.BIND"),link,Context.BIND_AUTO_CREATE);
            final boolean binding=didBind;
            check("Android VpnService / TUN descriptor", () -> {
                require(binding && bound.await(10,TimeUnit.SECONDS),"VPN service binding failed");
                require(VpnService.prepare(ctx)==null,"VPN app-op not granted");
                int fd=vpn.get().openTun();
                // Set before the first load of the independently packaged Go runtime.
                Os.setenv("XRAY_TUN_FD",Integer.toString(fd),true);
                line("TUN fd established: "+fd);
            });
            check("Native AAR version", () -> line("Xray version: "+invoke("xrayVersion",null).getString("version")));
            check("Actual VPN TUN + VLESS/TCP + HTTP fixture", () -> {
                require(vpn.get()!=null,"No VPN service");
                AtomicInteger protectedCount=new AtomicInteger();
                LibXray.registerDialerController(fd -> {
                    boolean ok=vpn.get().protect((int)fd);
                    if(ok) protectedCount.incrementAndGet();
                    return ok;
                });
                try { run(config("vless","tcp",18443,true)); request(false); require(protectedCount.get()>0,"No protected core socket"); }
                finally { stop(); }
            });
            if(vpn.get()!=null) vpn.get().closeTun();
            LibXray.registerDialerController(fd -> true); // no VPN during isolated SOCKS probes
            check("VLESS TCP SOCKS traffic and stop", () -> {
                try { run(config("vless","tcp",18443,false)); request(true); } finally { stop(); }
            });
            check("VLESS XHTTP SOCKS traffic and stop", () -> {
                try { run(config("vless","xhttp",18444,false)); request(true); } finally { stop(); }
            });
            check("Core restart after XHTTP", () -> {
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
