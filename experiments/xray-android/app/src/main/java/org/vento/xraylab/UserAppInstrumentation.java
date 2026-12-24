package org.vento.xraylab;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.widget.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.*;
import org.json.*;

public final class UserAppInstrumentation extends Instrumentation {
    private static final String UUID="b020a110-e78c-4c64-a819-dfcd29b82ea8";
    private static final String MARKER="VENTO_XRAY_FIXTURE_OK";
    private String key;
    private TestActivity ui;
    private final StringBuilder report=new StringBuilder();
    private int failures=0;
    private interface Step{void run()throws Exception;}
    @Override public void onCreate(Bundle args){super.onCreate(args);key=args.getString("realityKey","");start();}
    private void require(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private void check(String name,Step step){
        try{step.run();report.append("PASS ").append(name).append('\n');}
        catch(Throwable e){failures++;report.append("FAIL ").append(name).append(": ").append(e).append('\n');}
    }
    private void waitFor(java.util.function.BooleanSupplier condition,String message) throws Exception {
        long end=SystemClock.elapsedRealtime()+20000;
        while(SystemClock.elapsedRealtime()<end){if(condition.getAsBoolean())return;SystemClock.sleep(100);}
        throw new AssertionError(message+"; status="+TestVpnService.status);
    }
    private void stopped()throws Exception {
        if(TestVpnService.active||TestVpnService.busy){
            getTargetContext().startService(new Intent(getTargetContext(),TestVpnService.class).setAction(TestVpnService.STOP));
        }
        waitFor(()->!TestVpnService.active&&!TestVpnService.busy,"VPN did not stop");
        ConnectivityManager manager=getTargetContext().getSystemService(ConnectivityManager.class);
        waitFor(()->{
            Network n=manager.getActiveNetwork();
            NetworkCapabilities caps=n==null?null:manager.getNetworkCapabilities(n);
            return caps!=null&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        },"Physical network unavailable after VPN stop");
        SystemClock.sleep(500);
    }
    private void http(String remote,String local) throws Exception {
        try(Socket s=new Socket(java.net.Proxy.NO_PROXY)){
            s.connect(new InetSocketAddress(remote,18080),10000);
            require(InetAddress.getByName(local).equals(s.getLocalAddress()),"Unexpected route "+s.getLocalAddress());
            s.setSoTimeout(10000);
            s.getOutputStream().write("GET /check HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            ByteArrayOutputStream body=new ByteArrayOutputStream();byte[] b=new byte[512];int n;
            while((n=s.getInputStream().read(b))!=-1){body.write(b,0,n);require(body.size()<65536,"HTTP too large");}
            String text=body.toString("UTF-8");
            require(text.startsWith("HTTP/1.0 200 ")&&text.endsWith("\r\n\r\n"+MARKER),"Fixture mismatch");
        }
    }
    private String first(){return "vless://"+UUID+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#Test-TCP";}
    private String second(){return "vless://"+UUID+"@10.0.2.2:18447?encryption=none&type=xhttp&security=reality&sni=fixture.test&fp=chrome&pbk="+key+"&sid=0123456789abcdef&path=%2Ffixture&mode=auto#Test-REALITY";}
    private int count(){AtomicInteger n=new AtomicInteger();runOnMainSync(()->n.set(((Spinner)ui.findViewById(TestActivity.PROFILES_ID)).getCount()));return n.get();}
    private void clickConnect(int selected){runOnMainSync(()->{((Spinner)ui.findViewById(TestActivity.PROFILES_ID)).setSelection(selected);ui.findViewById(TestActivity.CONNECT_ID).performClick();});}
    @Override public void onStart(){
        try{
            check("Import parser VLESS XHTTP/REALITY and HY2",()->{
                TestProfiles.Result r=TestProfiles.parse(first()+"\n"+second()+"\nhy2://fixture-password@10.0.2.2:18449?sni=fixture.test#Test-HY2");
                require(r.profiles.size()==3,"Parser count");
                require("Test-REALITY".equals(r.profiles.get(1).name),"Names/order");
                require("hysteria".equals(r.profiles.get(2).outbound.getString("protocol")),"HY2");
                String base64=android.util.Base64.encodeToString((first()+"\n"+second()).getBytes(StandardCharsets.UTF_8),android.util.Base64.NO_WRAP);
                require(TestProfiles.parse(base64).profiles.size()==2,"Base64 import");
                require(TestProfiles.parse(r.profiles.get(1).outbound.toString()).profiles.size()==1,"JSON roundtrip");
                require(TestProfiles.parse("hy2://password@10.0.2.2:18449?insecure=1").profiles.isEmpty(),"Insecure accepted");
            });
            check("Open real test application and import two profiles",()->{
                Intent i=new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ui=(TestActivity)startActivitySync(i);
                runOnMainSync(()->{
                    ((EditText)ui.findViewById(TestActivity.INPUT_ID)).setText(first()+"\n"+second());
                    ui.findViewById(TestActivity.IMPORT_ID).performClick();
                });
                waitFor(()->count()==2,"UI import failed");
            });
            check("Connect via UI full IPv4 and IPv6 TUN VLESS/TCP",()->{
                require(ui!=null,"No Activity");
                try{
                    clickConnect(0);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"UI VPN failed");
                    http("198.18.0.1","10.78.0.2");http("2001:db8:78::1","fd78::2");
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                } finally {stopped();}
            });
            check("Switch via UI to FULL TUN XHTTP REALITY and disconnect",()->{
                require(ui!=null,"No Activity");
                try{
                    clickConnect(1);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"UI VPN failed");
                    http("198.18.0.1","10.78.0.2");
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                } finally {stopped();}
            });
        } finally {
            if(ui!=null)runOnMainSync(()->ui.finish());
            Bundle b=new Bundle();b.putString("stream","\n"+report+"APP_FAILURES="+failures+"\n");
            finish(failures==0?Activity.RESULT_OK:Activity.RESULT_CANCELED,b);
        }
    }
}
