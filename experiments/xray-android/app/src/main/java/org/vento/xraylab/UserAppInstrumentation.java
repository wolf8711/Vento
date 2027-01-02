package org.vento.xraylab;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import android.widget.*;
import android.view.View;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.atomic.*;
import org.json.*;

public final class UserAppInstrumentation extends Instrumentation {
    private static final String UUID="b020a110-e78c-4c64-a819-dfcd29b82ea8";
    private static final String MARKER="VENTO_XRAY_FIXTURE_OK";
    private String key,pin,certDer,transportOnly,archivePhase,archiveExpected;
    private boolean leakOnly,leakLockdownOnly,lanOnly,physicalDns,scheduleOnly;
    private int lanPeerUser;
    private UiAutomation qaAutomation;
    private TestActivity ui;
    private final StringBuilder report=new StringBuilder();
    private int failures=0;
    private interface Step{void run()throws Exception;}
    @Override public void onCreate(Bundle args){super.onCreate(args);key=args.getString("realityKey","");pin=args.getString("certPin","");certDer=args.getString("certDer","");transportOnly=args.getString("transportOnly","");leakOnly="true".equals(args.getString("leakOnly",""));leakLockdownOnly="true".equals(args.getString("leakLockdownOnly",""));lanOnly="true".equals(args.getString("lanOnly",""));scheduleOnly="true".equals(args.getString("scheduleOnly",""));archivePhase=args.getString("archivePhase","");archiveExpected=args.getString("archiveExpected","");lanPeerUser=Integer.parseInt(args.getString("lanPeerUser","0"));physicalDns="true".equals(args.getString("physicalDns",""));start();}
    private void require(boolean ok,String message){if(!ok)throw new AssertionError(message);}
    private void check(String name,Step step){
        try{step.run();report.append("PASS ").append(name).append('\n');}
        catch(Throwable e){
            failures++;report.append("FAIL ").append(name).append(": ").append(e).append('\n');
            // CI uses only synthetic profiles; report recent sanitized stage labels,
            // never include the native configuration, endpoint, or subscription URL.
            String[] stages=TestDiagnostics.snapshot().split("\\n");
            for(int i=Math.max(1,stages.length-12);i<stages.length;i++)report.append("  stage ").append(stages[i]).append('\n');
        }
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
    private TestTraffic.Sample trafficReady()throws Exception{
        AtomicReference<TestTraffic.Sample> sampled=new AtomicReference<>();
        waitFor(()->{sampled.set(TestVpnService.trafficSample());return sampled.get()!=null;},"Native TUN counters unavailable");
        return sampled.get();
    }
    private TestTraffic.Sample trafficAdvance(TestTraffic.Sample before,long minimumDown)throws Exception{
        AtomicReference<TestTraffic.Sample> sampled=new AtomicReference<>();
        waitFor(()->{
            TestTraffic.Sample next=TestVpnService.trafficSample();sampled.set(next);
            return next!=null&&next.session==before.session&&next.revision==before.revision&&next.up>before.up
                &&next.down>=before.down&&next.down-before.down>=minimumDown;
        },"Native counters did not measure real TUN payload");
        return sampled.get();
    }
    private void trafficDialogFixture(boolean connected)throws Exception{trafficDialogFixture(connected,null);}
    private void trafficDialogFixture(boolean connected,Runnable action)throws Exception{trafficDialogFixture(connected,false,action);}
    private void trafficDialogFixture(boolean connected,boolean archiveReady,Runnable action)throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.NETWORK_SETTINGS_ID).performClick());
        waitFor(()->{
            AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
                AlertDialog d=ui.networkSettingsForFixture();ready.set(d!=null&&d.isShowing()&&d.findViewById(TestActivity.TRAFFIC_ID)!=null);
            });return ready.get();
        },"Traffic settings button unavailable");
        runOnMainSync(()->ui.networkSettingsForFixture().findViewById(TestActivity.TRAFFIC_ID).performClick());
        try{
            waitFor(()->{
                AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
                    AlertDialog d=ui.trafficForFixture();
                    if(d!=null&&d.isShowing()){
                        TextView measured=d.findViewById(TestActivity.TRAFFIC_TEXT_ID);
                        String line=measured==null?"":measured.getText().toString();
                        ready.set(connected?line.contains("Передано:")&&line.contains("Получено:")&&line.contains("Загрузка:")&&!line.contains("Передано: 0 Б")&&!line.contains("Получено: 0 Б"):line.equals("Статистика недоступна"));
                    }
                });return ready.get();
            },"Actual traffic dialog state missing");
            if(archiveReady)waitFor(()->{
                AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
                    AlertDialog d=ui.trafficForFixture();View delete=d==null?null:d.findViewById(TestActivity.TRAFFIC_ARCHIVE_DELETE_ID);
                    ready.set(delete!=null&&delete.isEnabled());
                });return ready.get();
            },"Archive operation unavailable");
            if(action!=null)runOnMainSync(action);
        }finally{
            runOnMainSync(()->{
                if(ui.trafficForFixture()!=null)ui.trafficForFixture().dismiss();
                if(ui.networkSettingsForFixture()!=null)ui.networkSettingsForFixture().dismiss();
            });
        }
    }
    private void http(String remote,String local) throws Exception {http(remote,local,"/check");}
    private void http(String remote,String local,String path) throws Exception {
        try(Socket s=new Socket(java.net.Proxy.NO_PROXY)){
            s.connect(new InetSocketAddress(remote,18080),10000);
            require(InetAddress.getByName(local).equals(s.getLocalAddress()),"Unexpected route "+s.getLocalAddress());
            s.setSoTimeout(10000);
            s.getOutputStream().write(("GET "+path+" HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            FixtureHttp.requireResponse(s.getInputStream(),MARKER);
        }
    }
    private void singSelectorUdp(String label)throws Exception{
        // Explicit UDP socket, no OS resolver/cache and a distinct test-only query.
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        try(DataOutputStream data=new DataOutputStream(bytes)){
            data.writeShort(0x5634);data.writeShort(0x0100);data.writeShort(1);
            data.writeShort(0);data.writeShort(0);data.writeShort(0);
            for(String part:("sing-selector-"+label+".test").split("\\.")){
                byte[] ascii=part.getBytes(StandardCharsets.US_ASCII);data.writeByte(ascii.length);data.write(ascii);
            }
            data.writeByte(0);data.writeShort(1);data.writeShort(1);
        }
        try(DatagramSocket socket=new DatagramSocket()){
            socket.connect(InetAddress.getByName("198.18.0.53"),53);socket.setSoTimeout(10000);
            require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Sing selector UDP outside TUN");
            byte[] query=bytes.toByteArray();socket.send(new DatagramPacket(query,query.length));
            byte[] response=new byte[512];DatagramPacket packet=new DatagramPacket(response,response.length);socket.receive(packet);
            int n=packet.getLength();
            require(n>query.length&&response[0]==0x56&&response[1]==0x34&&response[3]==(byte)0x80&&response[7]==1,"Sing selector UDP invalid answer");
            require(response[n-4]==(byte)198&&response[n-3]==18&&response[n-2]==0&&response[n-1]==1,"Sing selector UDP response mismatch");
        }
    }
    private void visionPayload()throws Exception{
        try(Socket raw=new Socket(java.net.Proxy.NO_PROXY)){
            raw.connect(new InetSocketAddress("198.18.0.1",18456),10000);
            require(InetAddress.getByName("10.78.0.2").equals(raw.getLocalAddress()),"Vision payload outside TUN");
            raw.setSoTimeout(15000);
            try(javax.net.ssl.SSLSocket tls=(javax.net.ssl.SSLSocket)fixtureTls().createSocket(raw,"198.18.0.1",18456,true)){
                tls.setEnabledProtocols(new String[]{"TLSv1.3"});
                javax.net.ssl.SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);
                tls.startHandshake();require("TLSv1.3".equals(tls.getSession().getProtocol()),"Vision inner TLS version");
                tls.getOutputStream().write("GET /vision-payload HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                tls.getOutputStream().flush();String response=readFixtureText(tls.getInputStream());int body=response.indexOf("\r\n\r\n");
                require(body>=0&&(response.startsWith("HTTP/1.0 200 ")||response.startsWith("HTTP/1.1 200 ")),"Vision payload HTTP status");
                StringBuilder expected=new StringBuilder();for(int i=0;i<16384;i++)expected.append("VENTO_VISION_PAYLOAD_0123456789\n");
                require(expected.toString().equals(response.substring(body+4)),"Vision inner TLS payload mismatch");
            }
        }
    }
    private String readFixtureText(InputStream in)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;
        while((n=in.read(buffer))!=-1){if(out.size()+n>1000000)throw new IOException("Fixture output too large");out.write(buffer,0,n);}
        return new String(out.toByteArray(),StandardCharsets.UTF_8);
    }
    private void captureFixture(String name,int viewId){
        // Synthetic CI screen only. Screenshot failure is recorded in evidence but not a networking failure.
        try{
            runOnMainSync(()->{
                android.view.View v=ui.findViewById(viewId);
                if(v!=null)v.requestRectangleOnScreen(new android.graphics.Rect(0,0,v.getWidth(),v.getHeight()),true);
            });
            waitForIdleSync();SystemClock.sleep(300);
            android.graphics.Bitmap image=getUiAutomation().takeScreenshot();
            if(image==null)return;
            try(FileOutputStream file=new FileOutputStream(new File(getTargetContext().getFilesDir(),name+".png"))){
                image.compress(android.graphics.Bitmap.CompressFormat.PNG,100,file);
            }finally{image.recycle();}
        }catch(Exception ignored){}
    }
    private void measureListFrames()throws Exception {
        // Observe actual Android Window frame timings, not CPU wall-clock estimates.
        java.util.List<Long> frames=java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        AtomicInteger dropped=new AtomicInteger();
        HandlerThread thread=new HandlerThread("vento-test-frame-metrics");thread.start();
        android.view.Window.OnFrameMetricsAvailableListener listener=(window,metrics,lost)->{
            long nanos=metrics.getMetric(android.view.FrameMetrics.TOTAL_DURATION);
            if(nanos>0&&! (metrics.getMetric(android.view.FrameMetrics.FIRST_DRAW_FRAME)==1))frames.add(nanos);
            dropped.addAndGet(lost);
        };
        runOnMainSync(()->ui.getWindow().addOnFrameMetricsAvailableListener(listener,new Handler(thread.getLooper())));
        try{
            for(int i=0;i<6;i++){
                final int next=i%2==0?1:-1;
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    list.smoothScrollBy(next*Math.max(300,list.getHeight()),260);
                });
                SystemClock.sleep(350);
            }
            // Measure actual search redraw and return to the same full provider list.
            runOnMainSync(()->{
                ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick();
                ((EditText)ui.findViewById(TestActivity.SEARCH_ID)).setText("provider-7");
            });
            SystemClock.sleep(250);
            runOnMainSync(()->ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick());
            SystemClock.sleep(250);
        }finally{
            runOnMainSync(()->ui.getWindow().removeOnFrameMetricsAvailableListener(listener));
            thread.quitSafely();thread.join(2000);
        }
        java.util.ArrayList<Long> samples;
        synchronized(frames){samples=new java.util.ArrayList<>(frames);}
        require(samples.size()>=6,"No usable scrolling frame metrics");
        java.util.Collections.sort(samples);
        long p50=samples.get((samples.size()-1)/2)/1_000_000L;
        long p95=samples.get(Math.max(0,(int)Math.ceil(samples.size()*0.95)-1))/1_000_000L;
        long max=samples.get(samples.size()-1)/1_000_000L;
        long slow=samples.stream().filter(n->n>32_000_000L).count();
        report.append("FRAME_METRICS list frames=").append(samples.size()).append(" p50_ms=").append(p50)
            .append(" p95_ms=").append(p95).append(" max_ms=").append(max).append(" over32ms=").append(slow)
            .append(" dropped_callbacks=").append(dropped.get()).append('\n');
        require(count()==1500,"Frame measurement changed list content");
    }
    private javax.net.ssl.SSLSocketFactory fixtureTls()throws Exception{
        byte[] der=android.util.Base64.decode(certDer,android.util.Base64.DEFAULT);
        java.security.cert.Certificate cert=java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        java.security.KeyStore trust=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        trust.load(null,null);trust.setCertificateEntry("fixture",cert);
        javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
        javax.net.ssl.SSLContext context=javax.net.ssl.SSLContext.getInstance("TLS");context.init(null,tm.getTrustManagers(),null);
        return context.getSocketFactory();
    }
    private String first(){return "vless://"+UUID+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#Test-TCP";}
    private String second(){return "vless://"+UUID+"@10.0.2.2:18447?encryption=none&type=xhttp&security=reality&sni=fixture.test&fp=chrome&pbk="+key+"&sid=0123456789abcdef&path=%2Ffixture&mode=auto#Test-REALITY";}
    private String vless(int port,String query,String name){return "vless://"+UUID+"@10.0.2.2:"+port+"?encryption=none&"+query+"#"+name;}
    private String b64(String text){return android.util.Base64.encodeToString(text.getBytes(StandardCharsets.UTF_8),android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);}
    private String[] extended()throws Exception{
        String tls="&security=tls&sni=fixture.test&pinSHA256="+pin;
        return new String[]{
            vless(18444,"type=xhttp&security=none&path=%2Ffixture","XHTTP"),
            vless(18446,"type=tcp&security=reality&sni=fixture.test&fp=chrome&pbk="+key+"&sid=0123456789abcdef","TCP-REALITY"),
            vless(18448,"type=xhttp&path=%2Ffixture"+tls,"XHTTP-TLS"),
            "hy2://fixture-password@10.0.2.2:18449?sni=fixture.test&pinSHA256="+pin+"#Hysteria2",
            vless(18450,"type=ws&path=%2Ffixture"+tls,"WS-TLS"),
            vless(18451,"type=grpc&serviceName=fixture&alpn=h2"+tls,"gRPC-TLS"),
            "vmess://"+b64(new JSONObject().put("v","2").put("ps","VMess").put("add","10.0.2.2").put("port","18452").put("id",UUID).put("aid","0").put("scy","auto").put("net","tcp").put("type","none").toString()),
            "trojan://fixture-password@10.0.2.2:18453?type=tcp&security=tls&sni=fixture.test&pinSHA256="+pin+"#Trojan",
            "ss://"+b64("aes-256-gcm:fixture:password")+"@10.0.2.2:18454#Shadowsocks",
            "ss://"+b64("2022-blake3-aes-128-gcm:"+android.util.Base64.encodeToString("fixture-key-1234".getBytes(StandardCharsets.US_ASCII),android.util.Base64.NO_WRAP))+"@10.0.2.2:18455#Shadowsocks-2022",
            vless(18457,"type=httpupgrade&host=fixture.test&path=%2Ffixture"+tls,"HTTPUpgrade-TLS")
        };
    }
    private void setFragmentPreference(boolean enabled)throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.NETWORK_SETTINGS_ID).performClick());
        waitFor(()->{
            AtomicBoolean ready=new AtomicBoolean();
            runOnMainSync(()->{AlertDialog d=ui.networkSettingsForFixture();ready.set(d!=null&&d.isShowing()&&d.findViewById(TestActivity.FRAGMENT_ID)!=null);});
            return ready.get();
        },"Network settings dialog not visible");
        runOnMainSync(()->{
            AlertDialog d=ui.networkSettingsForFixture();
            ((CheckBox)d.findViewById(TestActivity.FRAGMENT_ID)).setChecked(enabled);
            d.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
        });
        // AlertDialog dispatches its button listener and dismissal via the
        // main Handler after performClick returns. Wait for the real UI save,
        // not an intermediate value from before its callback.
        waitFor(()->{
            AtomicBoolean saved=new AtomicBoolean();
            runOnMainSync(()->{
                AlertDialog d=ui.networkSettingsForFixture();
                saved.set((d==null||!d.isShowing())&&TestVpnService.fragmentEnabled(getTargetContext())==enabled);
            });
            return saved.get();
        },"Fragment preference not saved after dialog dismissal");
    }
    private void setScheduleForFixture(boolean enabled,int choice)throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.NETWORK_SETTINGS_ID).performClick());
        waitFor(()->{
            AtomicBoolean ready=new AtomicBoolean();
            runOnMainSync(()->{AlertDialog d=ui.networkSettingsForFixture();ready.set(d!=null&&d.isShowing()&&d.findViewById(TestActivity.REFRESH_ENABLED_ID)!=null);});
            return ready.get();
        },"Refresh settings dialog not visible");
        runOnMainSync(()->{
            AlertDialog d=ui.networkSettingsForFixture();
            ((CheckBox)d.findViewById(TestActivity.REFRESH_ENABLED_ID)).setChecked(enabled);
            ((Spinner)d.findViewById(TestActivity.REFRESH_INTERVAL_ID)).setSelection(choice);
            d.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
        });
        android.app.job.JobScheduler scheduler=getTargetContext().getSystemService(android.app.job.JobScheduler.class);
        waitFor(()->{
            TestRefreshSchedule.Config config=TestRefreshSchedule.read(getTargetContext());
            android.app.job.JobInfo job=scheduler.getPendingJob(TestRefreshSchedule.JOB_ID);
            return config.enabled==enabled&&config.interval==TestRefreshSchedule.INTERVALS[choice]
                &&(enabled?job!=null&&job.isPeriodic()&&job.isPersisted()&&job.getIntervalMillis()==config.interval
                    &&job.getExtras().getLong("generation",-1)==config.generation
                    &&job.getExtras().getLong("interval",-1)==config.interval:job==null);
        },"Framework schedule did not match persisted UI option");
    }
    private void setSourceRefreshForFixture(int group,boolean enabled)throws Exception{
        setSourceRefreshForFixture(group,enabled,-1);
    }
    private void setSourceRefreshForFixture(int group,boolean enabled,int minimumChoice)throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.SOURCE_REFRESH_ID).performClick());
        waitFor(()->{
            AtomicBoolean ready=new AtomicBoolean();
            runOnMainSync(()->{AlertDialog d=ui.sourceRefreshDialogForFixture();ready.set(d!=null&&d.isShowing()&&d.findViewById(TestActivity.SOURCE_REFRESH_CHECK_ID)!=null);});
            return ready.get();
        },"Source auto-refresh dialog not visible");
        runOnMainSync(()->{
            AlertDialog d=ui.sourceRefreshDialogForFixture();
            ((CheckBox)d.findViewById(TestActivity.SOURCE_REFRESH_CHECK_ID)).setChecked(enabled);
            if(minimumChoice>=0)((Spinner)d.findViewById(TestActivity.SOURCE_REFRESH_MINIMUM_ID)).setSelection(minimumChoice);
            d.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
        });
        waitFor(()->{
            AtomicBoolean ready=new AtomicBoolean();
            runOnMainSync(()->ready.set(ui.findViewById(TestActivity.SOURCE_REFRESH_ID).isEnabled()));
            return ready.get();
        },"Source auto-refresh preference not saved");
        TestSubscriptions.Group saved=TestSubscriptions.snapshot(getTargetContext()).groups.get(group);
        require(saved.autoRefresh==enabled&&(minimumChoice<0||saved.refreshMinimumMs==TestRefreshTiming.SOURCE_MINIMUMS[minimumChoice]),"Stored source preference mismatch");
    }
    private void forceRefreshJob()throws Exception{
        String output=shell("cmd jobscheduler run -f "+getTargetContext().getPackageName()+" "+TestRefreshSchedule.JOB_ID);
        require(output.contains("Running job")&&!output.contains("Error"),"Framework job not started: "+output);
    }
    private void connectAndCheck(int index)throws Exception{
        try{
            clickConnect(index);
            waitFor(()->TestVpnService.active&&!TestVpnService.busy,"UI VPN failed");
            http("198.18.0.1","10.78.0.2");
            http("198.18.0.1","10.78.0.2");
            runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
        } finally {stopped();}
    }
    private int groups(){AtomicInteger n=new AtomicInteger();runOnMainSync(()->n.set(((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getCount()));return n.get();}
    private void selectGroup(int index,int servers)throws Exception{runOnMainSync(()->((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).setSelection(index));waitFor(()->{AtomicInteger chosen=new AtomicInteger();runOnMainSync(()->chosen.set(((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()));return chosen.get()==index&&count()==servers;},"Wrong selected subscription");SystemClock.sleep(120);}
    private boolean importReady(){AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->ready.set(ui.importReadyForTest()));return ready.get();}
    private void paste(String body)throws Exception{
        waitFor(()->importReady(),"Import not ready");runOnMainSync(()->ui.pasteForTest(body,false));
    }
    private void pasteCompared(String body)throws Exception{
        waitFor(()->importReady(),"Import not ready");runOnMainSync(()->ui.pasteForTest(body,true));
    }
    private int lastImportRequests(){
        String log=TestDiagnostics.snapshot();
        int start=Math.max(log.lastIndexOf("IMPORT_START"),log.lastIndexOf("REFRESH_START"));
        return start<0?0:log.substring(start).split("FETCH_HTTP code=",-1).length-1;
    }
    private int count(){AtomicInteger n=new AtomicInteger();runOnMainSync(()->n.set(((ListView)ui.findViewById(TestActivity.PROFILES_ID)).getCount()));return n.get();}
    private void clickConnect(int selected){runOnMainSync(()->{ui.selectProfile(selected,true);ui.findViewById(TestActivity.CONNECT_ID).performClick();});}
    private static boolean emulatorFixture(){return Build.FINGERPRINT.contains("generic")||Build.FINGERPRINT.contains("sdk_gphone")||"ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE);}
    private void transportFixture() throws Exception {
        require(emulatorFixture(),"Fixture only on emulator");
        require("wifi".equals(transportOnly)||"cellular".equals(transportOnly),"Unknown fixture transport");
        boolean mobile="cellular".equals(transportOnly);
        ConnectivityManager manager=getTargetContext().getSystemService(ConnectivityManager.class);
        int expected=mobile?NetworkCapabilities.TRANSPORT_CELLULAR:NetworkCapabilities.TRANSPORT_WIFI;
        waitFor(()->{
            Network n=manager.getActiveNetwork();
            NetworkCapabilities c=n==null?null:manager.getNetworkCapabilities(n);
            return c!=null&&c.hasTransport(expected)&&!c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                &&!c.hasTransport(mobile?NetworkCapabilities.TRANSPORT_WIFI:NetworkCapabilities.TRANSPORT_CELLULAR);
        },"Requested actual physical transport unavailable");
        Network original=manager.getActiveNetwork();
        SystemClock.sleep(700);
        require(original.equals(manager.getActiveNetwork()),"Physical transport was unstable");
        ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitFor(()->importReady(),"Initial encrypted store not ready");
        require(groups()==0,"Fixture requires empty synthetic store");
        paste(first().replace("#Test-TCP","#Other-subscription"));
        waitFor(()->groups()==1&&count()==1&&importReady(),"Other subscription");
        String ordinary=first().replace("#Test-TCP","#Ordinary");
        String lte=vless(18448,"type=xhttp&path=%2Ffixture&security=tls&sni=fixture.test&pinSHA256="+pin,"LTE-fixture");
        paste(ordinary+"\n"+lte);
        waitFor(()->groups()==2&&count()==2&&importReady(),"Selected subscription");
        selectGroup(1,2);
        // Deliberately select the wrong category manually; AUTO must ignore it.
        runOnMainSync(()->ui.selectProfile(mobile?0:1,true));
        javax.net.ssl.SSLSocketFactory trust=fixtureTls();
        try {
            runOnMainSync(()->{
                ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://lan-vpn.test:18456/auto204"),trust,current);
                ui.findViewById(TestActivity.AUTO_ID).performClick();
            });
            waitFor(()->TestVpnService.active&&!TestVpnService.busy,"AUTO did not find actual HTTPS");
            int index=mobile?1:0;
            require(TestVpnService.autoSelected==index,"AUTO picked wrong category");
            String log=TestDiagnostics.snapshot();
            require(log.contains("AUTO_START eligible=1 mobile="+(mobile?1:0)+" fallback=0"),"AUTO eligibility did not match actual network");
            require(log.contains("VPN_NATIVE_FLOW_OK")&&log.contains("VPN_PROTECTED_DNS_OK"),"Native witnessed TCP DNS and HTTPS missing");
            waitFor(()->TestDiagnostics.snapshot().contains("AUTO_ACCEPT attempts=1 index="+index),"AUTO did not verify selected category");
            TestTraffic.Sample counterBefore=trafficReady();
            http("198.18.0.1","10.78.0.2");
            trafficAdvance(counterBefore,MARKER.length());
            report.append("TUN_TRAFFIC_TRANSPORT_PASS transport=").append(transportOnly).append(" measured=1\n");
            // Service state and real peer acceptance precede the asynchronous Activity
            // status broadcast. Wait for the actual selected row and rendered timer, rather
            // than crashing the instrumented app's main thread before UI dispatch.
            String name=mobile?"LTE-fixture":"Ordinary";
            waitFor(()->{
                AtomicBoolean ready=new AtomicBoolean();
                runOnMainSync(()->{
                    TextView session=ui.findViewById(TestActivity.SESSION_ID);
                    ready.set(ui.selectedProfileIndex()==index&&session.getVisibility()==android.view.View.VISIBLE
                        &&session.getText().toString().startsWith(name+" · "));
                });
                return ready.get();
            },"Actual AUTO selected row or connected label not rendered");
            report.append("TRANSPORT_UI_READY transport=").append(transportOnly)
                .append(" eligible=1 selected=").append(index).append(" verifiedTLS204=1\n");
            captureFixture("auto-"+transportOnly+"-ui",TestActivity.AUTO_ID);
        }finally{
            stopped();
            runOnMainSync(()->ui.autoProbeForTest=null);
        }
    }
    private volatile String lanToken="";
    private final AtomicReference<String> lanAck=new AtomicReference<>("");
    private final BroadcastReceiver lanReceiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){
            if(lanToken.equals(i.getStringExtra("token"))&&i.getIntExtra("uid",-1)>0&&i.getIntExtra("uid",-1)!=android.os.Process.myUid())
                lanAck.set(i.getStringExtra("stage"));
        }
    };
    private void beginLanProbe(String mode,TestLanShare.Info info){
        lanToken=java.util.UUID.randomUUID().toString();lanAck.set("");
        // Explicit independent disposable QA package, never a product credential export path.
        if(lanPeerUser>0){
            // A full secondary emulator user is outside the owner user's VPN UID
            // range. This is still a guest-local peer, not a physical second phone.
            // Synthetic transient fixture credentials only; never print command.
            String command="am broadcast --user "+lanPeerUser+" -f 0x20 -n com.vento.leakprobe/.LanProbeReceiver"
                +" --es mode "+mode+" --es token "+lanToken+" --es address "+info.endpoint.address.getHostAddress()
                +" --ei port "+info.port+" --es user "+info.user+" --es password "+info.password+" --es certDer "+certDer;
            Thread dispatch=new Thread(()->{try{shell(command);}catch(Exception ignored){}},"lan-secondary-fixture");
            dispatch.setDaemon(true);dispatch.start();
        }else{
            Intent probe=new Intent().setComponent(new ComponentName("com.vento.leakprobe","com.vento.leakprobe.LanProbeReceiver"))
                .addFlags(Intent.FLAG_RECEIVER_FOREGROUND)
                .putExtra("mode",mode).putExtra("token",lanToken).putExtra("address",info.endpoint.address.getHostAddress())
                .putExtra("port",info.port).putExtra("user",info.user).putExtra("password",info.password).putExtra("certDer",certDer);
            getTargetContext().sendBroadcast(probe);
        }
    }
    private String lanStage(){
        if(lanPeerUser<=0)return lanAck.get();
        try{
            String log=shell("logcat -d -s VentoLanQA:I");
            java.util.regex.Matcher m=java.util.regex.Pattern.compile("ack token="+java.util.regex.Pattern.quote(lanToken)+" stage=(ready|pass|fail) uid=([0-9]+)").matcher(log);
            while(m.find())if(Integer.parseInt(m.group(2))/100000==lanPeerUser)lanAck.set(m.group(1));
        }catch(Exception ignored){}
        return lanAck.get();
    }
    private void lanProbeResult(String mode)throws Exception{
        waitFor(()->"pass".equals(lanStage())||"fail".equals(lanStage()),"Independent LAN "+mode+" timed out");
        require("pass".equals(lanStage()),"Independent LAN "+mode+" failed");
    }
    private void lanStartVerified()throws Exception{
        javax.net.ssl.SSLSocketFactory trust=fixtureTls();
        runOnMainSync(()->{
            ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
            ui.findViewById(TestActivity.AUTO_ID).performClick();
        });
        waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.lanAvailable(),"VPN not verified for LAN");
        require(TestVpnService.lanInfo()==null,"LAN restarted without opt-in");
    }
    private TestLanShare.Info lanEnableUi()throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.LAN_ID).performClick());
        waitFor(()->{AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
            AlertDialog d=ui.lanSetupForFixture();ready.set(d!=null&&d.isShowing()&&d.getButton(DialogInterface.BUTTON_POSITIVE)!=null);
        });return ready.get();},"LAN setup not displayed");
        runOnMainSync(()->ui.lanSetupForFixture().getButton(DialogInterface.BUTTON_POSITIVE).performClick());
        waitFor(()->TestVpnService.lanInfo()!=null,"LAN listener did not start");
        TestLanShare.Info info=TestVpnService.lanInfo();
        require(info!=null&&!info.endpoint.address.isAnyLocalAddress()&&info.endpoint.present()
            &&info.password.length()>=24&&!TestLanShare.publicDestination(info.endpoint.address),"Invalid LAN bind/auth");
        waitFor(()->{AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
            AlertDialog d=ui.lanInfoForFixture();ready.set(d!=null&&d.isShowing()&&d.getWindow()!=null
                &&(d.getWindow().getAttributes().flags&android.view.WindowManager.LayoutParams.FLAG_SECURE)!=0);
        });return ready.get();},"Secure LAN credentials dialog absent");
        runOnMainSync(()->ui.lanInfoForFixture().getButton(DialogInterface.BUTTON_POSITIVE).performClick());
        return info;
    }
    private void lanFixture()throws Exception{
        require(emulatorFixture(),"Fixture only on emulator");
        qaAutomation=getUiAutomation();
        require(lanPeerUser>=0&&lanPeerUser<100,"Unexpected fixture user");
        report.append("LAN_QA_PEER_USER=").append(lanPeerUser).append('\n');
        IntentFilter filter=new IntentFilter("org.vento.leakprobe.LAN_ACK");
        if(Build.VERSION.SDK_INT>=33)getTargetContext().registerReceiver(lanReceiver,filter,Context.RECEIVER_EXPORTED);
        else getTargetContext().registerReceiver(lanReceiver,filter);
        try{
            ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->importReady(),"Initial encrypted store");
            require(groups()==0&&!TestVpnService.lanAvailable()&&TestVpnService.lanInfo()==null,"LAN must default OFF");
            paste(first().replace("#Test-TCP","#LAN-QA-ordinary"));
            waitFor(()->groups()==1&&count()==1&&importReady(),"LAN fixture import");
            lanStartVerified();
            require(!TestLanShare.endpoints(getTargetContext()).isEmpty(),"Actual WiFi LAN endpoint unavailable");
            TestLanShare.Info info=lanEnableUi();
            beginLanProbe("negative",info);lanProbeResult("authentication, UDP/private SSRF and malformed");
            report.append("LAN_QA_NEGATIVE_PASS noauth wrongpass udp private_ip private_dns http_auth malformed\n");
            beginLanProbe("good",info);lanProbeResult("SOCKS and HTTP TLS");
            report.append("LAN_QA_TLS_PASS socks5=1 http_connect=1 independent_uid=1\n");
            require(!TestDiagnostics.snapshot().contains(info.password),"LAN credential in diagnostics");
            beginLanProbe("hold",info);
            waitFor(()->"ready".equals(lanStage())||"fail".equals(lanStage()),"Independent held TCP unavailable");
            require("ready".equals(lanStage()),"Independent held TCP failed");
            runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
            waitFor(()->TestVpnService.lanInfo()==null,"LAN still active after VPN stop");
            lanProbeResult("hold closed and new connection rejected after VPN stop");
            stopped();
            report.append("LAN_QA_STOP_PASS held_closed new_rejected no_credential_log\n");
            lanStartVerified();
            TestLanShare.Info core=lanEnableUi();
            require(!core.password.equals(info.password),"LAN reused password");
            beginLanProbe("hold-core",core);
            waitFor(()->"ready".equals(lanStage())||"fail".equals(lanStage()),"Core-loss held TCP unavailable");
            require("ready".equals(lanStage())&&TestVpnService.stopCoreForLanFixture(),"Core-loss fixture start failed");
            waitFor(()->TestVpnService.lanInfo()==null,"LAN listener survived native core death");
            lanProbeResult("native core death held TCP closed");
            beginLanProbe("closed",core);lanProbeResult("new connection rejected after native core death");
            require(TestVpnService.active,"Core-loss fixture did not hold Java TUN state");
            stopped();
            report.append("LAN_QA_CORE_LOSS_PASS held_closed java_tun_held no_restart\n");
            lanStartVerified();
            TestLanShare.Info second=lanEnableUi();
            require(!second.password.equals(core.password),"LAN reused password");
            beginLanProbe("hold",second);
            waitFor(()->"ready".equals(lanStage())||"fail".equals(lanStage()),"Interface-loss held TCP unavailable");
            require("ready".equals(lanStage()),"Interface-loss held TCP failed");
            shell("svc wifi disable");
            waitFor(()->TestVpnService.lanInfo()==null,"LAN listener survived interface loss");
            lanProbeResult("interface-loss held TCP closed");
            shell("svc wifi enable");stopped();
            waitFor(()->!TestLanShare.endpoints(getTargetContext()).isEmpty(),"WiFi did not return");
            require(TestVpnService.lanInfo()==null,"LAN re-enabled after interface return");
            beginLanProbe("closed",second);lanProbeResult("old port after interface return");
            report.append("LAN_QA_LOSS_PASS held_closed no_restart rotated_password\n");
        }finally{
            TestVpnService.stopLan();
            try{shell("svc wifi enable");}catch(Exception ignored){}
            stopped();
            if(ui!=null)runOnMainSync(()->ui.autoProbeForTest=null);
            getTargetContext().unregisterReceiver(lanReceiver);
        }
    }
    private static final class RunningProbe {
        final String phase,token;
        final java.util.concurrent.CountDownLatch begin=new java.util.concurrent.CountDownLatch(1),end=new java.util.concurrent.CountDownLatch(1);
        RunningProbe(String phase,String token){this.phase=phase;this.token=token;}
    }
    private final java.util.concurrent.ConcurrentHashMap<String,RunningProbe> probeAcks=new java.util.concurrent.ConcurrentHashMap<>();
    private final BroadcastReceiver probeReceiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent intent){
            String token=intent.getStringExtra("token");if(token==null)return;RunningProbe p=probeAcks.get(token);
            if(p==null||!p.phase.equals(intent.getStringExtra("phase")))return;
            if("begin".equals(intent.getStringExtra("stage")))p.begin.countDown();
            else if("end".equals(intent.getStringExtra("stage")))p.end.countDown();
        }
    };
    private String shell(String command)throws IOException{
        ParcelFileDescriptor fd=qaAutomation.executeShellCommand(command);
        try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(fd)){
            ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;
            while((n=in.read(buffer))!=-1)out.write(buffer,0,n);
            return out.toString("UTF-8");
        }
    }
    private RunningProbe beginIndependent(String phase,int port,int duration,boolean sticky)throws Exception{
        String token=java.util.UUID.randomUUID().toString();
        RunningProbe running=new RunningProbe(phase,token);probeAcks.put(token,running);
        Intent intent=new Intent().setComponent(new ComponentName("com.vento.leakprobe","com.vento.leakprobe.ProbeReceiver"))
            .addFlags(Intent.FLAG_RECEIVER_FOREGROUND).putExtra("phase",phase).putExtra("port",port)
            .putExtra("duration",duration).putExtra("sticky",sticky).putExtra("token",token)
            .putExtra("ackPackage",getTargetContext().getPackageName());
        getTargetContext().sendBroadcast(intent);
        require(running.begin.await(10,java.util.concurrent.TimeUnit.SECONDS),"Independent sender BEGIN missing");
        return running;
    }
    private void finishIndependent(RunningProbe running)throws Exception{
        try{
            require(running.end.await(14,java.util.concurrent.TimeUnit.SECONDS),"Independent sender END missing");
            require(shell("logcat -d -s VentoLeakClient:I").contains("END phase="+running.phase+" "),"Independent receiver END log missing");
        }finally{probeAcks.remove(running.token);}
    }
    private void independentProbe(String phase,int port)throws Exception{
        finishIndependent(beginIndependent(phase,port,2500,false));
    }
    private void readyPhase(int index,String startPhase,int startPort,String readyPhase,int readyPort)throws Exception{
        RunningProbe continuous=beginIndependent(startPhase,startPort,6500,true);
        // Existing sockets begin before startup. Fresh sockets continue throughout.
        SystemClock.sleep(180);
        clickConnect(index);
        long limit=SystemClock.elapsedRealtime()+15000;
        while(SystemClock.elapsedRealtime()<limit&&(!TestVpnService.active||TestVpnService.busy))SystemClock.sleep(10);
        require(TestVpnService.active&&!TestVpnService.busy,"Manual route never ready");
        long ready=TestVpnService.connectedAtElapsed;
        report.append("READY_PHASE=").append(startPhase).append(" elapsed_ms=").append(ready)
            .append(" wall_ms=").append(System.currentTimeMillis()-(SystemClock.elapsedRealtime()-ready)).append('\n');
        RunningProbe first=beginIndependent(readyPhase,readyPort,1800,false);
        finishIndependent(first);finishIndependent(continuous);
        require(TestVpnService.active&&ready==TestVpnService.connectedAtElapsed,"TUN dropped across startup probes");
    }
    private void leakFixture()throws Exception{
        require(emulatorFixture(),"Fixture only on emulator");
        ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitFor(()->importReady(),"Initial isolated store not ready");require(groups()==0,"Fixture requires empty store");
        independentProbe("baseline",39100);
        String[] links={vless(39081,"type=tcp&security=none","Local-VLESS"),"ss://"+b64("aes-128-gcm:qa-local-password")+"@10.0.2.2:39082#Local-SS",vless(39083,"type=tcp&security=none","Unreachable")};
        String[] phases={"vless","shadowsocks","dead"};int[] ports={39109,39110,39103};
        paste(String.join("\n",links));waitFor(()->groups()==1&&count()==3&&importReady(),"Leak fixture import");
        for(int i=0;i<links.length;i++){
            try{
                if(i==0)readyPhase(i,"starting",39112,"firstready",39113);
                else clickConnect(i);
                waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Manual TUN did not start");
                long session=TestVpnService.connectedAtElapsed;
                ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                require(TestVpnService.ownVpn(cm)!=null,"Not own dual-stack VPN");
                runOnMainSync(()->{
                    require(!ui.findViewById(TestActivity.AUTO_ID).isEnabled(),"Implicit AUTO can replace active TUN");
                    require(!ui.findViewById(TestActivity.UPDATE_ID).isEnabled(),"Subscription update enabled during VPN");
                    require(!ui.findViewById(TestActivity.PING_ID).isEnabled(),"Direct TCP ping enabled during VPN");
                });
                independentProbe(phases[i],ports[i]);
                require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&TestVpnService.ownVpn(cm)!=null,"TUN dropped during independent traffic");
                if(i==0){
                    require(TestVpnService.invalidProtectForFixture(),"Invalid descriptor unexpectedly protected");
                    waitFor(()->TestVpnService.active&&TestVpnService.status.contains("TUN заблокирован"),"Protection failure did not retain blocked TUN");
                    require(TestVpnService.ownVpn(cm)==null&&TestVpnService.matchesVpn(cm,cm.getActiveNetwork()),"Blocked TUN is not retained or still treated as verified");
                    independentProbe("protectfail",39111);
                    require(TestVpnService.active&&TestVpnService.matchesVpn(cm,cm.getActiveNetwork()),"Protection failure released TUN");
                }
            }finally{stopped();}
        }
        independentProbe("off",39105);
    }
    private java.util.ArrayList<android.view.accessibility.AccessibilityNodeInfo> visibleNodes(){
        java.util.ArrayList<android.view.accessibility.AccessibilityNodeInfo> nodes=new java.util.ArrayList<>();
        android.view.accessibility.AccessibilityNodeInfo root=qaAutomation.getRootInActiveWindow();
        if(root!=null){nodes.add(root);for(int i=0;i<nodes.size()&&nodes.size()<3000;i++){
            android.view.accessibility.AccessibilityNodeInfo item=nodes.get(i);
            for(int j=0;j<item.getChildCount();j++){android.view.accessibility.AccessibilityNodeInfo child=item.getChild(j);if(child!=null)nodes.add(child);}
        }}
        return nodes;
    }
    private android.view.accessibility.AccessibilityNodeInfo waitNode(java.util.function.Predicate<android.view.accessibility.AccessibilityNodeInfo> match,String label)throws Exception{
        AtomicReference<android.view.accessibility.AccessibilityNodeInfo> found=new AtomicReference<>();
        waitFor(()->{
            for(android.view.accessibility.AccessibilityNodeInfo node:visibleNodes())if(match.test(node)){found.set(node);return true;}
            return false;
        },"System Settings node absent: "+label);
        return found.get();
    }
    private static String textOf(CharSequence value){return value==null?"":value.toString();}
    private void tapNode(android.view.accessibility.AccessibilityNodeInfo node)throws Exception{
        require(node!=null,"Missing Settings action");
        if(node.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK))return;
        android.graphics.Rect bounds=new android.graphics.Rect();node.getBoundsInScreen(bounds);
        require(!bounds.isEmpty(),"Settings action bounds missing");
        long now=SystemClock.uptimeMillis();
        android.view.MotionEvent down=android.view.MotionEvent.obtain(now,now,android.view.MotionEvent.ACTION_DOWN,bounds.centerX(),bounds.centerY(),0);
        android.view.MotionEvent up=android.view.MotionEvent.obtain(now,now+30,android.view.MotionEvent.ACTION_UP,bounds.centerX(),bounds.centerY(),0);
        down.setSource(android.view.InputDevice.SOURCE_TOUCHSCREEN);up.setSource(android.view.InputDevice.SOURCE_TOUCHSCREEN);
        try{require(qaAutomation.injectInputEvent(down,true)&&qaAutomation.injectInputEvent(up,true),"Settings tap failed");}finally{down.recycle();up.recycle();}
    }
    private android.view.accessibility.AccessibilityNodeInfo findSwitch(android.view.accessibility.AccessibilityNodeInfo node){
        if(node==null)return null;
        if("android.widget.Switch".equals(textOf(node.getClassName())))return node;
        for(int i=0;i<node.getChildCount();i++){android.view.accessibility.AccessibilityNodeInfo child=findSwitch(node.getChild(i));if(child!=null)return child;}
        return null;
    }
    private void toggleAndroidVpnOption(String label)throws Exception{
        android.view.accessibility.AccessibilityNodeInfo row=waitNode(n->label.equals(textOf(n.getText())),label);
        android.view.accessibility.AccessibilityNodeInfo sw=null;
        for(int i=0;i<5&&row!=null&&sw==null;i++){sw=findSwitch(row);row=row.getParent();}
        require(sw!=null,"System switch absent: "+label);
        if(!sw.isChecked()){
            tapNode(sw);SystemClock.sleep(350);
            for(android.view.accessibility.AccessibilityNodeInfo node:visibleNodes())if("android:id/button1".equals(node.getViewIdResourceName())){
                String t=textOf(node.getText()).toLowerCase(java.util.Locale.ROOT);
                if(java.util.Arrays.asList("ok","allow","confirm","turn on").contains(t)){tapNode(node);break;}
            }
        }
    }
    private void enableAndroidLockdown()throws Exception{
        shell("am start -W -a android.settings.VPN_SETTINGS");
        android.view.accessibility.AccessibilityNodeInfo name=waitNode(n->"Vento Xray TEST Safety".equals(textOf(n.getText())),"Vento Xray TEST Safety");
        android.graphics.Rect center=new android.graphics.Rect();name.getBoundsInScreen(center);
        android.view.accessibility.AccessibilityNodeInfo gear=null;int distance=Integer.MAX_VALUE;
        for(android.view.accessibility.AccessibilityNodeInfo n:visibleNodes()){
            String desc=textOf(n.getContentDescription());
            if(!"com.android.settings:id/settings_button".equals(n.getViewIdResourceName())&&!"Settings".equals(desc)&&!desc.contains("Settings for Vento Xray TEST Safety"))continue;
            android.graphics.Rect rect=new android.graphics.Rect();n.getBoundsInScreen(rect);
            int d=Math.abs(rect.centerY()-center.centerY());
            if(d<distance){distance=d;gear=n;}
        }
        tapNode(gear);toggleAndroidVpnOption("Always-on VPN");toggleAndroidVpnOption("Block connections without VPN");
    }
    private void lockdownFixture()throws Exception{
        require(emulatorFixture(),"Fixture only on emulator");
        require(groups()==1&&count()==3&&importReady(),"Lockdown fixture catalog unavailable");
        // Start a real independent foreground QA service while VPN and lockdown
        // are OFF, and establish sticky TCP/UDP sockets before system settings.
        Intent launch=new Intent().setComponent(new ComponentName("com.vento.leakprobe","com.vento.leakprobe.ProbeReceiver$ProbeHome"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra("longPhase","locktransition").putExtra("port",39120).putExtra("duration",60000);
        getTargetContext().startActivity(launch);
        waitFor(()->{
            try{
                String logs=shell("logcat -d -s VentoLeakClient:I");
                return logs.contains("BEGIN phase=locktransition ")&&logs.contains("phase=locktransition kind=stickyudp6 seq=1");
            }catch(IOException e){return false;}
        },"Old IPv6 UDP socket did not begin before Android setting change");
        // The same Instrumentation UI automation operates the actual Android
        // Settings, never hidden writes and never a second force-stopping run.
        enableAndroidLockdown();
        long until=SystemClock.elapsedRealtime()+15000;
        boolean configured=false;
        while(SystemClock.elapsedRealtime()<until){
            if(getTargetContext().getPackageName().equals(shell("settings get secure always_on_vpn_app").trim())&&"1".equals(shell("settings get secure always_on_vpn_lockdown").trim())){configured=true;break;}
            SystemClock.sleep(150);
        }
        require(configured,"Actual Android lockdown settings were not enabled");
        long lockAt=SystemClock.elapsedRealtime();
        report.append("OS_LOCKDOWN_SETTINGS_CONFIRMED\n");
        report.append("LOCK_CONFIRMED_PHASE=locktransition elapsed_ms=").append(lockAt)
            .append(" wall_ms=").append(System.currentTimeMillis()).append('\n');
        runOnMainSync(()->ui.finish());
        ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitFor(()->importReady()&&groups()==1&&count()==3,"Lockdown fixture catalog unavailable after Settings");
        if(!TestVpnService.lockdownConfirmed()){
            // Android may defer starting the waiting service. Restore its normal
            // public service entry point; no system preference or hidden API.
            getTargetContext().startForegroundService(new Intent(getTargetContext(),TestVpnService.class).setAction(VpnService.SERVICE_INTERFACE));
        }
        waitFor(()->TestVpnService.status.contains("выберите сервер")||TestVpnService.status.contains("ожидает выбора сервера"),"Android system waiting foreground service did not start");
        require(!TestVpnService.active,"System must block until manual selection");
        report.append("OS_WAITING_FGS_STARTED\n");
        independentProbe("lockoff",39114);
        try{
            readyPhase(0,"lockstart",39115,"lockready",39116);
            long ready=TestVpnService.connectedAtElapsed;
            report.append("READY_PHASE=locktransition elapsed_ms=").append(ready)
                .append(" wall_ms=").append(System.currentTimeMillis()-(SystemClock.elapsedRealtime()-ready)).append('\n');
            waitFor(TestVpnService::lockdownConfirmed,"Android lockdown not confirmed by connected live VpnService");
            report.append("OS_LIVE_LOCKDOWN_CONFIRMED\n");
            long end=SystemClock.elapsedRealtime()+65000;
            boolean finished=false;
            while(SystemClock.elapsedRealtime()<end){
                if(shell("logcat -d -s VentoLeakClient:I").contains("END phase=locktransition ")){finished=true;break;}
                SystemClock.sleep(200);
            }
            require(finished,"Independent old socket probe did not finish");
            independentProbe("lockactive",39117);
        }finally{stopped();}
        if(!TestVpnService.lockdownConfirmed())getTargetContext().startForegroundService(new Intent(getTargetContext(),TestVpnService.class).setAction(VpnService.SERVICE_INTERFACE));
        require(getTargetContext().getPackageName().equals(shell("settings get secure always_on_vpn_app").trim())&&"1".equals(shell("settings get secure always_on_vpn_lockdown").trim()),"Android lockdown setting lost after explicit stop");
        waitFor(()->TestVpnService.status.contains("выберите сервер")||TestVpnService.status.contains("ожидает выбора сервера"),"Waiting foreground service did not restart after stop");
        independentProbe("lockstop",39118);
        try{
            clickConnect(2);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Dead manual TUN under Android lockdown");
            require(TestVpnService.lockdownConfirmed(),"Android lockdown lost with dead server");
            independentProbe("lockdead",39119);
        }finally{stopped();}
        if(!TestVpnService.lockdownConfirmed())getTargetContext().startForegroundService(new Intent(getTargetContext(),TestVpnService.class).setAction(VpnService.SERVICE_INTERFACE));
        require(getTargetContext().getPackageName().equals(shell("settings get secure always_on_vpn_app").trim())&&"1".equals(shell("settings get secure always_on_vpn_lockdown").trim()),"Android lockdown setting not retained");
        waitFor(()->TestVpnService.status.contains("выберите сервер")||TestVpnService.status.contains("ожидает выбора сервера"),"Waiting foreground service not retained");
    }
    /** Additional framework coverage: the Activity really is destroyed during
     * fetch; interval replacement retires the held generation, not the VPN. */
    private void backgroundScheduleFixture()throws Exception{
        Context context=getTargetContext();
        android.app.job.JobScheduler scheduler=context.getSystemService(android.app.job.JobScheduler.class);
        require(scheduler!=null&&!TestRefreshSchedule.read(context).enabled
            &&scheduler.getPendingJob(TestRefreshSchedule.JOB_ID)==null,"Schedule enabled without consent");
        TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
        require(initial.groups.isEmpty(),"Disposable schedule fixture must be empty");
        javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
        TestProfiles.Result rows=TestProfiles.parse(first().replace("#Test-TCP","#Background-A")+"\n"+first().replace("#Test-TCP","#Background-B"));
        TestProfiles.Result heldRows=TestProfiles.parse(first().replace("#Test-TCP","#Interval-A")+"\n"+first().replace("#Test-TCP","#Interval-B"));
        require(rows.rows.size()==2&&heldRows.rows.size()==2,"Fixture rows not exact");
        TestSubscriptions.Group source=new TestSubscriptions.Group("Background fixture","https://10.0.2.2:18456/scheduled/background",rows,"BASE");
        TestSubscriptions.Group heldSource=new TestSubscriptions.Group("Interval fixture","https://10.0.2.2:18456/scheduled/interval-hold",heldRows,"BASE");
        TestSubscriptions.Group disabledSource=new TestSubscriptions.Group("Disabled fixture","https://10.0.2.2:18456/scheduled/disabled",rows,"BASE");
        // This source is overdue globally (last successful import two hours ago),
        // but must not be fetched under its six-hour local minimum.
        TestSubscriptions.ProviderInfo slowMeta=new TestSubscriptions.ProviderInfo("",-1,-1,-1,-1,-1,System.currentTimeMillis()-7200000L);
        TestSubscriptions.Group slowSource=new TestSubscriptions.Group("Slow fixture","https://10.0.2.2:18456/scheduled/slow",rows,"BASE",slowMeta);
        ArrayList<TestSubscriptions.Group> seeded=new ArrayList<>();seeded.add(disabledSource);seeded.add(slowSource);seeded.add(source);seeded.add(heldSource);
        TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
        try{
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());qaAutomation=getUiAutomation();
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==4&&importReady(),"Initial background catalog missing");
            selectGroup(0,2);setSourceRefreshForFixture(0,false);setSourceRefreshForFixture(0,true);setSourceRefreshForFixture(0,false);
            selectGroup(1,2);setSourceRefreshForFixture(1,true,4);
            selectGroup(2,2);setSourceRefreshForFixture(2,true,2);
            TestSubscriptions.Snapshot configured=TestSubscriptions.snapshot(context);
            require(!configured.groups.get(0).autoRefresh&&configured.groups.get(0).snapshotId.equals(disabledSource.snapshotId)
                &&configured.groups.get(1).autoRefresh&&configured.groups.get(1).refreshMinimumMs==21600000L
                &&configured.groups.get(1).snapshotId.equals(slowSource.snapshotId)&&configured.groups.get(2).autoRefresh
                &&configured.groups.get(2).refreshMinimumMs==3600000L&&configured.groups.get(3).autoRefresh,"Source preference changed another group or identity");
            long seededRevision=configured.revision;
            selectGroup(2,2);setScheduleForFixture(true,0);
            long priorGeneration=TestRefreshSchedule.read(context).generation;
            forceRefreshJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0
                &&log.substring(at).contains("SCHEDULED_JOB_DEFERRED reason=NO_ROUTE")&&log.substring(at).contains("SCHEDULED_JOB_FINISHED");},"No-route schedule not deferred");
            require(TestSubscriptions.snapshot(context).revision==seededRevision,"No-route job changed catalog");
            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
            runOnMainSync(()->{
                ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                ui.findViewById(TestActivity.AUTO_ID).performClick();
            });
            waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.status.endsWith("HTTPS доступен"),"Background job needs verified VPN");
            TestTraffic.Sample counterBefore=trafficReady();
            require(counterBefore.up>0&&counterBefore.down>0,"Verified AUTO traffic missing counters");
            long session=TestVpnService.connectedAtElapsed;
            String selected=TestVpnService.connectedName;
            require("Background-A".equals(selected)||"Background-B".equals(selected),"Unexpected selected server");
            int previousRow="Background-A".equals(selected)?0:1,expectedRow=1-previousRow;
            SharedPreferences prefs=context.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
            waitFor(()->source.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==previousRow,"Selection was not saved before closing Activity");
            require(!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().isEmpty(),"Background history not opt-in");
            runOnMainSync(()->{require(TestVpnService.startTrafficHistory(),"Background history start");ui.finish();});
            waitFor(()->ui.isDestroyed(),"Activity not destroyed before schedule");
            require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Closing Activity interrupted VPN");
            forceRefreshJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");if(at<0)return false;
                int committed=log.indexOf("SCHEDULED_REFRESH_COMMITTED",at);if(committed<0)return false;
                int cooldown=log.indexOf("SCHEDULED_REFRESH_COOLDOWN",at);if(cooldown<0||cooldown>committed)return false;
                int held=log.indexOf("SCHEDULED_REFRESH_START",committed);return held>=0&&log.substring(held).contains("FETCH_HTTP code=200");
            },"Background commit and interval-held response missing");
            TestSubscriptions.Snapshot updated=TestSubscriptions.snapshot(context);TestSubscriptions.Group updatedSource=updated.groups.get(2);
            require(ui.isDestroyed()&&updatedSource.result.rows.get(0).name.equals("Background-B")
                &&updatedSource.result.rows.get(1).name.equals("Background-A")
                &&updatedSource.autoRefresh&&updatedSource.refreshMinimumMs==3600000L
                &&updated.groups.get(1).snapshotId.equals(slowSource.snapshotId)&&updated.groups.get(1).refreshMinimumMs==21600000L
                &&updated.groups.get(0).snapshotId.equals(disabledSource.snapshotId)&&!updated.groups.get(0).autoRefresh
                &&updatedSource.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==expectedRow,"Background update lost exact identity");
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->{
                AtomicBoolean selectedRow=new AtomicBoolean();
                runOnMainSync(()->selectedRow.set(ui.selectedProfileIndex()==expectedRow
                    &&((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()==2));
                return selectedRow.get()&&groups()==4;
            },"Background selection not restored on reopen");
            long started=SystemClock.elapsedRealtime();
            setScheduleForFixture(true,2);
            TestRefreshSchedule.Config replaced=TestRefreshSchedule.read(context);
            require(replaced.generation!=priorGeneration&&replaced.interval==7200000L,"Interval change did not replace generation");
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0&&log.substring(at).contains("SCHEDULED_JOB_WORKER_RETIRED");},"Retired generation did not stop");
            require(SystemClock.elapsedRealtime()-started<6000,"Interval change did not cancel held request");
            SystemClock.sleep(8500);
            require(TestSubscriptions.snapshot(context).revision==updated.revision
                &&TestSubscriptions.snapshot(context).groups.get(3).snapshotId.equals(heldSource.snapshotId),"Old generation overwrote catalog");
            // New generation must respect persisted attempt cooldown for both sources.
            String previousLog=TestDiagnostics.snapshot();int oldStart=previousLog.lastIndexOf("SCHEDULED_JOB_STARTED");
            require(oldStart>=0,"Missing prior job start");
            String oldStartLine=previousLog.substring(previousLog.lastIndexOf('\n',oldStart-1)+1,previousLog.indexOf('\n',oldStart));
            forceRefreshJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0
                &&!oldStartLine.equals(log.substring(log.lastIndexOf('\n',at-1)+1,log.indexOf('\n',at)))
                &&log.substring(at).contains("SCHEDULED_JOB_FINISHED");},"New generation did not finish");
            require(TestSubscriptions.snapshot(context).revision==updated.revision,"Interval change retried provider immediately");
            require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&selected.equals(TestVpnService.connectedName),"Schedule replacement interrupted tunnel");
            TestTraffic.Sample counterAfter=trafficReady();
            require(counterAfter.session==counterBefore.session&&counterAfter.revision==counterBefore.revision
                &&counterAfter.up>=counterBefore.up&&counterAfter.down>=counterBefore.down,"Recreation reset native TUN counters");
            waitFor(()->{
                TestTraffic.Interval observed=TestVpnService.trafficHistoryObserved();
                return observed!=null&&observed.up>0&&observed.down>0;
            },"Activity destruction interrupted measured background history");
            runOnMainSync(()->TestVpnService.stopTrafficHistory());
            java.util.List<TestTraffic.Interval> intervals=TestVpnService.trafficHistory();
            require(!TestVpnService.trafficHistoryRecording()&&intervals.size()==1&&intervals.get(0).up>0
                &&intervals.get(0).down>0&&intervals.get(0).elapsedMs>0,"Background measured history missing");
            // The archive must remain absent even after real measured background traffic.
            require(!archiveFilesPresent(context)&&!archiveKeyPresent()&&TestHistoryStore.read(context).isEmpty(),"Unrequested archive/key created");
            TestTraffic.Interval measured=intervals.get(0);
            trafficDialogFixture(true,true,()->{
                AlertDialog d=ui.trafficForFixture();TextView archive=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_TEXT_ID);
                require("Сохранено: 0/30".contentEquals(archive.getText()),"Fresh archive unexpectedly populated");
                View save=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_SAVE_ID);
                require(save.isEnabled()&&save.performClick(),"Explicit background archive save unavailable");
            });
            waitFor(()->{try{return TestHistoryStore.read(context).size()==1;}catch(Exception ex){return false;}},"Background archive save not complete");
            TestHistoryCodec.Entry saved=TestHistoryStore.read(context).get(0);
            require(saved.elapsedMs==measured.elapsedMs&&saved.up==measured.up&&saved.down==measured.down&&archiveKeyPresent(),"Background archive not exact");
            require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Saving archive interrupted VPN");
            report.append("TUN_TRAFFIC_ARCHIVE_SEED pid=").append(android.os.Process.myPid()).append(" ms=").append(saved.elapsedMs)
                .append(" up=").append(saved.up).append(" down=").append(saved.down).append(" sha=").append(archiveHash(context)).append('\n');
            runOnMainSync(()->TestVpnService.clearTrafficHistory());
            require(TestVpnService.trafficHistory().isEmpty(),"Background history clear");
            report.append("TUN_TRAFFIC_HISTORY_BACKGROUND_PASS activity_destroyed=1 positive=1 stopped=1 cleared=1\n");
            report.append("TUN_TRAFFIC_BACKGROUND_PASS positive=1 same_generation=1 monotonic=1\n");
            setScheduleForFixture(false,2);
            require(scheduler.getPendingJob(TestRefreshSchedule.JOB_ID)==null,"Disabled schedule still pending");
            require(TestDiagnostics.snapshot().contains("SCHEDULED_REFRESH_SOURCE_DISABLED"),"Disabled source was not considered by scheduler");
            report.append("SCHEDULED_SOURCE_MINIMUM_PASS skipped_slow=1 updated_preserved=1 exact_identity=1\n");
            report.append("SCHEDULED_SOURCE_OVERRIDE_PASS opt_out=1 reenabled=1 persisted=1 exact_identity=1 skipped=1\n");
            report.append("SCHEDULED_BACKGROUND_PASS no_route=1 closed_activity=1 exact_row=1 interval_retired=1 cooldown=1 session_stable=1\n");
        }finally{
            TestRefreshSchedule.configure(context,false,TestRefreshTiming.DEFAULT_MS);
            TestRefreshOwnership.SHARED.retireAutomatic();stopped();
            runOnMainSync(()->TestVpnService.clearTrafficHistory());
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);
            TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
            TestSubscriptions.saveIfCurrent(context,new ArrayList<>(),current.revision);
            if(ui!=null&&!ui.isDestroyed()){runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Background fixture Activity not destroyed");}
        }
    }
    /** Actual user opt-out while the scheduled response is held, followed
     * by explicit manual update of that same selected subscription. */
    private void activeSourceOptOutFixture()throws Exception{
        Context context=getTargetContext();
        TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
        require(initial.groups.isEmpty(),"Opt-out fixture catalog not empty");
        javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
        TestProfiles.Result rows=TestProfiles.parse(first().replace("#Test-TCP","#Optout-A")+"\n"+first().replace("#Test-TCP","#Optout-B"));
        require(rows.rows.size()==2,"Opt-out fixture rows not exact");
        TestSubscriptions.Group source=new TestSubscriptions.Group("Opt-out fixture","https://10.0.2.2:18456/scheduled/optout",rows,"BASE");
        ArrayList<TestSubscriptions.Group> seeded=new ArrayList<>();seeded.add(source);
        TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
        try{
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==1&&importReady(),"Opt-out catalog missing");
            selectGroup(0,2);
            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
            runOnMainSync(()->{
                ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                ui.findViewById(TestActivity.AUTO_ID).performClick();
            });
            waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.status.endsWith("HTTPS доступен"),"Opt-out requires verified VPN");
            long session=TestVpnService.connectedAtElapsed;
            String selected=TestVpnService.connectedName;
            require("Optout-A".equals(selected)||"Optout-B".equals(selected),"Unexpected selected server");
            int previousRow="Optout-A".equals(selected)?0:1,expectedRow=1-previousRow;
            SharedPreferences prefs=context.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
            waitFor(()->source.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==previousRow,"Selection not saved before opt-out");
            // Android may dispatch the new periodic job immediately on a
            // verified network, before the schedule dialog returns. Capture
            // the prior generation before enabling it, not after.
            String baseline=TestDiagnostics.snapshot();int oldStart=baseline.lastIndexOf("SCHEDULED_JOB_STARTED");
            require(oldStart>=0,"Previous schedule proof missing");
            String oldLine=baseline.substring(baseline.lastIndexOf('\n',oldStart-1)+1,baseline.indexOf('\n',oldStart));
            setScheduleForFixture(true,0);
            String enabledLog=TestDiagnostics.snapshot();int enabledAt=enabledLog.lastIndexOf("SCHEDULED_JOB_STARTED");
            if(enabledAt<0||oldLine.equals(enabledLog.substring(enabledLog.lastIndexOf('\n',enabledAt-1)+1,enabledLog.indexOf('\n',enabledAt))))forceRefreshJob();
            waitFor(()->{
                String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");
                if(at<0||oldLine.equals(log.substring(log.lastIndexOf('\n',at-1)+1,log.indexOf('\n',at))))return false;
                String current=log.substring(at);
                return current.contains("SCHEDULED_REFRESH_START")&&current.contains("FETCH_HTTP code=200")
                    &&!current.contains("SCHEDULED_REFRESH_COMMITTED")&&!current.contains("SCHEDULED_JOB_FINISHED");
            },"Opt-out held response missing");
            long started=SystemClock.elapsedRealtime();
            setSourceRefreshForFixture(0,false,5);
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");
                return at>=0&&log.substring(at).contains("SCHEDULED_JOB_FINISHED")&&log.substring(at).contains("SCHEDULED_JOB_DEFERRED reason=STALE");},"Opt-out did not retire scheduled request");
            require(SystemClock.elapsedRealtime()-started<6000,"Opt-out did not cancel held request");
            TestSubscriptions.Snapshot optedOut=TestSubscriptions.snapshot(context);
            require(!optedOut.groups.get(0).autoRefresh&&optedOut.groups.get(0).refreshMinimumMs==43200000L&&source.snapshotId.equals(optedOut.groups.get(0).snapshotId)
                &&source.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==previousRow,"Opt-out changed selected identity");
            SystemClock.sleep(8500);
            require(TestSubscriptions.snapshot(context).revision==optedOut.revision,"Cancelled scheduled response overwrote opt-out");
            String after=TestDiagnostics.snapshot();int beforeSkip=after.lastIndexOf("SCHEDULED_JOB_STARTED");
            String beforeSkipLine=after.substring(after.lastIndexOf('\n',beforeSkip-1)+1,after.indexOf('\n',beforeSkip));
            forceRefreshJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0
                &&!beforeSkipLine.equals(log.substring(log.lastIndexOf('\n',at-1)+1,log.indexOf('\n',at)))
                &&log.substring(at).contains("SCHEDULED_REFRESH_SOURCE_DISABLED")&&log.substring(at).contains("SCHEDULED_JOB_FINISHED");},"Opted-out source was not skipped on subsequent job");
            require(TestSubscriptions.snapshot(context).revision==optedOut.revision,"Skipped source changed catalog");
            waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Explicit refresh disabled by opt-out");
            runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
            waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));
                return enabled.get()&&!source.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==expectedRow;
            },"Manual refresh did not remap exact selected row");
            TestSubscriptions.Group updated=TestSubscriptions.snapshot(context).groups.get(0);
            require(updated.result.rows.size()==2&&"Optout-B".equals(updated.result.rows.get(0).name)
                &&"Optout-A".equals(updated.result.rows.get(1).name)&&!updated.autoRefresh&&updated.refreshMinimumMs==43200000L
                &&updated.snapshotId.equals(prefs.getString("snapshot","")),"Manual refresh changed opt-out or row identity");
            require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&selected.equals(TestVpnService.connectedName),"Opt-out/manual refresh interrupted tunnel");
            report.append("ACTIVE_SOURCE_OPT_OUT_PASS retired=1 no_overwrite=1 skipped=1 manual=1 persisted=1 session_stable=1\n");
        }finally{
            TestRefreshSchedule.configure(context,false,TestRefreshTiming.DEFAULT_MS);
            TestRefreshOwnership.SHARED.retireAutomatic();stopped();
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);
            TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
            TestSubscriptions.saveIfCurrent(context,new ArrayList<>(),current.revision);
            if(ui!=null&&!ui.isDestroyed()){runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Opt-out Activity not destroyed");}
        }
    }
    /** Both sources publish the same selector/member names. Only an exact
     * per-source member is retained when the real background job replaces the
     * provider catalog; a changed endpoint must return to pending. */
    private void scheduledSelectorFixture()throws Exception{
        Context context=getTargetContext();
        TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
        require(initial.groups.isEmpty()&&!TestRefreshSchedule.read(context).enabled,"Selector schedule fixture not empty");
        javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
        String yaml="proxy-groups:\n  - {name: Scheduled choice, type: select, proxies: ['Choice A','Choice B']}\nproxies:\n"
            +"  - {name: 'Choice A', type: vless, server: 10.0.2.2, port: 19510, uuid: "+UUID+"}\n"
            +"  - {name: 'Choice B', type: vless, server: 10.0.2.2, port: 19511, uuid: "+UUID+"}\n";
        TestProfiles.Result rows=TestProfiles.parse(yaml);
        require(rows.rows.size()==3&&rows.pendingChoices()==1,"Selector schedule source inventory");
        ArrayList<TestSubscriptions.Group> seeded=new ArrayList<>();
        seeded.add(new TestSubscriptions.Group("Same source","https://10.0.2.2:18456/clash-scheduled/same",rows,"BASE"));
        seeded.add(new TestSubscriptions.Group("Changed source","https://10.0.2.2:18456/clash-scheduled/changed",rows,"BASE"));
        seeded.add(new TestSubscriptions.Group("Route fixture","",TestProfiles.parse(first().replace("#Test-TCP","#Route-fixture")),"BASE"));
        TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
        try{
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==3&&importReady(),"Selector schedule catalog missing");
            for(int i=0;i<2;i++){
                final int choice=1-i;
                selectGroup(i,3);
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    require(list.performItemClick(null,0,0),"Scheduled selector row click");
                    AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Scheduled selector dialog");
                    require(dialog.getListView().performItemClick(null,choice,choice),"Scheduled selector member click");
                    require(dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Explicit choice not available");
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                });
                waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"Scheduled selector choice not saved");
            }
            TestSubscriptions.Snapshot chosen=TestSubscriptions.snapshot(context);
            require(chosen.groups.get(0).result.rows.get(0).memberIndex==1
                &&chosen.groups.get(1).result.rows.get(0).memberIndex==0,"Initial choices crossed sources");
            selectGroup(2,1);
            // The product requires a verified live AUTO tunnel for background
            // refresh. Establish it with a separate local source; neither
            // selector may be auto-selected or change the active VPN.
            setScheduleForFixture(true,0);
            forceRefreshJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0
                &&log.substring(at).contains("SCHEDULED_JOB_DEFERRED reason=NO_ROUTE")&&log.substring(at).contains("SCHEDULED_JOB_FINISHED");},"Selector no-route schedule not deferred");
            require(TestSubscriptions.snapshot(context).revision==chosen.revision,"No-route selector changed catalog");
            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
            runOnMainSync(()->{
                ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                ui.findViewById(TestActivity.AUTO_ID).performClick();
            });
            waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.status.endsWith("HTTPS доступен"),"Selector background verified route unavailable");
            require("Route-fixture".equals(TestVpnService.connectedName),"Wrong background active route");
            long session=TestVpnService.connectedAtElapsed;
            runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Selector Activity not closed before refresh");
            String beforeJob=TestDiagnostics.snapshot();int beforeStart=beforeJob.lastIndexOf("SCHEDULED_JOB_STARTED");
            require(beforeStart>=0&&beforeJob.substring(beforeStart).contains("SCHEDULED_JOB_DEFERRED reason=NO_ROUTE")
                &&!beforeJob.substring(beforeStart).contains("SCHEDULED_REFRESH_START")
                &&TestSubscriptions.snapshot(context).revision==chosen.revision,"Selector fetch started before Activity closed");
            forceRefreshJob();
            waitFor(()->{
                String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");if(at<0)return false;
                String recent=log.substring(at);int committed=recent.indexOf("SCHEDULED_REFRESH_COMMITTED");
                return committed>=0&&recent.indexOf("SCHEDULED_REFRESH_COMMITTED",committed+1)>=0&&recent.contains("SCHEDULED_JOB_FINISHED");
            },"Both selector sources were not refreshed in background");
            TestSubscriptions.Snapshot updated=TestSubscriptions.snapshot(context);
            require(updated.revision==chosen.revision+2&&ui.isDestroyed(),"Unexpected background selector commit count");
            TestSubscriptions.Group same=updated.groups.get(0),changed=updated.groups.get(1);
            TestProfiles.Row retained=same.result.rows.get(0),pending=changed.result.rows.get(0);
            require(!same.snapshotId.equals(chosen.groups.get(0).snapshotId)&&!changed.snapshotId.equals(chosen.groups.get(1).snapshotId)
                &&same.result.rows.size()==3&&changed.result.rows.size()==3
                &&retained.selector.names.equals(java.util.Arrays.asList("Choice B","Choice A"))
                &&pending.selector.names.equals(java.util.Arrays.asList("Choice B","Choice A"))
                &&retained.memberIndex==0&&retained.profile!=null&&retained.profile.outbound.getJSONObject("settings").getInt("port")==19511
                &&pending.memberIndex==-1&&pending.profile==null
                &&updated.groups.get(2).snapshotId.equals(chosen.groups.get(2).snapshotId),"Scheduled selector exact per-source preservation failed");
            require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&"Route-fixture".equals(TestVpnService.connectedName),"Background selector refresh restarted tunnel");
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==3&&count()==1,"Selector catalog not reopened");
            setScheduleForFixture(false,0);
            stopped();
            selectGroup(1,3);
            runOnMainSync(()->{
                ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                require(list.performItemClick(null,0,0),"Changed selector row not actionable");
                AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing()
                    &&!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Changed selector silently picked another member");
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
            });
            selectGroup(0,3);
            clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Retained scheduled choice cannot start TUN");
            http("198.18.0.1","10.78.0.2","/clash-scheduled-b");
            stopped();
            report.append("CLASH_SELECTOR_SCHEDULED_PASS exact=1 changed_pending=1 isolated_sources=1 closed_activity=1 session_stable=1 real_tun=1\n");
        }finally{
            TestRefreshSchedule.configure(context,false,TestRefreshTiming.DEFAULT_MS);
            TestRefreshOwnership.SHARED.retireAutomatic();stopped();
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);
            TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
            TestSubscriptions.saveIfCurrent(context,new ArrayList<>(),current.revision);
            if(ui!=null&&!ui.isDestroyed()){runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Selector schedule Activity not destroyed");}
        }
    }
    private android.service.notification.StatusBarNotification expiryNotification(){
        android.app.NotificationManager manager=getTargetContext().getSystemService(android.app.NotificationManager.class);
        if(manager==null)return null;
        for(android.service.notification.StatusBarNotification n:manager.getActiveNotifications())
            if(n.getId()==TestExpirySchedule.NOTIFICATION_ID)return n;
        return null;
    }
    private void forceExpiryJob()throws Exception{
        String output=shell("cmd jobscheduler run -f "+getTargetContext().getPackageName()+" "+TestExpirySchedule.JOB_ID);
        require(output.contains("Running job")&&!output.contains("Error"),"Expiry framework job not started");
    }
    private void setExpiryForFixture(boolean enabled,int choice)throws Exception{
        runOnMainSync(()->ui.findViewById(TestActivity.NETWORK_SETTINGS_ID).performClick());
        waitFor(()->{AtomicBoolean ready=new AtomicBoolean();runOnMainSync(()->{
            AlertDialog d=ui.networkSettingsForFixture();ready.set(d!=null&&d.isShowing()&&d.findViewById(TestActivity.EXPIRY_ENABLED_ID)!=null);
        });return ready.get();},"Expiry setting dialog unavailable");
        runOnMainSync(()->{
            AlertDialog d=ui.networkSettingsForFixture();
            ((CheckBox)d.findViewById(TestActivity.EXPIRY_ENABLED_ID)).setChecked(enabled);
            ((Spinner)d.findViewById(TestActivity.EXPIRY_LEAD_ID)).setSelection(choice);
            d.getButton(DialogInterface.BUTTON_POSITIVE).performClick();
        });
        android.app.job.JobScheduler scheduler=getTargetContext().getSystemService(android.app.job.JobScheduler.class);
        waitFor(()->{
            TestExpirySchedule.Config config=TestExpirySchedule.read(getTargetContext());
            android.app.job.JobInfo job=scheduler.getPendingJob(TestExpirySchedule.JOB_ID);
            return config.enabled==enabled&&config.days==TestExpiry.LEADS[choice]
                &&(enabled?job!=null&&job.isPeriodic()&&job.isPersisted()&&job.getRequiredNetwork()==null
                    &&job.getExtras().getLong("generation",-1)==config.generation:job==null);
        },"Expiry job not configured through UI");
    }
    private void expiryFixture()throws Exception{
        Context context=getTargetContext();
        android.app.NotificationManager manager=context.getSystemService(android.app.NotificationManager.class);
        android.app.job.JobScheduler scheduler=context.getSystemService(android.app.job.JobScheduler.class);
        require(manager!=null&&manager.areNotificationsEnabled(),"Fixture notification permission not granted");
        require(!TestVpnService.active&&!TestVpnService.busy&&!TestExpirySchedule.read(context).enabled
            &&scheduler.getPendingJob(TestExpirySchedule.JOB_ID)==null,"Expiry default must be off and VPN stopped");
        TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
        require(initial.groups.isEmpty(),"Disposable expiry catalog must be empty");
        long seconds=System.currentTimeMillis()/1000L;
        TestProfiles.Result rows=TestProfiles.parse(first());
        ArrayList<TestSubscriptions.Group> initialGroups=new ArrayList<>();
        initialGroups.add(new TestSubscriptions.Group("Later fixture","https://fixture.test/later",rows,"BASE",
            new TestSubscriptions.ProviderInfo("",-1,-1,-1,seconds+10*86400L,-1,0)));
        TestSubscriptions.saveIfCurrent(context,initialGroups,initial.revision);
        try{
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==1&&importReady(),"Expiry initial catalog unavailable");
            setExpiryForFixture(true,1);
            forceExpiryJob();
            waitFor(()->TestDiagnostics.snapshot().contains("EXPIRY_SCAN_CLEAR")&&TestDiagnostics.snapshot().contains("EXPIRY_JOB_FINISHED"),"Local clear scan missing");
            require(expiryNotification()==null,"Future expiry generated notification");
            runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Expiry background Activity not destroyed");
            // Update only the synthetic encrypted local store, not a provider.
            TestSubscriptions.Snapshot old=TestSubscriptions.snapshot(context);
            ArrayList<TestSubscriptions.Group> next=new ArrayList<>();
            next.add(new TestSubscriptions.Group("Expired private fixture","https://fixture.test/expired",rows,"BASE",
                new TestSubscriptions.ProviderInfo("",-1,-1,-1,seconds-60,-1,0)));
            next.add(new TestSubscriptions.Group("Soon private fixture","https://fixture.test/soon",rows,"BASE",
                new TestSubscriptions.ProviderInfo("",-1,-1,-1,seconds+2*86400L,-1,0)));
            next.addAll(old.groups);
            next.add(new TestSubscriptions.Group("Unknown private fixture","https://fixture.test/unknown",rows,"BASE"));
            TestSubscriptions.saveIfCurrent(context,next,old.revision);
            forceExpiryJob();
            waitFor(()->expiryNotification()!=null,"Background expiry notification missing");
            android.app.Notification notice=expiryNotification().getNotification();
            require("Срок подписок Vento".contentEquals(notice.extras.getCharSequence(android.app.Notification.EXTRA_TITLE))
                &&"Истекло: 1 · Скоро истекут: 1".contentEquals(notice.extras.getCharSequence(android.app.Notification.EXTRA_TEXT))
                &&notice.visibility==android.app.Notification.VISIBILITY_PRIVATE,"Expiry notification counts or privacy wrong");
            require(ui.isDestroyed()&&!TestVpnService.active,"Expiry reminder opened activity or VPN");
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("EXPIRY_SCAN_NOTIFIED");
                return at>=0&&log.substring(at).contains("EXPIRY_JOB_FINISHED");},"Notification job did not finish");
            manager.cancel(TestExpirySchedule.NOTIFICATION_ID);
            waitFor(()->expiryNotification()==null,"Expiry notification not dismissed");
            forceExpiryJob();
            waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("EXPIRY_SCAN_ALREADY_NOTIFIED");
                return at>=0&&log.substring(at).contains("EXPIRY_JOB_FINISHED");},"Reminder dedupe not exercised");
            require(expiryNotification()==null,"Dismissed reminder replayed same day");
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitFor(()->groups()==4&&importReady(),"Expiry catalog not restored");
            selectGroup(0,1);
            waitFor(()->{AtomicBoolean correct=new AtomicBoolean();runOnMainSync(()->correct.set(((TextView)ui.findViewById(TestActivity.PROVIDER_INFO_ID)).getText().toString().contains("Срок истёк")));return correct.get();},"Expired subscription UI status missing");
            setExpiryForFixture(true,0);
            forceExpiryJob();
            waitFor(()->{android.service.notification.StatusBarNotification n=expiryNotification();return n!=null&&"Истекло: 1 · Скоро истекут: 0".contentEquals(n.getNotification().extras.getCharSequence(android.app.Notification.EXTRA_TEXT));},"Changed warning lead did not update reminder");
            setExpiryForFixture(false,0);
            waitFor(()->expiryNotification()==null,"Disabling reminders did not remove notification");
            require(TestSubscriptions.snapshot(context).groups.size()==4&&!TestVpnService.active,"Reminder modified catalog or VPN");
            report.append("EXPIRY_LOCAL_JOB_PASS default_off=1 background=1 counts=1 dedupe=1 lead=1 cancelled=1 private=1 no_vpn=1\n");
        }finally{
            TestExpirySchedule.configure(context,false,3);
            TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
            TestSubscriptions.saveIfCurrent(context,new ArrayList<>(),current.revision);
            if(ui!=null&&!ui.isDestroyed()){runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Expiry Activity not destroyed");}
        }
    }
    private static File archiveFile(Context context){return new File(context.getNoBackupFilesDir(),"measured-history-v1.enc");}
    private static boolean archiveFilesPresent(Context context){File f=archiveFile(context);return f.exists()||new File(f.getPath()+".bak").exists()||new File(f.getPath()+".new").exists();}
    private static boolean archiveKeyPresent()throws Exception{
        java.security.KeyStore keystore=java.security.KeyStore.getInstance("AndroidKeyStore");keystore.load(null);
        return keystore.containsAlias("vento.xray.measured-history.v1");
    }
    private static String archiveHash(Context context)throws Exception{
        java.security.MessageDigest digest=java.security.MessageDigest.getInstance("SHA-256");
        try(FileInputStream in=new FileInputStream(archiveFile(context))){byte[] buf=new byte[128];int n;while((n=in.read(buf))!=-1)digest.update(buf,0,n);}
        StringBuilder out=new StringBuilder();for(byte b:digest.digest())out.append(String.format(java.util.Locale.ROOT,"%02x",b&255));return out.toString();
    }
    private void archiveColdFixture(boolean empty)throws Exception{
        Context context=getTargetContext();
        String[] parts=archiveExpected.split(":",-1);require(parts.length==5,"Missing exact archive seed");
        long oldPid=Long.parseLong(parts[0]),elapsed=Long.parseLong(parts[1]),up=Long.parseLong(parts[2]),down=Long.parseLong(parts[3]);
        String hash=parts[4];require(oldPid!=android.os.Process.myPid()&&elapsed>=100&&up>0&&down>0&&hash.matches("[0-9a-f]{64}"),"Cold process/seed witness invalid");
        require(!TestVpnService.active&&!TestVpnService.busy&&!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().isEmpty()&&TestVpnService.trafficSample()==null,"Cold process resumed recording/VPN");
        require(!TestRefreshSchedule.read(context).enabled&&TestSubscriptions.snapshot(context).groups.isEmpty(),"Unexpected active catalog/scheduling on cold start");
        if(empty){require(!archiveFilesPresent(context)&&!archiveKeyPresent()&&TestHistoryStore.read(context).isEmpty(),"Deleted archive recovered after cold restart");}
        else{
            java.util.List<TestHistoryCodec.Entry> saved=TestHistoryStore.read(context);
            require(saved.size()==1&&saved.get(0).elapsedMs==elapsed&&saved.get(0).up==up&&saved.get(0).down==down&&archiveKeyPresent()&&hash.equals(archiveHash(context)),"Cold archive exact data/key/hash mismatch");
        }
        ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitFor(()->groups()==0&&importReady(),"Cold empty catalog not ready");
        trafficDialogFixture(false,true,()->{
            AlertDialog d=ui.trafficForFixture();TextView archive=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_TEXT_ID);
            require(!d.findViewById(TestActivity.TRAFFIC_HISTORY_RECORD_ID).isEnabled()&&!d.findViewById(TestActivity.TRAFFIC_ARCHIVE_SAVE_ID).isEnabled(),"Archive cold start enabled recording/save without samples");
            String expected=empty?"Сохранено: 0/30":"Сохранено: 1/30\n"+String.format(java.util.Locale.ROOT,"%.1f с · ↑ %s · ↓ %s",elapsed/1000.0,TestTraffic.bytes(up),TestTraffic.bytes(down));
            require(expected.contentEquals(archive.getText()),"Cold archive UI not exact");
        });
        require(!TestVpnService.active&&!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().isEmpty(),"Reading archive resumed recording/VPN");
        if(empty){
            require(!archiveFilesPresent(context)&&!archiveKeyPresent(),"Reading empty archive regenerated key/file");
            report.append("TUN_TRAFFIC_ARCHIVE_COLD_EMPTY pid=").append(android.os.Process.myPid()).append(" deleted=1 no_key=1 no_resume=1\n");
            return;
        }
        require(hash.equals(archiveHash(context)),"Read-only reopen changed encrypted archive");
        trafficDialogFixture(false,true,()->{
            View delete=ui.trafficForFixture().findViewById(TestActivity.TRAFFIC_ARCHIVE_DELETE_ID);require(delete.isEnabled()&&delete.performClick(),"Explicit cold archive deletion unavailable");
        });
        waitFor(()->{try{return !archiveFilesPresent(context)&&!archiveKeyPresent()&&TestHistoryStore.read(context).isEmpty();}catch(Exception ex){return false;}},"Cold archive/key deletion not complete");
        report.append("TUN_TRAFFIC_ARCHIVE_COLD_READ pid=").append(android.os.Process.myPid()).append(" exact=1 ciphertext_unchanged=1 no_resume=1 deleted=1 no_key=1\n");
    }
    @Override public void onStart(){
        try{
            if(!archivePhase.isEmpty()){
                if("read".equals(archivePhase))check("Cold process exact read-only traffic archive and explicit deletion",()->archiveColdFixture(false));
                else if("empty".equals(archivePhase))check("Cold process archive deletion persisted without recreating key",()->archiveColdFixture(true));
                else check("Invalid archive phase",()->require(false,"Invalid phase"));
                return;
            }
            if(scheduleOnly){check("Framework schedule background refresh and interval generation",this::backgroundScheduleFixture);if(failures==0)check("Active source opt-out cancels held schedule and preserves manual refresh",this::activeSourceOptOutFixture);if(failures==0)check("Scheduled selector exact member and changed endpoint isolation",this::scheduledSelectorFixture);if(failures==0)check("Local expiry reminder through framework without VPN",this::expiryFixture);return;}
            if(lanOnly){check("Authenticated LAN proxy actual UI, independent UID TLS and teardown",this::lanFixture);return;}
            if(leakOnly){qaAutomation=getUiAutomation();android.accessibilityservice.AccessibilityServiceInfo ai=qaAutomation.getServiceInfo();ai.flags|=android.accessibilityservice.AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS|android.accessibilityservice.AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;qaAutomation.setServiceInfo(ai);IntentFilter ackFilter=new IntentFilter("org.vento.leakprobe.PROBE_ACK");if(Build.VERSION.SDK_INT>=33)getTargetContext().registerReceiver(probeReceiver,ackFilter,Context.RECEIVER_EXPORTED);else getTargetContext().registerReceiver(probeReceiver,ackFilter);try{check("Independent UID dual-stack VLESS/Shadowsocks/dead manual TUN",this::leakFixture);if(failures==0)check("Independent UID system lockdown startup and dead TUN",this::lockdownFixture);}finally{getTargetContext().unregisterReceiver(probeReceiver);}return;}
            if(!transportOnly.isEmpty()){
                check("Actual "+transportOnly+" AUTO category and HTTPS through TUN",this::transportFixture);
                return;
            }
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
            check("Sanitized skip reasons for mixed provider response and limit reporting",()->{
                String secret="fixture-secret-unlisted";
                String mixed=first()+"\n"+vless(18443,"type=unsupported-transport&security=none",secret)
                    +"\n"+"hy2://"+secret+"@10.0.2.2:18449?obfs=salamander"
                    +"\n"+"hy2://"+secret+"@10.0.2.2:18449?insecure=1"
                    +"\n"+"tuic://"+secret+"@10.0.2.2:18449"
                    +"\n"+secret+"://"+secret+"@10.0.2.2:18449";
                TestProfiles.Result r=TestProfiles.parse(b64(mixed));
                String detail=r.report();
                require(r.profiles.size()==1&&r.skipped==5,"Mixed parser counts "+detail);
                require(detail.contains("format=BASE64_TEXT")&&detail.contains("VLESS_TRANSPORT=1")&&detail.contains("HYSTERIA_HY2_OBFS=1")&&detail.contains("HYSTERIA_INSECURE_TLS=1")&&detail.contains("TUIC_PROTOCOL=1")&&detail.contains("UNKNOWN_PROTOCOL=1"),"Reason counters missing");
                require(!detail.contains(secret)&&!detail.contains(UUID)&&!detail.contains("10.0.2.2"),"Sensitive details logged");
                TestProfiles.Result json=TestProfiles.parse("{\"outbounds\":[{\"type\":\"vless\"},{\"type\":\"selector\"},{\"type\":\"direct\"}]}");
                require(json.report().contains("VLESS_JSON_SCHEMA=1")&&json.report().contains("GROUP_JSON_SCHEMA=1")&&json.ignored==1,"JSON schema classification");
                TestProfiles.Result wrapped=TestProfiles.parse("{\"configs\":[\""+first()+"\",{\"link\":\""+first()+"\"}]}");
                require(wrapped.profiles.size()==2,"JSON link wrappers");
                TestProfiles.Result cleaned=TestProfiles.parse("\uFEFF#profile-title: Fixture\n"+first()+"\n#announce: note");
                require(cleaned.profiles.size()==1&&cleaned.skipped==0,"Metadata mistaken for profile");
                JSONObject sing=new JSONObject().put("type","vless").put("tag","Nordic").put("server","10.0.2.2").put("server_port",18443).put("uuid",UUID);
                TestProfiles.Result converted=TestProfiles.parse(sing.toString());
                require(converted.profiles.size()==1&&"Nordic".equals(converted.profiles.get(0).name),"sing-box VLESS");
                sing.put("detour","chain");
                require(TestProfiles.parse(sing.toString()).report().contains("VLESS_CHAIN=1"),"sing-box chain must not be silently ignored");
                TestProfiles.Result aliases=TestProfiles.parse(vless(18446,"type=RAW&security=REALITY&serverName=fixture.test&pbk="+key+"&sid=0123456789abcdef","Provider%20label?serverDescription=hidden"));
                require(aliases.profiles.size()==1&&"Provider label".equals(aliases.profiles.get(0).name),"Provider aliases or label");
                TestProfiles.Result grpc=TestProfiles.parse(vless(18451,"type=grpc&security=tls&servername=fixture.test&service_name=fixture","GRPC"));
                require(grpc.profiles.size()==1,"gRPC service alias");
                StringBuilder large=new StringBuilder();
                for(int i=0;i<499;i++)large.append(first()).append('\n');
                TestProfiles.Result cap=TestProfiles.parse(large.toString());
                require(cap.profiles.size()==499&&!cap.capped,"499 incorrectly capped");
                large.append(first()).append('\n');
                cap=TestProfiles.parse(large.toString());
                require(cap.profiles.size()==500&&!cap.capped,"500 incorrectly capped");
                large.append(first()).append('\n');
                cap=TestProfiles.parse(large.toString());
                require(cap.profiles.size()==501&&!cap.capped,"501 incorrectly capped");
                for(int i=501;i<1500;i++)large.append(first()).append('\n');
                cap=TestProfiles.parse(large.toString());require(cap.profiles.size()==1500&&!cap.capped,"Larger subscription lost rows");
                // Limit applies to logical entries, including rejected rows, not just accepted ones.
                StringBuilder rejects=new StringBuilder();for(int i=0;i<TestProfiles.MAX_ROWS+1;i++)rejects.append("tuic://fixture@example.test:1#Unsupported").append('\n');
                TestProfiles.Result bounded=TestProfiles.parse(rejects.toString());
                require(bounded.rows.size()==TestProfiles.MAX_ROWS&&bounded.capped&&bounded.skipped==TestProfiles.MAX_ROWS,"Logical row resource limit");
            });
            check("Scheduled refresh policy preserves source and complete rows",()->{
                TestProfiles.Result two=TestProfiles.parse(first()+"\n"+second());
                TestSubscriptions.Group old=new TestSubscriptions.Group("My label","https://fixture.test/sub",two,"TEXT").withSort("name").withRefreshSettings(true,21600000L);
                TestProfiles.Result reordered=TestProfiles.parse(second()+"\n"+first());
                TestSubscriptions.ProviderInfo metadata=new TestSubscriptions.ProviderInfo("New",1,2,100,10,6,999);
                require(TestRefreshPolicy.acceptsScheduled(reordered,"TEXT",old),"Complete reordering rejected");
                TestSubscriptions.Group replacement=TestRefreshPolicy.scheduledReplacement(reordered,"TEXT",metadata,old);
                require(replacement.name.equals(old.name)&&replacement.url.equals(old.url)&&replacement.localSort.equals(old.localSort)
                    &&replacement.provider==metadata&&replacement.result==reordered&&replacement.refreshMinimumMs==21600000L
                    &&!replacement.snapshotId.equals(old.snapshotId),"Replacement lost source labels or new revision");
                require(replacement.result.rows.get(0).name.equals(two.rows.get(1).name),"Provider order not retained");
                TestProfiles.Result shortPrefix=TestProfiles.parse(first());
                require(!TestRefreshPolicy.acceptsScheduled(shortPrefix,"TEXT",old),"Clean truncated prefix accepted");
                TestSubscriptions.Group optedOut=old.withAutoRefresh(false);
                require(!TestRefreshPolicy.acceptsScheduled(reordered,"TEXT",optedOut)&&!optedOut.withSort("name").autoRefresh
                    &&optedOut.snapshotId.equals(old.snapshotId)&&optedOut.refreshMinimumMs==21600000L,"Disabled source policy or local identity lost");
                require(!TestRefreshPolicy.acceptsScheduled(reordered,"BASE64_TEXT",old),"Alternate format accepted");
                TestProfiles.Result unsupported=TestProfiles.parse("tuic://fixture@example.test:1#Unsupported");
                require(TestRefreshPolicy.hasDisplayableRows(unsupported)&&!TestRefreshPolicy.acceptsScheduled(unsupported,"TEXT",old),"Unsupported-only scheduled replacement");
                require(!TestRefreshPolicy.acceptsScheduled(reordered,"TEXT",new TestSubscriptions.Group("Paste","",two,"TEXT")),"Pasted rows scheduled");
                reordered.capped=true;
                require(!TestRefreshPolicy.acceptsScheduled(reordered,"TEXT",old),"Capped response accepted");
                require(!TestRefreshPolicy.acceptsScheduled(reordered,"TEXT",null),"New source implicitly created");
            });
            check("Measured traffic config and generation-safe rates",()->{
                require(TestVpnService.trafficSample()==null,"Stopped native counters exposed");
                JSONObject canonical=new JSONObject().put("inbounds",new JSONArray().put(new JSONObject().put("tag","tun-in").put("protocol","tun")))
                    .put("policy",new JSONObject().put("system",new JSONObject().put("statsOutboundUplink",false)).put("levels",new JSONObject().put("0",new JSONObject().put("connIdle",17))))
                    .put("outbounds",new JSONArray().put(new JSONObject().put("protocol","blackhole")));
                String before=canonical.toString();JSONObject runtime=TestVpnService.withTrafficCounters(canonical);
                require(before.equals(canonical.toString())&&runtime!=canonical&&runtime.getJSONObject("stats").length()==0,"Canonical policy changed");
                JSONObject policy=runtime.getJSONObject("policy"),system=policy.getJSONObject("system");
                require(system.getBoolean("statsInboundUplink")&&system.getBoolean("statsInboundDownlink")&&!system.getBoolean("statsOutboundUplink")
                    &&policy.getJSONObject("levels").getJSONObject("0").getInt("connIdle")==17&&!runtime.has("api")&&!runtime.has("routing"),"Counter config changed unrelated policy");
                runtime.remove("stats");system.remove("statsInboundUplink");system.remove("statsInboundDownlink");
                require(before.equals(runtime.toString()),"Unrelated runtime config changed");
                String[] invalid={"","-1:0","0:-1","1:2:3","01:2","9223372036854775808:0"," 1:2","1:2\n"};
                for(String value:invalid)require(TestTraffic.parse(value,1,1,10)==null,"Invalid native counter accepted");
                TestTraffic.Sample a=TestTraffic.parse("100:200",1,2,1000),b=TestTraffic.parse("1124:2248",1,2,2000);
                TestTraffic.Rate rate=TestTraffic.between(a,b);
                require(rate!=null&&rate.up==1024&&rate.down==2048&&TestTraffic.display(b,rate).contains("2.0 КиБ/с"),"Real rate units or delta incorrect");
                require(TestTraffic.between(a,TestTraffic.parse("100:200",1,2,2000)).down==0,"Idle rate incorrectly unavailable");
                require(TestTraffic.between(a,null)==null&&TestTraffic.between(b,a)==null
                    &&TestTraffic.between(a,TestTraffic.parse("99:300",1,2,2000))==null
                    &&TestTraffic.between(a,TestTraffic.parse("200:300",1,2,1001))==null
                    &&TestTraffic.between(a,TestTraffic.parse("200:300",1,2,7000))==null
                    &&TestTraffic.between(a,TestTraffic.parse("200:300",2,3,2000))==null
                    &&TestTraffic.between(a,TestTraffic.parse("200:300",1,3,2000))==null,"Stale/invalid speed accepted");
                require(TestTraffic.display(null,null).equals("Статистика недоступна"),"Unavailable projected as zero");
            });
            check("Opt-in measured traffic history intervals",()->{
                TestTraffic.History history=new TestTraffic.History();
                TestTraffic.Sample a=TestTraffic.parse("100:200",1,2,1000);
                require(!history.recording()&&history.snapshot().isEmpty()&&!history.start(null),"History default or absent sample");
                require(history.start(a)&&!history.start(a)&&history.observe(TestTraffic.parse("101:201",1,2,1050))
                    &&history.observed()==null,"History accepted short/repeated start");
                require(history.observe(TestTraffic.parse("1124:2248",1,2,2000))&&history.observed().up==1024
                    &&history.observed().down==2048&&history.snapshot().isEmpty(),"Active interval not exact");
                require(!history.observe(TestTraffic.parse("2000:3000",2,3,3000))&&!history.recording(),"Generation switch resumed recording");
                TestTraffic.Interval entry=history.snapshot().get(0);
                require(entry.elapsedMs==1000&&entry.up==1024&&entry.down==2048,"Completed interval crossed generation");
                require(history.start(a)&&history.observe(TestTraffic.parse("100:200",1,2,2000))
                    &&!history.observe(null)&&history.snapshot().get(1).down==0,"Idle interval or retired state");
                require(history.start(a)&&!history.observe(TestTraffic.parse("1:2",1,2,2000))
                    &&history.snapshot().size()==2,"Counter decrease fabricated entry");
                require(history.start(a)&&!history.observe(TestTraffic.parse("1000:2000",1,2,7000))
                    &&history.snapshot().size()==2,"Sampling gap fabricated entry");
                require(history.start(a)&&!history.observe(TestTraffic.parse("1000:2000",1,2,999))
                    &&history.snapshot().size()==2,"Reordered time fabricated entry");
                for(int i=1;i<=35;i++){
                    require(history.start(a)&&history.observe(TestTraffic.parse((100+i)+":"+(200+i),1,2,2000)),"Bounded history insert");
                    history.finish();
                }
                java.util.List<TestTraffic.Interval> saved=history.snapshot();
                require(saved.size()==30&&saved.get(0).up==6&&saved.get(29).down==35,"History retention incorrect");
                saved.clear();require(history.snapshot().size()==30,"History snapshot mutable");
                require(history.start(a),"Recording restart");history.clear();
                require(!history.recording()&&history.snapshot().isEmpty()&&!history.observe(a),"Clear left recording or history");
            });
            check("Expiry timestamp boundaries and lead policy",()->{
                long now=2000000000000L,seconds=now/1000L;
                require(TestExpiry.remaining(0,now)==-1&&TestExpiry.remaining(Long.MAX_VALUE,now)==-1,"Invalid expiry accepted");
                require(TestExpiry.remaining(seconds,now)==0&&TestExpiry.label(seconds,now).equals("Срок истёк"),"Expiry equality not expired");
                require(TestExpiry.label(seconds+1,now).equals("Осталось 1 мин")&&TestExpiry.label(seconds+86400,now).equals("Осталось 1 д"),"Expiry rounding wrong");
                require(TestExpiry.lead(0)==3&&TestExpiry.lead(7)==7,"Invalid expiry lead");
                for(String raw:new String[]{"1800000000","1800000000000","1800000000999","1800000000;expire=1800000000000"}){
                    TestSubscriptions.ProviderInfo parsed=TestProviderMetadata.read("",key->"subscription-userinfo".equals(key)?"upload=3;total=100;expire="+raw:null,now).info;
                    require(parsed.expire==1800000000L&&parsed.upload==3&&parsed.total==100,"Expiry units or quota not preserved");
                }
                for(String raw:new String[]{"1800000000;expire=1900000000","1800000000;expire=invalid","invalid;expire=1800000000","0;expire=1800000000","9223372036854775807","18446744073709551615","-1"}){
                    TestSubscriptions.ProviderInfo parsed=TestProviderMetadata.read("",key->"subscription-userinfo".equals(key)?"upload=3;total=100;expire="+raw:null,now).info;
                    require(parsed.expire==-1&&parsed.upload==3&&parsed.total==100&&TestExpiry.label(parsed.expire,now).isEmpty(),"Invalid expiry produced a warning");
                }
                TestSubscriptions.ProviderInfo hidden=TestProviderMetadata.read("#subscription-userinfo: expire=1800000000",key->"subscription-userinfo".equals(key)?"0":null,now).info;
                require(hidden.expire==-1&&hidden.upload==-1&&hidden.total==-1,"Hidden usage resurrected inline metadata");
            });
            check("Indented provider metadata and bounded double envelope preserve rows",()->{
                long now=2000000000000L;
                String inner="#profile-title: Inner provider\n#subscriptions-sort-type: name\n"+first()+"\n"+second()+"\ntuic://fixture@example.test:443#Named%20TUIC";
                // Use an ordinary named unsupported protocol instead of an
                // invented working profile. Its visible row must be retained.
                String encoded=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(inner.getBytes(StandardCharsets.UTF_8));
                String outer="  #profile-title: Outer provider\r\n #support-email: support@example.com\n#subscription-userinfo: upload=1; total=100\n"+encoded;
                String doubleWrapped=java.util.Base64.getEncoder().encodeToString(outer.getBytes(StandardCharsets.UTF_8));
                for(String payload:new String[]{outer,doubleWrapped}){
                    TestProfiles.Result result=TestProfiles.parse(payload);
                    require(result.rows.size()==3&&result.profiles.size()==2&&result.skipped==1&&"Named TUIC".equals(result.rows.get(2).name),"Nested provider envelope lost logical rows");
                    TestProviderMetadata meta=TestProviderMetadata.read(payload,key->null,now);
                    require("Outer provider".equals(meta.title)&&"support@example.com".equals(meta.info.supportEmail)&&"name".equals(meta.info.sortOrder)&&meta.info.upload==1&&meta.info.total==100,"Outer or inner provider metadata lost");
                    TestProviderMetadata suppressed=TestProviderMetadata.read(payload,key->"sort-order".equals(key)||"support-email".equals(key)?"":null,now);
                    require(suppressed.info.sortOrder.isEmpty()&&suppressed.info.supportEmail.isEmpty(),"Header withdrawal resurrected inline data");
                }
                String stale="#profile-title: Stale title\n#sort-order: name\n#profile-web-page-url: https://old.example.com\n"+first()+"\n"+second();
                String staleEncoded=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(stale.getBytes(StandardCharsets.UTF_8));
                String aliases="#profile-name: Current title\n#subscriptions-sort-type: ping\n#homepage: https://current.example.com\n"+staleEncoded;
                for(String payload:new String[]{aliases,java.util.Base64.getEncoder().encodeToString(aliases.getBytes(StandardCharsets.UTF_8))}){
                    TestProviderMetadata current=TestProviderMetadata.read(payload,key->null,now);
                    require("Current title".equals(current.title)&&"ping".equals(current.info.sortOrder)&&"https://current.example.com".equals(current.info.websiteUrl),"Nested canonical alias overrode current provider metadata");
                    require(TestProfiles.parse(payload).profiles.size()==2,"Alias correction lost rows");
                    TestProviderMetadata header=TestProviderMetadata.read(payload,key->"subscription-name".equals(key)?"Header":("sort-order".equals(key)?"":("homepage".equals(key)?"https://header.example.com":null)),now);
                    require("Header".equals(header.title)&&header.info.sortOrder.isEmpty()&&"https://header.example.com".equals(header.info.websiteUrl),"Header alias precedence changed");
                }
                TestProviderMetadata same=TestProviderMetadata.read("#profile-name: Alias\n#profile-title: Canonical\n#subscriptions-sort-type: ping\n#sort-order: none\n"+staleEncoded,key->null,now);
                require("Canonical".equals(same.title)&&"none".equals(same.info.sortOrder),"Current layer priority changed");
                TestProviderMetadata withdrawn=TestProviderMetadata.read("#profile-name: \n#subscriptions-sort-type: \n#homepage: \n"+staleEncoded,key->null,now);
                require(withdrawn.title.isEmpty()&&withdrawn.info.sortOrder.isEmpty()&&withdrawn.info.websiteUrl.isEmpty(),"Withdrawn provider alias revived");
            });
            check("Scheduled refresh timing is conservative across all intervals",()->{
                long hour=3600000L,base=100*hour;
                for(long value:new long[]{hour/2,hour,2*hour,6*hour,12*hour,24*hour}){
                    require(TestRefreshTiming.chosenInterval(value)==value,"Configured interval ignored");
                    require(!TestRefreshTiming.due(base+value-1,base,0,value,-1),"Early retry");
                    require(TestRefreshTiming.due(base+value,base,0,value,-1),"Due attempt rejected");
                    require(!TestRefreshTiming.due(base+value,base,base+1,value,-1),"Newer success ignored");
                    require(!TestRefreshTiming.due(base-1,base,0,value,-1),"Clock rollback duplicates attempt");
                }
                require(TestRefreshTiming.effectiveConfigured(hour,6*hour)==6*hour,"Local source minimum ignored");
                require(TestRefreshTiming.effectiveConfigured(6*hour,hour)==6*hour,"Local source unexpectedly shortened global");
                require(TestRefreshTiming.effectiveConfigured(hour,Long.MAX_VALUE)==hour,"Invalid local source minimum");
                require(TestRefreshTiming.interval(TestRefreshTiming.effectiveConfigured(hour,6*hour),12)==12*hour,"Local source shortened provider");
                require(!TestRefreshTiming.due(base+2*hour,0,base,TestRefreshTiming.effectiveConfigured(hour,6*hour),-1),"Source cooldown bypassed");
                require(TestRefreshTiming.interval(1,0)==6*hour,"Invalid chosen interval");
                require(TestRefreshTiming.interval(hour,24)==24*hour,"Provider longer interval ignored");
                require(TestRefreshTiming.interval(24*hour,1)==24*hour,"Provider shortened user interval");
                require(TestRefreshTiming.interval(hour,Long.MAX_VALUE)==hour,"Overflowed interval");
                require(!TestRefreshTiming.due(0,0,0,hour,0)&&!TestRefreshTiming.due(base,-1,0,hour,0),"Invalid time accepted");
                require(TestRefreshTiming.due(base,0,0,hour,0),"Initial eligible source blocked");
            });
            check("Refresh ownership rejects retired requests and stale finalizers",()->{
                TestRefreshOwnership owner=new TestRefreshOwnership();
                TestRefreshOwnership.Permit old=owner.beginAutomatic("old-source");
                require(old!=null&&owner.beginAutomatic("other")==null,"Concurrent automatic writer admitted");
                AtomicBoolean closed=new AtomicBoolean();
                require(owner.attach(old,()->closed.set(true)),"Lease was not attached");
                TestRefreshOwnership.Permit manual=owner.beginManual("different-source");
                require(manual!=null&&closed.get()&&!owner.valid(old),"Manual action did not retire previous lease");
                AtomicBoolean executed=new AtomicBoolean();
                try{owner.commit(old,()->{executed.set(true);return 1;});throw new AssertionError("Retired commit accepted");}catch(IOException expected){}
                require(!executed.get(),"Retired commit callback ran");
                owner.finish(old);owner.retireAutomatic();
                require(owner.valid(manual)&&owner.beginAutomatic("other")==null,"Late old finish or setting cancellation retired manual");
                owner.finish(manual);
                TestRefreshOwnership.Permit pending=owner.beginAutomatic("new-source");
                owner.retireAutomatic();
                AtomicBoolean late=new AtomicBoolean();
                require(!owner.attach(pending,()->late.set(true))&&late.get(),"Late lease remained active");
                TestRefreshOwnership.Permit next=owner.beginAutomatic("next-source");
                require(next!=null&&owner.commit(next,()->7)==7,"Successor cannot commit");
                owner.finish(pending);require(owner.valid(next),"Stale finish retired successor");
                owner.finish(next);
            });
            check("Provider publication subtitles and logical-row retention",()->{
                TestProfiles.Result alias=TestProfiles.parse(first().replace("#Test-TCP","#Same?serverDescription=Games")+
                    "\n"+first().replace("#Test-TCP","#Other?serverDescription=Fast"));
                require(alias.rows.size()==2&&alias.profiles.size()==2&&"Games".equals(alias.rows.get(0).providerDescription)&&"Fast".equals(alias.rows.get(1).providerDescription),"Provider alias or subtitle lost");
                JSONObject node=TestProfiles.parse(first()).profiles.get(0).outbound.put("tag","member");
                JSONObject group=new JSONObject().put("remarks","AUTO Games").put("description","Provider game plan").put("outbounds",new JSONArray().put(node))
                    .put("routing",new JSONObject().put("balancers",new JSONArray().put(new JSONObject().put("tag","auto").put("selector",new JSONArray().put("member"))))
                    .put("rules",new JSONArray().put(new JSONObject().put("type","field").put("network","tcp,udp").put("balancerTag","auto"))));
                TestProfiles.Result logical=TestProfiles.parse(group.toString());
                require(logical.rows.size()==1&&logical.profiles.size()==1&&"AUTO Games".equals(logical.rows.get(0).name)&&"Provider game plan".equals(logical.rows.get(0).providerDescription),"Logical metadata missing");
                require(alias.losesLogicalRows(logical)&&!alias.preferredOver(logical),"Alternate flat format erased logical publication");
                group.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).remove("balancerTag");
                group.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).put("outboundTag","member");
                TestProfiles.Result incompatible=TestProfiles.parse(group.toString());
                require(incompatible.rows.size()==1&&incompatible.profiles.isEmpty()&&"AUTO Games".equals(incompatible.rows.get(0).name),"Unused balancer silently flattened");
                JSONObject sing=new JSONObject().put("name","Published AUTO").put("description","Single logical row")
                    .put("outbounds",new JSONArray().put(new JSONObject().put("type","selector").put("tag","entry").put("outbounds",new JSONArray().put("hidden")))
                        .put(new JSONObject().put("type","vless").put("tag","hidden").put("server","10.0.2.2").put("server_port",18443).put("uuid",UUID)))
                    .put("route",new JSONObject().put("final","entry"));
                TestProfiles.Result fixed=TestProfiles.parse(sing.toString());
                require(fixed.rows.size()==1&&fixed.profiles.size()==1&&fixed.rows.get(0).profile==fixed.profiles.get(0)&&"Published AUTO".equals(fixed.rows.get(0).name)&&"Single logical row".equals(fixed.rows.get(0).providerDescription)&&"GROUP".equals(fixed.rows.get(0).protocol),"Fixed selector did not preserve exactly one logical publication");
                require(fixed.rows.get(0).profile.outbound.getJSONObject("settings").getInt("port")==18443,"Fixed selector did not preserve its exact member");
                // An exact named default is now supported: keep the one logical publication.
                sing.getJSONArray("outbounds").getJSONObject(0).put("default","hidden");
                TestProfiles.Result explicitDefault=TestProfiles.parse(sing.toString());
                require(explicitDefault.rows.size()==1&&explicitDefault.profiles.size()==1&&"Published AUTO".equals(explicitDefault.rows.get(0).name)&&explicitDefault.rows.get(0).profile==explicitDefault.profiles.get(0),"Explicit default did not retain one logical publication");
                require(explicitDefault.rows.get(0).profile.outbound.getJSONObject("settings").getInt("port")==18443,"Explicit default changed its exact member");
                // An unknown default remains unsupported. Never publish its hidden leaf separately.
                sing.getJSONArray("outbounds").getJSONObject(0).put("default","absent");
                TestProfiles.Result unsupported=TestProfiles.parse(sing.toString());
                require(unsupported.rows.size()==1&&unsupported.profiles.isEmpty()&&"Published AUTO".equals(unsupported.rows.get(0).name),"Hidden member published independently");
            });
            check("Open real test application and import two profiles",()->{
                Intent i=new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ui=(TestActivity)startActivitySync(i);
                waitFor(()->importReady(),"Initial encrypted store not ready");
                paste(first()+"\n"+second());
                waitFor(()->count()==2&&importReady(),"UI import failed");
                waitFor(()->TestDiagnostics.snapshot().contains("IMPORT_OK profiles=2")&&TestDiagnostics.snapshot().contains("IMPORT_DETAIL format="),"Initial import diagnostic timings missing");
            });
            check("Native ownership refuses competing VPN start and permits next exact TUN",()->{
                File directory=getTargetContext().getNoBackupFilesDir();
                ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                try(TestNativeLease lease=TestNativeLease.tryAcquire(directory)){
                    require(lease!=null,"Initial fixture ownership unavailable");
                    clickConnect(0);
                    waitFor(()->!TestVpnService.busy&&!TestVpnService.active&&TestVpnService.status.contains("ядро занято"),"Busy native owner accepted or wrong status");
                    require(TestNativeLease.heldInProcess()&&TestNativeLease.tryAcquire(directory)==null,"Rejected VPN released another owner's lease");
                    String history=TestDiagnostics.snapshot();int startAt=history.lastIndexOf("VPN_START");
                    require(startAt>=0&&!history.substring(startAt).contains("VPN_TUN_OK"),"Rejected start established TUN");
                    require(TestVpnService.ownVpn(cm)==null,"Rejected start owns VPN");
                    stopped();
                }
                require(!TestNativeLease.heldInProcess(),"Fixture lease not released");
                try{
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"VPN after exact ownership release failed");
                    require(TestNativeLease.heldInProcess()&&TestNativeLease.tryAcquire(directory)==null,"Active VPN did not retain lease");
                    http("198.18.0.1","10.78.0.2");
                }finally{stopped();}
                try(TestNativeLease next=TestNativeLease.tryAcquire(directory)){
                    require(next!=null,"Stopped real VPN left its lease locked");
                }
                report.append("NATIVE_OWNER_TUN_WITNESS_PASS\n");
            });
            check("Private probe process excludes actual VPN and stale token cannot release successor",()->{
                Context context=getTargetContext();
                java.util.concurrent.CountDownLatch bound=new java.util.concurrent.CountDownLatch(1);
                AtomicReference<IBinder> remote=new AtomicReference<>();
                ServiceConnection connection=new ServiceConnection(){
                    @Override public void onServiceConnected(ComponentName name,IBinder service){remote.set(service);bound.countDown();}
                    @Override public void onServiceDisconnected(ComponentName name){remote.set(null);}
                };
                require(context.bindService(new Intent(context,TestProbeReservationService.class),connection,Context.BIND_AUTO_CREATE),"Private process bind failed");
                IBinder a=new Binder(),b=new Binder();
                boolean stillBound=true;
                File directory=context.getNoBackupFilesDir();
                ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                try{
                    require(bound.await(10,java.util.concurrent.TimeUnit.SECONDS)&&remote.get()!=null,"Private process bind timed out");
                    IBinder service=remote.get();
                    TestProbeReservationService.Result acquired=TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,a);
                    require(acquired.status==TestProbeReservationService.OK&&acquired.pid!=android.os.Process.myPid()&&acquired.physical==null,"Remote reservation was not in a different process");
                    require(!TestNativeLease.heldInProcess()&&TestNativeLease.tryAcquire(directory)==null,"Cross-process lease not exclusive");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,b).status==TestProbeReservationService.BUSY,"Competing token got lease");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,b).status==TestProbeReservationService.BUSY,"Wrong token released lease");
                    // Start through the real application entry point while an
                    // independent app process owns the reservation.
                    clickConnect(0);
                    waitFor(()->!TestVpnService.busy&&!TestVpnService.active&&TestVpnService.status.contains("ядро занято"),"Remote owner did not exclude VPN");
                    String history=TestDiagnostics.snapshot();int startAt=history.lastIndexOf("VPN_START");
                    require(startAt>=0&&!history.substring(startAt).contains("VPN_TUN_OK"),"Remote-busy VPN established TUN");
                    require(TestVpnService.ownVpn(cm)==null&&TestNativeLease.tryAcquire(directory)==null,"Remote reservation was released by rejected VPN");
                    stopped();
                    require(TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,a).status==TestProbeReservationService.OK,"Exact owner failed to release");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,b).status==TestProbeReservationService.OK,"Successor reservation failed");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,a).status==TestProbeReservationService.BUSY,"Stale token released successor");
                    require(TestNativeLease.tryAcquire(directory)==null,"Stale release exposed successor");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,b).status==TestProbeReservationService.OK,"Successor failed to release");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,a).status==TestProbeReservationService.BUSY,"Unauthenticated probe permit accepted");
                    TestProbeAuthority.Permit permit=TestProbeAuthority.issue(cm);
                    require(permit!=null,"Main physical authority unavailable");
                    try{
                        require(TestProbeAuthority.issue(cm)==null,"Second main permit issued");
                        TestProbeReservationService.Result captured=TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,permit);
                        require(captured.status==TestProbeReservationService.OK&&captured.pid!=android.os.Process.myPid(),"Authorized remote reservation failed");
                        require(permit.physical.equals(captured.physical)&&permit.physical.equals(cm.getActiveNetwork()),"Remote did not receive exact main physical Network");
                        report.append("PRIVATE_PROBE_NETWORK_CAPTURE_PASS\n");
                        require(TestNativeLease.tryAcquire(directory)==null,"Authorized reservation not exclusive");
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"VPN did not revoke and await remote permit");
                        require(TestProbeAuthority.issue(cm)==null,"Main issued permission during live VPN");
                        TestProbeReservationService.Result revoked=TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,permit);
                        require(revoked.status==TestProbeReservationService.BUSY&&revoked.physical==null,"Revoked permit overlapped VPN");
                        require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,a).status==TestProbeReservationService.BUSY,"Remote owner overlapped live VPN");
                        http("198.18.0.1","10.78.0.2");
                        stopped();
                        require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,permit).status==TestProbeReservationService.BUSY,"Revoked permit became valid again");
                        report.append("MAIN_PROBE_AUTHORITY_VPN_START_PASS\n");
                    }finally{permit.close();}

                    String probeLink="vless://"+UUID+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#RemoteProbe";
                    String[] ext=extended();
                    String socksProbe="socks5://fixture:test%3Asecret@10.0.2.2:18461#SOCKS";
                    String httpProbe="http://fixture:test%3Asecret@10.0.2.2:18462#HTTP";
                    String httpsProbe="https://fixture:test%3Asecret@10.0.2.2:18463?sni=fixture.test&pinSHA256="+pin+"#HTTPS";
                    String[] xhttpProbes=new String[2];
                    for(int i=0;i<2;i++){
                        JSONObject tlsConfig=new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",pin)
                            .put("alpn",new JSONArray().put(i==0?"h2":"http/1.1"));
                        JSONObject streamConfig=new JSONObject().put("network","xhttp").put("security","tls").put("tlsSettings",tlsConfig)
                            .put("xhttpSettings",new JSONObject().put("host","fixture.test").put("path","/fixture").put("mode","stream-one"));
                        JSONObject credentials=new JSONObject().put("address","10.0.2.2").put("port",19400+i).put("id",UUID).put("encryption","none");
                        xhttpProbes[i]=new JSONObject().put("remarks","Probe-XHTTP-"+i)
                            .put("outbounds",new JSONArray().put(new JSONObject().put("protocol","vless").put("settings",credentials).put("streamSettings",streamConfig))).toString();
                        TestProfiles.Result candidate=TestProfiles.parse(xhttpProbes[i]);
                        require(candidate.rows.size()==1&&TestHttpsProbe.eligible(candidate.rows.get(0)),"Explicit XHTTP not eligible");
                        for(String unsafe:new String[]{"stream-up","packet-up","auto","h3","extra","multiple-alpn"}){
                            TestProfiles.Row row=TestProfiles.parse(xhttpProbes[i]).rows.get(0);
                            JSONObject stream=row.profile.outbound.getJSONObject("streamSettings");
                            JSONObject options=stream.getJSONObject("xhttpSettings");
                            if("h3".equals(unsafe))stream.getJSONObject("tlsSettings").put("alpn",new JSONArray().put("h3"));
                            else if("multiple-alpn".equals(unsafe))stream.getJSONObject("tlsSettings").put("alpn",new JSONArray().put("h2").put("h3"));
                            else if("extra".equals(unsafe))options.put("extra",new JSONObject().put("downloadSettings",new JSONObject()));
                            else options.put("mode",unsafe);
                            require(TestHttpsBatch.serialized(row)==null,"Unproven XHTTP option admitted: "+unsafe);
                        }
                    }
                    String[] probeNames={"VLESS","VLESS-REALITY","VMess","Trojan","Shadowsocks","Shadowsocks-2022","SOCKS5","HTTP","HTTPS","VLESS-WS-TLS","VLESS-gRPC-TLS","VLESS-HTTPUpgrade-TLS","VLESS-XHTTP-H2","VLESS-XHTTP-H1"};
                    String[] probeLinks={probeLink,ext[1],ext[6],ext[7],ext[8],ext[9],socksProbe,httpProbe,httpsProbe,ext[4],ext[5],ext[10],xhttpProbes[0],xhttpProbes[1]};
                    for(int branch=0;branch<probeLinks.length;branch++){
                        String candidate=probeLinks[branch];
                        if(branch>=9){
                            TestProfiles.Result parsed=TestProfiles.parse(candidate);
                            require(parsed.rows.size()==1,"Transport import failed");
                            candidate=TestHttpsBatch.serialized(parsed.rows.get(0));
                            require(candidate!=null,"Transport row not eligible for HTTPS UI");
                            require(TestProfiles.parse(candidate).rows.size()==1,"Canonical transport row not reparsed");
                            // An unrecognized transport option must not turn
                            // into a different, apparently successful check.
                            JSONObject stream=parsed.rows.get(0).profile.outbound.getJSONObject("streamSettings");
                            JSONObject options=stream.getJSONObject(stream.getString("network")+"Settings");
                            options.put("unexpectedProbeOption",true);
                            require(TestHttpsBatch.serialized(parsed.rows.get(0))==null,"Unknown transport option admitted");
                        }
                        for(int method=0;method<2;method++){
                            TestProbeAuthority.Permit probe=TestProbeAuthority.issue(cm);
                            require(probe!=null,"Fresh probe permit unavailable");
                            try{
                                require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,probe).status==TestProbeReservationService.OK,"Remote probe reservation refused");
                                TestHttpsProbe.Result outcome=TestProbeReservationService.requestMeasurement(service,probe,candidate,method,6000,certDer);
                                require(outcome.ok&&outcome.ms>=0&&"OK".equals(outcome.stage),"Remote HTTPS "+probeNames[branch]+" failed: "+outcome.stage);
                                try(TestNativeLease available=TestNativeLease.tryAcquire(directory)){require(available!=null,"Remote worker leaked native lease");}
                                require(!TestProbeReservationService.requestMeasurement(service,probe,candidate,method,6000,certDer).ok,"Without reservation repeated probe succeeded");
                            }finally{probe.close();}
                        }
                        report.append("PRIVATE_PROBE_PROTOCOL_PASS "+probeNames[branch]+" GET HEAD\n");
                    }
                    report.append("PRIVATE_PROBE_HTTPS_GET_HEAD_PASS\n");
                    // The emulator's actual physical DNS server serves these
                    // names. No fake resolver or hosts-file substitution.
                    if(physicalDns){
                        String[] namedLinks={probeLink.replace("10.0.2.2","probe-remote.vento-fixture.test"),httpsProbe.replace("10.0.2.2","probe-remote.vento-fixture.test")};
                        for(String named:namedLinks)for(int method=0;method<2;method++){
                            TestProbeAuthority.Permit probe=TestProbeAuthority.issue(cm);
                            require(probe!=null,"Named probe permit unavailable");
                            try{
                                require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,probe).status==TestProbeReservationService.OK,"Named probe reservation refused");
                                TestHttpsProbe.Result outcome=TestProbeReservationService.requestMeasurement(service,probe,named,method,6000,certDer);
                                require(outcome.ok&&"OK".equals(outcome.stage),"Named HTTPS failed: "+outcome.stage);
                                try(TestNativeLease available=TestNativeLease.tryAcquire(directory)){require(available!=null,"Named probe leaked lease");}
                            }finally{probe.close();}
                        }
                        TestProbeAuthority.Permit missing=TestProbeAuthority.issue(cm);
                        require(missing!=null,"Missing DNS permit unavailable");
                        try{
                            require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,missing).status==TestProbeReservationService.OK,"Missing DNS reservation refused");
                            TestHttpsProbe.Result result=TestProbeReservationService.requestMeasurement(service,missing,probeLink.replace("10.0.2.2","probe-missing.vento-fixture.test"),0,6000,certDer);
                            require(!result.ok&&"DNS".equals(result.stage),"NXDOMAIN did not fail before native: "+result.stage);
                            try(TestNativeLease available=TestNativeLease.tryAcquire(directory)){require(available!=null,"NXDOMAIN leaked lease");}
                        }finally{missing.close();}
                        TestProbeAuthority.Permit heldDns=TestProbeAuthority.issue(cm);
                        require(heldDns!=null,"Held DNS permit unavailable");
                        java.util.concurrent.ExecutorService dnsWorker=java.util.concurrent.Executors.newSingleThreadExecutor();
                        try{
                            require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,heldDns).status==TestProbeReservationService.OK,"Held DNS reservation refused");
                            java.util.concurrent.Future<TestHttpsProbe.Result> pending=dnsWorker.submit(()->TestProbeReservationService.requestMeasurement(service,heldDns,probeLink.replace("10.0.2.2","probe-hold.vento-fixture.test"),0,8000,certDer));
                            long until=SystemClock.elapsedRealtime()+1800;
                            while(!TestProbeReservationService.fixtureDnsSent(service,heldDns)&&SystemClock.elapsedRealtime()<until){require(!pending.isDone(),"Held DNS finished before dispatch");SystemClock.sleep(20);}
                            require(TestProbeReservationService.fixtureDnsSent(service,heldDns)&&!pending.isDone(),"Held DNS was not dispatched");
                            SystemClock.sleep(300);
                            require(TestNativeLease.tryAcquire(directory)==null,"DNS released native lease early");
                            clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"VPN failed to retire DNS worker");
                            TestHttpsProbe.Result retired=pending.get(4,java.util.concurrent.TimeUnit.SECONDS);
                            require(!retired.ok&&"RETIRED".equals(retired.stage),"Retired DNS did not fail closed: "+retired.stage);
                            http("198.18.0.1","10.78.0.2");stopped();
                        }finally{heldDns.close();dnsWorker.shutdownNow();}
                        report.append("PRIVATE_PROBE_PHYSICAL_DNS_PASS GET HEAD NXDOMAIN REVOKE\n");
                    }
                    String wrongPin=(pin.charAt(0)=='0'?"1":"0")+pin.substring(1);
                    String[] rejected={socksProbe.replace("test%3Asecret","wrong"),httpProbe.replace("test%3Asecret","wrong"),httpsProbe.replace(pin,wrongPin),ext[4].replace(pin,wrongPin),ext[5].replace(pin,wrongPin),ext[10].replace(pin,wrongPin),xhttpProbes[0].replace(pin,wrongPin),xhttpProbes[1].replace(pin,wrongPin)};
                    String[] rejectedNames={"SOCKS5-AUTH","HTTP-AUTH","HTTPS-PIN","VLESS-WS-PIN","VLESS-gRPC-PIN","VLESS-HTTPUpgrade-PIN","VLESS-XHTTP-H2-PIN","VLESS-XHTTP-H1-PIN"};
                    for(int n=0;n<rejected.length;n++){
                        TestProbeAuthority.Permit probe=TestProbeAuthority.issue(cm);
                        require(probe!=null,"Negative probe permit unavailable");
                        try{
                            require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,probe).status==TestProbeReservationService.OK,"Negative probe reservation refused");
                            TestHttpsProbe.Result negative=TestProbeReservationService.requestMeasurement(service,probe,rejected[n],0,6000,certDer);
                            require(!negative.ok&&!java.util.Arrays.asList("INELIGIBLE","FIXTURE_DENIED","OWNER","INVALID","NO_ENDPOINT_WITNESS","CLEANUP").contains(negative.stage),
                                "Negative probe did not exercise the upstream for "+rejectedNames[n]+": "+negative.stage);
                            try(TestNativeLease available=TestNativeLease.tryAcquire(directory)){require(available!=null,"Rejected probe leaked lease");}
                            report.append("PRIVATE_PROBE_REJECT_PASS "+rejectedNames[n]+"\n");
                        }finally{probe.close();}
                    }
                    TestProbeAuthority.Permit hold=TestProbeAuthority.issue(cm);
                    require(hold!=null,"Hold permission unavailable");
                    java.util.concurrent.ExecutorService worker=java.util.concurrent.Executors.newSingleThreadExecutor();
                    try{
                        require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,hold).status==TestProbeReservationService.OK,"Hold reservation refused");
                        java.util.concurrent.Future<TestHttpsProbe.Result> inFlight=worker.submit(()->TestProbeReservationService.requestMeasurement(service,hold,probeLink,2,8000,certDer));
                        long deadline=SystemClock.elapsedRealtime()+5000;
                        while(!TestProbeReservationService.fixtureSent(service,hold)&&SystemClock.elapsedRealtime()<deadline){require(!inFlight.isDone(),"Hold finished before request");SystemClock.sleep(30);}
                        require(TestProbeReservationService.fixtureSent(service,hold)&&!inFlight.isDone(),"Remote TLS request never sent");
                        SystemClock.sleep(300);
                        require(TestNativeLease.tryAcquire(directory)==null,"Live probe released lease before VPN");
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"VPN did not await actual probe retirement");
                        TestHttpsProbe.Result retired=inFlight.get(5,java.util.concurrent.TimeUnit.SECONDS);
                        require(!retired.ok,"Retired HTTPS probe reported success");
                        require(TestProbeAuthority.issue(cm)==null,"Main issued probe while VPN active");
                        http("198.18.0.1","10.78.0.2");
                        stopped();
                        require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE_AUTHORIZED,hold).status==TestProbeReservationService.BUSY,"Retired probe permit revived");
                        report.append("PRIVATE_PROBE_HTTPS_VPN_REVOCATION_PASS\n");
                    }finally{hold.close();worker.shutdownNow();}
                    require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,a).status==TestProbeReservationService.OK,"Remote could not acquire after VPN stop");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,a).status==TestProbeReservationService.OK,"Final remote release failed");
                    require(TestProbeReservationService.request(service,TestProbeReservationService.ACQUIRE,a).status==TestProbeReservationService.OK,"Remote teardown fixture unavailable");
                    context.unbindService(connection);stillBound=false;
                    waitFor(()->{
                        try(TestNativeLease available=TestNativeLease.tryAcquire(directory)){return available!=null;}
                        catch(IOException e){throw new AssertionError("Reservation cleanup failed",e);}
                    },"Unbound process kept reservation");
                    report.append("PRIVATE_PROCESS_OWNER_TUN_WITNESS_PASS\n");
                }finally{
                    try{stopped();}finally{
                        if(stillBound){
                            IBinder service=remote.get();
                            if(service!=null){
                                try{TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,a);}catch(Exception ignored){}
                                try{TestProbeReservationService.request(service,TestProbeReservationService.RELEASE,b);}catch(Exception ignored){}
                            }
                            context.unbindService(connection);
                        }
                    }
                }
            });
            check("Ping timeout settings save cancel and actual per check deadline",()->{
                Context c=getTargetContext();
                TestPingSettings initial=TestPingSettings.read(c);
                TestPingSettings chosen=new TestPingSettings(1000,3000,60000);
                require(initial.equals(TestPingSettings.DEFAULT),"Unexpected legacy ping settings defaults");
                String originalMethod=c.getSharedPreferences(TestPingSettings.PREFS,Context.MODE_PRIVATE).getString("method","TCP");
                try{
                    for(int attempt=0;attempt<2;attempt++){
                        final boolean save=attempt==1;
                        runOnMainSync(()->ui.findViewById(TestActivity.PING_MODE_ID).performClick());
                        waitFor(()->{
                            AtomicBoolean ready=new AtomicBoolean();
                            runOnMainSync(()->{AlertDialog d=ui.pingModeDialogForFixture();ready.set(d!=null&&d.isShowing()&&d.getButton(AlertDialog.BUTTON_NEUTRAL)!=null);});
                            return ready.get();
                        },"Ping method dialog missing timeout option");
                        runOnMainSync(()->ui.pingModeDialogForFixture().getButton(AlertDialog.BUTTON_NEUTRAL).performClick());
                        waitFor(()->{
                            AtomicBoolean ready=new AtomicBoolean();
                            runOnMainSync(()->{AlertDialog d=ui.pingLimitsDialogForFixture();ready.set(d!=null&&d.isShowing());});
                            return ready.get();
                        },"Ping timeout dialog missing");
                        runOnMainSync(()->{
                            AlertDialog d=ui.pingLimitsDialogForFixture();
                            Spinner a=d.findViewById(TestActivity.PING_TCP_TIMEOUT_ID),b=d.findViewById(TestActivity.PING_HTTPS_TIMEOUT_ID),z=d.findViewById(TestActivity.PING_BUDGET_ID);
                            require(a.getSelectedItemPosition()==1&&b.getSelectedItemPosition()==2&&z.getSelectedItemPosition()==0,"Cancel changed persisted timeout");
                            a.setSelection(0);b.setSelection(1);z.setSelection(1);
                            d.getButton(save?AlertDialog.BUTTON_POSITIVE:AlertDialog.BUTTON_NEGATIVE).performClick();
                        });
                        waitFor(()->{
                            AtomicBoolean closed=new AtomicBoolean();
                            runOnMainSync(()->closed.set(ui.pingLimitsDialogForFixture()==null));
                            return closed.get()&&TestPingSettings.read(c).equals(save?chosen:initial);
                        },save?"Ping timeout save not persisted":"Ping timeout cancel changed storage");
                    }
                    require(!TestPingSettings.replace(c,initial,initial),"Stale timeout editor overwrote selected limits");
                    require(originalMethod.equals(c.getSharedPreferences(TestPingSettings.PREFS,Context.MODE_PRIVATE).getString("method","TCP")),"Timeout changed ping method");
                    ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
                    Network physical=TestPing.physical(cm);require(physical!=null,"Physical fixture network unavailable");
                    AtomicReference<CancellationSignal> dnsSignal=new AtomicReference<>();
                    TestPing.Check check=new TestPing.Check(cm,physical,TestPingSettings.read(c),(network,host,signal,callback)->{
                        require(network.equals(physical)&&host.equals("parked.invalid"),"Timeout check used wrong network");
                        dnsSignal.set(signal);
                    });
                    TestProfiles.Result rows=TestProfiles.parse(first().replace("10.0.2.2","parked.invalid"));
                    long start=SystemClock.elapsedRealtime();
                    TestPing.Batch batch=check.run(rows.rows,null);
                    long elapsed=SystemClock.elapsedRealtime()-start;
                    require(!batch.cancelled&&batch.values.size()==1&&batch.lookup(rows.rows.get(0)).ms==-1&&dnsSignal.get()!=null&&dnsSignal.get().isCanceled()&&elapsed>=850&&elapsed<3500,"Configured TCP timeout not applied: "+elapsed);
                    TestHttpsBatch.Check https=new TestHttpsBatch.Check(c,cm,physical,TestHttpsProbe.Method.GET,certDer,TestPingSettings.read(c));
                    TestProfiles.Result exact=TestProfiles.parse(first());
                    TestHttpsBatch.Batch measured=https.run(exact.rows,null);
                    require(!measured.cancelled&&measured.lookup(0)!=null&&measured.lookup(0).result.ok&&https.limits.httpsMs==3000&&https.limits.budgetMs==60000,"Configured HTTPS check failed");
                    report.append("PING_TIMING_UI_PASS deferred=1 cancel=1 persisted=1 stale=1 tcp_ms=").append(elapsed).append(" https=1 budget=60000\n");
                }finally{
                    TestPingSettings.replace(c,TestPingSettings.read(c),initial);
                }
            });
            check("Explicit ping STOP retains only completed exact samples",()->{
                Context c=getTargetContext();ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
                Network net=TestPing.physical(cm);require(net!=null,"Missing physical fixture network");
                TestProfiles.Result tcpRows=TestProfiles.parse(first()+"\n"+first().replace("10.0.2.2","parked.invalid").replace("Test-TCP","Held-DNS"));
                require(tcpRows.rows.size()==2,"TCP cancellation rows missing");
                final String tcpKey="fixture-partial-tcp",httpsKey="fixture-partial-https";
                java.util.concurrent.ExecutorService exec=java.util.concurrent.Executors.newSingleThreadExecutor();
                try{
                    for(boolean explicit:new boolean[]{true,false}){
                        AtomicReference<CancellationSignal> signal=new AtomicReference<>();
                        TestPing.Check test=new TestPing.Check(cm,net,(network,host,cancel,callback)->{
                            require(net.equals(network)&&"parked.invalid".equals(host),"Wrong held TCP resolver target");
                            signal.set(cancel);
                        });
                        java.util.concurrent.Future<TestPing.Batch> future=exec.submit(()->test.run(tcpRows.rows,null));
                        try{
                            waitFor(()->test.completed.get()==1&&signal.get()!=null,"First TCP result not completed before held DNS");
                            if(explicit)test.cancelExplicit();else test.cancel();
                            TestPing.Batch partial=future.get(5,java.util.concurrent.TimeUnit.SECONDS);
                            require(partial.cancelled&&partial.partial==explicit&&signal.get().isCanceled(),"Wrong TCP retirement mode");
                            if(explicit){
                                require(partial.values.size()==1&&partial.lookup(tcpRows.rows.get(0)).ms>0&&partial.lookup(tcpRows.rows.get(1))==null&&test.explicitStillValid(),"TCP STOP lost or fabricated a measurement");
                                TestPing.remember(tcpKey,partial);
                                require(TestPing.cached(tcpKey)==partial,"Stopped exact TCP sample not retained");
                            }else{
                                require(partial.values.isEmpty()&&!test.explicitStillValid(),"Invalidated TCP result escaped");
                                TestPing.remember(tcpKey,partial);
                                require(TestPing.cached(tcpKey)!=null&&TestPing.cached(tcpKey).values.size()==1,"Invalidation overwrote prior TCP result");
                            }
                        }finally{test.cancel();future.cancel(true);}
                    }
                    if(physicalDns){
                        TestProfiles.Result httpsRows=TestProfiles.parse(first()+"\n"+first().replace("10.0.2.2","probe-hold.vento-fixture.test").replace("Test-TCP","Held-DNS"));
                        require(httpsRows.rows.size()==2,"HTTPS cancellation rows missing");
                        for(boolean explicit:new boolean[]{true,false}){
                            TestHttpsBatch.Check test=new TestHttpsBatch.Check(c,cm,net,TestHttpsProbe.Method.GET,certDer);
                            java.util.concurrent.Future<TestHttpsBatch.Batch> future=exec.submit(()->test.run(httpsRows.rows,null));
                            try{
                                waitFor(()->{
                                    if(test.completed.get()!=1||test.permit.get()==null||test.service.getNow(null)==null)return false;
                                    try{return TestProbeReservationService.fixtureDnsSent(test.service.getNow(null),test.permit.get());}
                                    catch(Exception e){return false;}
                                },"First HTTPS exact result not completed before held DNS");
                                if(explicit)test.cancelExplicit();else test.cancel();
                                TestHttpsBatch.Batch partial=future.get(6,java.util.concurrent.TimeUnit.SECONDS);
                                require(partial.cancelled&&partial.partial==explicit,"Wrong HTTPS retirement mode");
                                if(explicit){
                                    require(partial.values.size()==1&&partial.lookup(0)!=null&&partial.lookup(0).result.ok&&partial.lookup(1)==null&&test.explicitStillValid(),"HTTPS STOP lost or fabricated a measurement");
                                    TestHttpsBatch.remember(httpsKey,partial);
                                    require(TestHttpsBatch.cached(httpsKey,TestHttpsProbe.Method.GET)==partial,"Completed HTTPS sample not retained");
                                }else{
                                    require(partial.values.isEmpty()&&!test.explicitStillValid(),"Invalidated HTTPS result escaped");
                                    TestHttpsBatch.remember(httpsKey,partial);
                                    require(TestHttpsBatch.cached(httpsKey,TestHttpsProbe.Method.GET)!=null&&TestHttpsBatch.cached(httpsKey,TestHttpsProbe.Method.GET).values.size()==1,"Invalidation overwrote prior HTTPS result");
                                }
                                try(TestNativeLease available=TestNativeLease.tryAcquire(c.getNoBackupFilesDir())){require(available!=null,"Cancelled HTTPS worker leaked native lease");}
                            }finally{test.cancel();future.cancel(true);}
                        }
                    }
                    report.append("PING_EXPLICIT_STOP_PASS tcp=1 invalidation=1 https=").append(physicalDns?1:0).append(" no_fabricated=1\n");
                }finally{exec.shutdownNow();TestPing.forget(tcpKey);TestHttpsBatch.forget(httpsKey);}
            });
            check("HTTPS ping UI selects exact profile and separate GET HEAD cache",()->{
                selectGroup(0,2);
                String snapshot=TestSubscriptions.load(getTargetContext()).get(0).snapshotId;
                runOnMainSync(()->ui.httpsFixtureCertForTest=certDer);
                try{
                    for(int choice=1;choice<=2;choice++){
                        final int index=choice;
                        runOnMainSync(()->ui.findViewById(TestActivity.PING_MODE_ID).performClick());
                        waitFor(()->{
                            AtomicBoolean ready=new AtomicBoolean();
                            runOnMainSync(()->{AlertDialog d=ui.pingModeDialogForFixture();ready.set(d!=null&&d.isShowing()&&d.getListView().getChildCount()>=3);});
                            return ready.get();
                        },"HTTPS method menu missing");
                        runOnMainSync(()->{
                            ListView list=ui.pingModeDialogForFixture().getListView();
                            list.performItemClick(list.getChildAt(index),index,list.getItemIdAtPosition(index));
                            ui.findViewById(TestActivity.PING_ID).performClick();
                        });
                        waitFor(()->importReady(),"HTTPS UI batch did not finish");
                        TestHttpsProbe.Method method=TestHttpsProbe.Method.values()[choice-1];
                        TestHttpsBatch.Batch batch=TestHttpsBatch.cached(snapshot,method);
                        require(batch!=null&&batch.eligible==1&&batch.unsupported==1&&batch.values.size()==1&&batch.lookup(0)!=null&&batch.lookup(0).result.ok&&batch.lookup(1)==null,
                            "Incorrect HTTPS UI result or unsupported XHTTP leaf measured");
                        runOnMainSync(()->{
                            require(ui.pingDisplay(0).matches(".*HTTPS "+method.name()+" [0-9]+ мс$"),"HTTPS row latency not rendered");
                            require(ui.pingDisplay(1).contains("не применим"),"Unsupported row incorrectly labelled");
                        });
                        require(TestPing.cached(snapshot)==null,"HTTPS result populated TCP endpoint cache");
                        if(choice==1)require(TestHttpsBatch.cached(snapshot,TestHttpsProbe.Method.HEAD)==null,"GET populated HEAD cache");
                        else require(TestHttpsBatch.cached(snapshot,TestHttpsProbe.Method.GET)!=batch,"Separate HTTPS method cache overwritten");
                    }
                    // Reopen the real Activity: method preference and fresh cache
                    // survive separately, and opening does not issue a new probe.
                    runOnMainSync(()->ui.finish());
                    waitFor(()->ui.isDestroyed(),"HTTPS settings Activity did not close");
                    ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==1&&count()==2&&importReady(),"HTTPS settings Activity did not restore catalog");
                    runOnMainSync(()->{
                        require("Пинг HEAD".contentEquals(((Button)ui.findViewById(TestActivity.PING_ID)).getText()),"HTTPS method not restored");
                        require(ui.pingDisplay(0).matches(".*HTTPS HEAD [0-9]+ мс$"),"Fresh HEAD cache not restored");
                        require(ui.pingDisplay(1).contains("не применим"),"Unsupported row changed after reopen");
                    });
                    report.append("HTTPS_UI_METHOD_REOPEN_PASS\n");
                    captureFixture("https-ping-ui",TestActivity.PROFILES_ID);
                    ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                    Network network=TestPing.physical(cm);
                    require(network!=null,"Missing physical network for distinct auth test");
                    TestProfiles.Result collision=TestProfiles.parse(first()+"\n"+first().replace(UUID,"11111111-2222-4333-8444-555555555555").replace("Test-TCP","Bad-auth"));
                    require(collision.rows.size()==2,"Distinct authentication rows lost");
                    TestHttpsBatch.Check check=new TestHttpsBatch.Check(getTargetContext(),cm,network,TestHttpsProbe.Method.GET,certDer);
                    TestHttpsBatch.Batch distinct=check.run(collision.rows,null);
                    require(!distinct.cancelled&&distinct.eligible==2&&distinct.values.size()==2&&distinct.lookup(0).result.ok&&!distinct.lookup(1).result.ok,
                        "Shared endpoint got wrong HTTPS result for different credentials");
                    TestHttpsBatch.Check cancelled=new TestHttpsBatch.Check(getTargetContext(),cm,network,TestHttpsProbe.Method.GET,certDer);
                    cancelled.cancel();TestHttpsBatch.Batch skipped=cancelled.run(collision.rows,null);
                    require(skipped.cancelled&&skipped.values.isEmpty(),"Cancelled HTTPS batch produced measurements");
                    try(TestNativeLease available=TestNativeLease.tryAcquire(getTargetContext().getNoBackupFilesDir())){require(available!=null,"HTTPS UI leaked lease");}
                    report.append("HTTPS_UI_METHOD_ROW_CACHE_PASS\n");
                }finally{
                    runOnMainSync(()->{ui.httpsFixtureCertForTest=null;ui.findViewById(TestActivity.PING_MODE_ID).performClick();});
                    waitFor(()->{
                        AtomicBoolean ready=new AtomicBoolean();
                        runOnMainSync(()->{AlertDialog d=ui.pingModeDialogForFixture();ready.set(d!=null&&d.isShowing()&&d.getListView().getChildCount()>=3);});
                        return ready.get();
                    },"TCP restore menu missing");
                    runOnMainSync(()->{ListView list=ui.pingModeDialogForFixture().getListView();list.performItemClick(list.getChildAt(0),0,list.getItemIdAtPosition(0));});
                }
            });
            check("Connect via UI full IPv4 and IPv6 TUN VLESS/TCP",()->{
                require(ui!=null,"No Activity");
                try{
                    clickConnect(0);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"UI VPN failed");
                    waitFor(()->TestDiagnostics.snapshot().contains("VPN_READY ms=")&&TestDiagnostics.snapshot().contains("VPN_TUN_OK ms="),"VPN stage timings missing");
                    http("198.18.0.1","10.78.0.2");http("2001:db8:78::1","fd78::2");
                    long connected=TestVpnService.connectedAtElapsed;
                    require(connected>0&&"Test-TCP".equals(TestVpnService.connectedName),"Wrong actual connected name/timestamp");
                    AtomicReference<String> oldTimer=new AtomicReference<>("");
                    waitFor(()->{
                        AtomicBoolean ready=new AtomicBoolean();
                        runOnMainSync(()->{
                            TextView session=ui.findViewById(TestActivity.SESSION_ID);
                            String text=session.getText().toString();
                            ready.set(session.getVisibility()==android.view.View.VISIBLE&&text.startsWith("Test-TCP · "));
                            if(ready.get())oldTimer.set(text);
                        });
                        return ready.get();
                    },"Session name not rendered");
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Activity did not close during VPN");
                    SystemClock.sleep(1200);
                    Intent reopened=new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ui=(TestActivity)startActivitySync(reopened);
                    waitFor(()->{AtomicBoolean ok=new AtomicBoolean();runOnMainSync(()->{
                        TextView session=ui.findViewById(TestActivity.SESSION_ID);
                        ok.set(session.getVisibility()==android.view.View.VISIBLE&&session.getText().toString().startsWith("Test-TCP · ")
                            &&!oldTimer.get().equals(session.getText().toString()));});return ok.get();},"Session name or timer reset after Activity reopen");
                    require(TestVpnService.active&&TestVpnService.connectedAtElapsed==connected,"VPN service timer restarted");
                    waitFor(()->groups()==1&&count()==2,"Active Activity did not restore subscription");
                    http("198.18.0.1","10.78.0.2");
                    captureFixture("session-ui",TestActivity.SESSION_ID);
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                } finally {stopped();}
            });
            check("Switch via UI to FULL TUN XHTTP REALITY and disconnect",()->{
                require(TestVpnService.connectedAtElapsed==0&&TestVpnService.connectedName.isEmpty(),"Disconnected session left stale timer or name");
                require(ui!=null,"No Activity");
                try{
                    clickConnect(1);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"UI VPN failed");
                    http("198.18.0.1","10.78.0.2");
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                } finally {stopped();}
            });
            check("Dead valid manual profile starts TUN without verified internet and rejects lease",()->{
                ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                Network physical=TestPing.physical(cm);require(physical!=null,"Missing physical network");
                SubscriptionLease lease=new SubscriptionLease(cm,physical);
                int before=groups();
                try{
                    paste(vless(18459,"type=tcp&security=none","Unavailable-TCP"));
                    waitFor(()->groups()==before+1&&count()==1&&importReady(),"Dead profile missing");
                    long start=SystemClock.elapsedRealtime();
                    clickConnect(0);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Manual dead TUN not ready");
                    report.append("MANUAL_DEAD_READY_MS=").append(SystemClock.elapsedRealtime()-start).append('\n');
                    require(TestVpnService.ownVpn(cm)!=null&&TestVpnService.status.startsWith("TUN запущен"),"Dead profile reported wrong state");
                    boolean refused=false;try{lease.requireCurrent();}catch(IOException expected){refused=true;}
                    require(refused,"Physical subscription lease survived VPN start");
                    require(TestPing.physical(cm)==null,"Direct ping available while VPN active");
                    long session=TestVpnService.connectedAtElapsed;
                    waitFor(()->{String history=TestDiagnostics.snapshot();int startAt=history.lastIndexOf("VPN_START");return startAt>=0&&history.substring(startAt).contains("VPN_BACKGROUND_HTTPS_FAILED");},"Dead manual proof did not settle");
                    require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&!TestVpnService.status.endsWith("HTTPS доступен"),"Dead manual tunnel false verified or stopped itself");
                }finally{
                    stopped();lease.close();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove dead fixture");}
                    selectGroup(0,2);
                }
            });
            check("HTTPS result belongs to current VPN session and delayed old check cannot block or overwrite it",()->{
                java.util.concurrent.CountDownLatch entered=new java.util.concurrent.CountDownLatch(1);
                java.util.concurrent.CountDownLatch release=new java.util.concurrent.CountDownLatch(1);
                java.util.concurrent.CountDownLatch completed=new java.util.concurrent.CountDownLatch(1);
                AtomicReference<TestManualProbe.Check> oldCheck=new AtomicReference<>();
                javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                try{
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"First HTTPS session unavailable");
                    runOnMainSync(()->{
                        ui.manualTaskForTest=check->{
                            oldCheck.set(check);entered.countDown();
                            // Deliberately ignore cancellation until the second session has a real result.
                            try{while(release.getCount()!=0){try{release.await();}catch(InterruptedException ignored){}}return 503;}
                            finally{completed.countDown();}
                        };
                        ui.findViewById(TestActivity.PROBE_ID).performClick();
                    });
                    require(entered.await(5,java.util.concurrent.TimeUnit.SECONDS),"Old HTTPS probe never started");
                    long oldSession=TestVpnService.connectedAtElapsed;
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());stopped();
                    waitFor(()->oldCheck.get()!=null&&oldCheck.get().cancelled.get(),"Old HTTPS check was not cancelled");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Second HTTPS session unavailable");
                    require(TestVpnService.connectedAtElapsed!=oldSession,"Session did not change");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.PROBE_ID).isEnabled()));return enabled.get();},"Old request still blocks HTTPS button");
                    runOnMainSync(()->{
                        ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust);
                        ui.findViewById(TestActivity.PROBE_ID).performClick();
                    });
                    AtomicReference<String> result=new AtomicReference<>("");
                    waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"New HTTPS probe did not complete while old still delayed");
                    String currentResult=result.get();release.countDown();
                    require(completed.await(5,java.util.concurrent.TimeUnit.SECONDS),"Old HTTPS request did not return");
                    SystemClock.sleep(300);waitForIdleSync();
                    runOnMainSync(()->require(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString().equals(currentResult),"Old HTTPS completion overwrote the new session"));
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());stopped();
                    runOnMainSync(()->require(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().length()==0,"Old HTTPS result persisted after stop"));
                }finally{release.countDown();stopped();runOnMainSync(()->ui.manualTaskForTest=null);}
            });
            check("Manual HTTPS HEAD via the exact VPN",()->{
                javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                try{
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"HEAD fixture VPN");
                    runOnMainSync(()->{
                        ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                        ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                    });
                    AtomicReference<String> result=new AtomicReference<>("");
                    waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"HEAD response missing");
                }finally{stopped();runOnMainSync(()->ui.manualTaskForTest=null);}
            });
            check("Import eleven extended protocol profiles in real Activity",()->{
                require(ui!=null&&!pin.isEmpty(),"Missing Activity or certificate pin");
                String[] links=extended();
                TestProfiles.Result parsed=TestProfiles.parse(String.join("\n",links));
                require(parsed.profiles.size()==links.length&&parsed.skipped==0,"Extended profile count "+parsed.profiles.size());
                require("fixture:password".equals(parsed.profiles.get(8).outbound.getJSONObject("settings").getString("password")),"SS password delimiter lost");
                require(TestProfiles.parse("ss://"+b64("aes-256-gcm:fixture:password@10.0.2.2:18454")+"#Legacy").profiles.size()==1,"Legacy SS");
                require(TestProfiles.parse("ss://"+b64("aes-256-gcm:pw")+"@10.0.2.2:18454/?plugin=v2ray-plugin").profiles.isEmpty(),"Unsupported SS plugin accepted");
                require(TestProfiles.parse("trojan://pw@10.0.2.2:18453?security=none").profiles.isEmpty(),"Insecure Trojan");
                for(TestProfiles.Profile profile:parsed.profiles)require(TestProfiles.parse(profile.outbound.toString()).profiles.size()==1,"JSON roundtrip "+profile.description);
                paste(String.join("\n",links));
                waitFor(()->count()==links.length&&groups()==2,"Extended UI import failed");
                selectGroup(0,2);selectGroup(1,links.length);
            });
            check("Virtualized 1500-row server list, real row selection, search and subscription scroll retention",()->{
                StringBuilder large=new StringBuilder();for(int n=0;n<1500;n++)large.append(first().replace("#Test-TCP","#Provider-"+n)).append('\n');
                paste(large.toString());waitFor(()->groups()==3&&count()==1500&&importReady(),"Large UI subscription");
                selectGroup(2,1500);
                waitFor(()->{AtomicInteger childCount=new AtomicInteger();runOnMainSync(()->childCount.set(((ListView)ui.findViewById(TestActivity.PROFILES_ID)).getChildCount()));return childCount.get()>0&&childCount.get()<80;},"List was not virtualized");
                measureListFrames();
                AtomicReference<String> firstName=new AtomicReference<>(),lastName=new AtomicReference<>();
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    firstName.set(list.getItemAtPosition(0).toString());lastName.set(list.getItemAtPosition(1499).toString());
                    list.setSelectionFromTop(1499,0);
                });
                require(firstName.get().startsWith("Provider-0 ")&&lastName.get().startsWith("Provider-1499 "),"Large list reordered or lost names");
                waitFor(()->{AtomicBoolean visible=new AtomicBoolean();runOnMainSync(()->{ListView list=ui.findViewById(TestActivity.PROFILES_ID);visible.set(list.getLastVisiblePosition()==1499);});return visible.get();},"Last logical row unreachable");
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    android.view.View child=list.getChildAt(1499-list.getFirstVisiblePosition());
                    require(child!=null,"Last row not rendered");
                    list.performItemClick(child,1499,list.getAdapter().getItemId(1499));
                });
                AtomicInteger chosen=new AtomicInteger(-1);runOnMainSync(()->chosen.set(ui.selectedProfileIndex()));
                require(chosen.get()==1499,"Real server row click was not selected");
                captureFixture("large-list-ui",TestActivity.PROFILES_ID);
                selectGroup(1,11);selectGroup(2,1500);
                runOnMainSync(()->chosen.set(ui.selectedProfileIndex()));
                require(chosen.get()==1499,"Selection lost on subscription switch");
                waitFor(()->{AtomicBoolean visible=new AtomicBoolean();runOnMainSync(()->visible.set(((ListView)ui.findViewById(TestActivity.PROFILES_ID)).getLastVisiblePosition()==1499));return visible.get();},"Scroll position lost on subscription switch");
                // Search must preserve source indices and never silently connect a hidden row.
                runOnMainSync(()->{
                    ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick();
                    ((android.widget.EditText)ui.findViewById(TestActivity.SEARCH_ID)).setText("provider-734");
                });
                waitFor(()->count()==1,"Filtered row count");
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    require(list.getItemAtPosition(0).toString().startsWith("Provider-734 "),"Search changed provider label");
                    require(!ui.findViewById(TestActivity.CONNECT_ID).isEnabled(),"Hidden selected row connect still enabled");
                    list.performItemClick(list.getChildAt(0),0,list.getAdapter().getItemId(0));
                    require(ui.selectedProfileIndex()==734&&ui.findViewById(TestActivity.CONNECT_ID).isEnabled(),"Filtered position mapped to wrong server");
                    ((android.widget.EditText)ui.findViewById(TestActivity.SEARCH_ID)).setText("no match 999999");
                    require(list.getCount()==0&&!ui.findViewById(TestActivity.CONNECT_ID).isEnabled(),"Empty filter enabled connect");
                    ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick();
                    require(list.getCount()==1500&&ui.selectedProfileIndex()==734,"Clear search lost original selection");
                });
                selectGroup(1,11);selectGroup(2,1500);
                runOnMainSync(()->require(ui.selectedProfileIndex()==734,"Filtered row selection lost across groups"));
                runOnMainSync(()->ui.deleteAt(2));waitFor(()->groups()==2&&importReady(),"Remove large fixture");
                selectGroup(1,11);
            });
            check("Provider sorting UI, stable source row IDs and encrypted local override",()->{
                StringBuilder body=new StringBuilder("#sort-order: name\n");
                String[] names={"Zulu","Alpha","AUTO Games","Delta","Bravo","▼ Белые списки ▼","LTE Zebra","LTE Alpha"};
                for(String name:names)body.append(first().replace("#Test-TCP","#"+Uri.encode(name))).append('\n');
                TestProfiles.Result parsed=TestProfiles.parse(body.toString());
                require(parsed.rows.size()==8,"Sort fixture catalog");
                require(TestCatalogSort.positions(parsed.rows,"name",r->-1).equals(java.util.Arrays.asList(1,0,2,4,3,5,7,6)),"Section or AUTO anchor lost");
                require(TestCatalogSort.positions(parsed.rows,"ping",r->r.name.equals("Alpha")?12:r.name.equals("Zulu")?30:-1)
                    .equals(java.util.Arrays.asList(1,0,2,3,4,5,6,7)),"Fresh ping sort");
                require(TestCatalogSort.positions(parsed.rows,"ping",r->-1).equals(java.util.Arrays.asList(0,1,2,3,4,5,6,7)),"Expired ping must restore source order");
                paste(body.toString());waitFor(()->groups()==3&&count()==8&&importReady(),"Sorted provider import");
                selectGroup(2,8);
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    require(list.getAdapter().getItemId(0)==1&&list.getAdapter().getItemId(2)==2,"Sorted row mapping");
                    ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick();
                    ((EditText)ui.findViewById(TestActivity.SEARCH_ID)).setText("Zulu");
                    require(list.getCount()==1&&list.getAdapter().getItemId(0)==0,"Sorted search source identity");
                    list.performItemClick(list.getChildAt(0),0,list.getAdapter().getItemId(0));
                    require(ui.selectedProfileIndex()==0,"Sorted click changed source identity");
                    ui.findViewById(TestActivity.SEARCH_TOGGLE_ID).performClick();
                    ui.findViewById(TestActivity.SORT_ID).performClick();
                });
                runOnMainSync(()->{
                    AlertDialog d=ui.sortDialogForFixture();require(d!=null&&d.isShowing(),"Sort popup unavailable");
                    ListView options=d.getListView();options.performItemClick(options.getChildAt(1),1,options.getAdapter().getItemId(1));
                });
                waitFor(()->importReady(),"Sort override save");
                TestSubscriptions.Group saved=TestSubscriptions.load(getTargetContext()).get(2);
                require("none".equals(saved.localSort)&&"name".equals(saved.provider.sortOrder),"Provider preference overwritten");
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    require(list.getAdapter().getItemId(0)==0&&ui.selectedProfileIndex()==0,"Override changed selection");
                });
                selectGroup(1,11);selectGroup(2,8);
                runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Sort Activity close");
                ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                waitFor(()->groups()==3&&count()==8&&importReady(),"Sort state reopen");
                runOnMainSync(()->{
                    ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    require(list.getAdapter().getItemId(0)==0&&ui.selectedProfileIndex()==0,"Saved ordering or selected row lost");
                });
                runOnMainSync(()->ui.deleteAt(2));waitFor(()->groups()==2&&importReady(),"Remove sort fixture");
                selectGroup(1,11);
            });
            check("Selected subscription TCP checks, UDP unmeasured, provider order unchanged",()->{
                TestProfiles.Result markers=TestProfiles.parse(first().replace("#Test-TCP","#Ordinary")+"\n"+
                    first().replace("#Test-TCP","#"+Uri.encode("▼ Белые списки ▼"))+"\n"+
                    first().replace("#Test-TCP","#Same-name")+"\n"+
                    first().replace("#Test-TCP","#"+Uri.encode("▲ Только мобильный интернет ▲"))+"\n"+
                    first().replace("#Test-TCP","#"+Uri.encode("Обход LTE · Germany"))+"\n"+
                    first().replace("#Test-TCP","#"+Uri.encode("Если мобильный не грузит — LTE")));
                require(markers.rows.size()==6,"Provider marker fixture missing");
                java.util.List<TestNetworkRows.Role> roles=TestNetworkRows.roles(markers.rows);
                require(roles.equals(java.util.Arrays.asList(TestNetworkRows.Role.ORDINARY,TestNetworkRows.Role.MARKER,
                    TestNetworkRows.Role.MOBILE,TestNetworkRows.Role.MARKER,TestNetworkRows.Role.MOBILE,TestNetworkRows.Role.ORDINARY)),
                    "Provider network section classification changed");
                TestAuto.Plan ordinaryPlan=TestAuto.plan(markers.rows,false,null),mobilePlan=TestAuto.plan(markers.rows,true,null);
                require(ordinaryPlan.candidates.size()==2&&ordinaryPlan.candidates.get(0).index==0&&ordinaryPlan.candidates.get(1).index==5,
                    "Wi-Fi AUTO selected an LTE marker or node");
                require(mobilePlan.candidates.size()==2&&mobilePlan.candidates.get(0).index==2&&mobilePlan.candidates.get(1).index==4,
                    "Cellular AUTO did not follow provider section");
                StringBuilder largeLte=new StringBuilder();for(int n=0;n<14;n++)largeLte.append(first().replace("#Test-TCP","#LTE-"+n)).append('\n');
                TestAuto.Plan fullMobile=TestAuto.plan(TestProfiles.parse(largeLte.toString()).rows,true,null);
                java.util.Set<Integer> tried=new java.util.HashSet<>();for(int n=0;n<8;n++)tried.add(n);
                require(fullMobile.candidates.size()==14&&fullMobile.remaining(tried).candidates.size()==6&&fullMobile.remaining(tried).candidates.get(0).index==8,
                    "LTE eligibility capped or AUTO continuation is not scoped");
                require(mobilePlan.remaining(java.util.Collections.singleton(2)).candidates.get(0).index==4,
                    "AUTO continued from already attempted LTE node");
                require(TestAuto.plan(TestProfiles.parse(first()).rows,true,null).ordinaryFallback,"No-LTE fallback not disclosed");
                require(!TestNetworkRows.connectable(markers.rows.get(1))&&TestPing.endpoint(markers.rows.get(1))==null,
                    "Provider section marker became a pingable server");
                ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                Network physical=TestPing.physical(cm);require(physical!=null,"Physical fixture network unavailable");
                TestProfiles.Result dup=TestProfiles.parse(first()+"\n"+first().replace("#Test-TCP","#Duplicate"));
                require(dup.rows.size()==2,"Duplicate fixture missing");
                TestPing.Check aborted=new TestPing.Check(cm,physical);aborted.cancel();
                TestPing.Batch stoppedBatch=aborted.run(dup.rows,null);
                require(stoppedBatch.cancelled&&stoppedBatch.eligible==1&&stoppedBatch.values.isEmpty(),"Cancelled/deduplicated check was not safe");
                // Inject a deliberately parked resolver, then cancel while its
                // callback is outstanding. No external DNS or socket is needed.
                java.util.concurrent.CountDownLatch dnsEntered=new java.util.concurrent.CountDownLatch(1);
                AtomicReference<CancellationSignal> dnsSignal=new AtomicReference<>();
                AtomicReference<DnsResolver.Callback<java.util.List<InetAddress>>> dnsCallback=new AtomicReference<>();
                AtomicReference<TestPing.Batch> dnsBatch=new AtomicReference<>();
                AtomicReference<Throwable> dnsFailure=new AtomicReference<>();
                TestPing.Check dnsCheck=new TestPing.Check(cm,physical,(network,host,signal,callback)->{
                    require(network.equals(physical)&&host.equals("parked.invalid"),"Wrong DNS binding");
                    dnsSignal.set(signal);dnsCallback.set(callback);dnsEntered.countDown();
                });
                TestProfiles.Result dnsRows=TestProfiles.parse(first().replace("10.0.2.2","parked.invalid"));
                Thread dnsThread=new Thread(()->{
                    try{dnsBatch.set(dnsCheck.run(dnsRows.rows,null));}catch(Throwable e){dnsFailure.set(e);}
                },"fixture-ping-dns-cancel");
                dnsThread.start();
                try{
                    require(dnsEntered.await(5,java.util.concurrent.TimeUnit.SECONDS),"DNS lookup not dispatched");
                    dnsCheck.cancel();
                    require(dnsSignal.get().isCanceled(),"Android DNS cancellation signal not set");
                    dnsCallback.get().onAnswer(java.util.Collections.singletonList(InetAddress.getByAddress(new byte[]{10,0,2,2})),0);
                    dnsThread.join(5000);
                    require(!dnsThread.isAlive()&&dnsFailure.get()==null&&dnsBatch.get()!=null&&dnsBatch.get().cancelled&&dnsBatch.get().values.isEmpty()&&dnsCheck.open.isEmpty(),"Late DNS answer survived cancellation");
                    report.append("PING_DNS_CANCELLATION_PASS").append('\n');
                }finally{dnsCheck.cancel();dnsThread.join(5000);}
                selectGroup(1,11);
                runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                waitFor(()->importReady(),"TCP check did not finish");
                AtomicReference<String> tcp=new AtomicReference<>(),udp=new AtomicReference<>(),summary=new AtomicReference<>();
                runOnMainSync(()->{
                    tcp.set(ui.pingDisplay(0));udp.set(ui.pingDisplay(3));
                    summary.set(((TextView)ui.findViewById(TestActivity.PING_INFO_ID)).getText().toString());
                });
                require(tcp.get().startsWith("XHTTP")&&tcp.get().matches(".*TCP [0-9]+ мс$"),"Actual TCP latency missing");
                require(udp.get().startsWith("Hysteria2")&&udp.get().contains("TCP не применим"),"UDP incorrectly assigned a TCP result");
                require(summary.get().contains("10 из 10")&&summary.get().contains("ответили 10"),"Incorrect TCP count");
                captureFixture("ping-ui",TestActivity.PROFILES_ID);
                selectGroup(0,2);
                runOnMainSync(()->tcp.set(ui.pingDisplay(0)));
                require(!tcp.get().matches(".*TCP [0-9]+ мс$"),"Ping leaked into another subscription");
                selectGroup(1,11);
                runOnMainSync(()->tcp.set(ui.pingDisplay(0)));
                require(tcp.get().matches(".*TCP [0-9]+ мс$"),"Ping not retained within selected group");
                try{
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"VPN for ping guard failed");
                    AtomicBoolean enabled=new AtomicBoolean(true);
                    runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.PING_ID).isEnabled()));
                    require(!enabled.get(),"Ping attempted while VPN running");
                    http("198.18.0.1","10.78.0.2");
                }finally{stopped();}
            });
            check("Fresh TCP measurements survive Activity reopen without another check or cross-subscription reuse",()->{
                selectGroup(1,11);
                AtomicReference<String> old=new AtomicReference<>("");
                runOnMainSync(()->old.set(ui.pingDisplay(0)));
                require(old.get().matches(".*TCP [0-9]+ мс$"),"Previous TCP measurement unavailable");
                String snapshot=TestSubscriptions.load(getTargetContext()).get(1).snapshotId;
                TestPing.Batch original=TestPing.cached(snapshot);
                require(original!=null,"Missing original cache");
                long requestCount=java.util.Arrays.stream(TestDiagnostics.snapshot().split("\\n")).filter(line->line.contains("PING_START")).count();
                runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Activity did not close");
                ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                waitFor(()->groups()==2&&count()==11&&importReady(),"Selected subscription not restored");
                runOnMainSync(()->require(old.get().equals(ui.pingDisplay(0)),"Existing TCP measurement lost on reopen"));
                require(TestPing.cached(snapshot)==original,"Cache replaced on reopen");
                require(java.util.Arrays.stream(TestDiagnostics.snapshot().split("\\n")).filter(line->line.contains("PING_START")).count()==requestCount,"Reopen triggered another TCP check");
                selectGroup(0,2);
                runOnMainSync(()->require(!ui.pingDisplay(0).matches(".*TCP [0-9]+ мс$"),"Another subscription inherited cached TCP"));
                selectGroup(1,11);
            });
            check("AUTO only selected subscription, rejects failed HTTPS, accepts local TLS 204, cancels cleanly",()->{
                String wrong=first().replace(UUID,"00000000-0000-4000-8000-000000000001").replace("#Test-TCP","#Bad");
                paste(wrong+"\n"+first().replace("#Test-TCP","#Good"));
                waitFor(()->groups()==3&&count()==2&&importReady(),"AUTO fixture import");
                try{
                selectGroup(2,2);
                javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                runOnMainSync(()->{
                    ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                    ui.findViewById(TestActivity.AUTO_ID).performClick();
                });
                try{
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"AUTO did not find actual HTTPS");
                    require(TestVpnService.autoSelected==1,"AUTO accepted wrong or other subscription row");
                    waitFor(()->TestDiagnostics.snapshot().contains("AUTO_ACCEPT attempts=2 index=1"),"AUTO skipped validation or selected wrong profile");
                    require(TestDiagnostics.snapshot().contains("AUTO_PROBE_FAILED"),"Invalid endpoint not rejected");
                    http("198.18.0.1","10.78.0.2");
                    AtomicInteger chosen=new AtomicInteger(-1);
                    runOnMainSync(()->chosen.set(ui.selectedProfileIndex()));
                    require(chosen.get()==1,"AUTO winner not shown in UI");
                    runOnMainSync(()->require(((TextView)ui.findViewById(TestActivity.SESSION_ID)).getText().toString().startsWith("Good · "),"AUTO connected label or timer missing"));
                    captureFixture("auto-ui",TestActivity.AUTO_ID);
                }finally{stopped();}
                // An in-flight check must be cancellable, and must not advance to another candidate.
                java.util.concurrent.CountDownLatch entering=new java.util.concurrent.CountDownLatch(1);
                runOnMainSync(()->{
                    ui.autoProbeForTest=(vpn,current)->{entering.countDown();Thread.sleep(15000);return false;};
                    ui.findViewById(TestActivity.AUTO_ID).performClick();
                });
                try{
                    require(entering.await(15,java.util.concurrent.TimeUnit.SECONDS),"AUTO cancellation fixture did not enter probe");
                    runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                    stopped();
                    String log=TestDiagnostics.snapshot();String latest=log.substring(log.lastIndexOf("AUTO_START"));
                    require(latest.contains("AUTO_FINISH attempts=1 cancelled=1")&&!latest.contains("AUTO_ACCEPT"),"AUTO cancellation advanced or accepted");
                }finally{stopped();runOnMainSync(()->ui.autoProbeForTest=null);}
                }finally{
                    stopped();runOnMainSync(()->ui.autoProbeForTest=null);
                    // Always remove just the local synthetic fixture, even if the
                    // actual AUTO assertion failed. Never hide a later regression.
                    if(groups()==3){
                        runOnMainSync(()->ui.deleteAt(2));
                        waitFor(()->groups()==2&&importReady(),"AUTO fixture deletion");
                    }
                    selectGroup(1,11);
                }
            });
            String[] names={"VLESS XHTTP","VLESS TCP REALITY","VLESS XHTTP TLS","Hysteria2 QUIC TLS","VLESS WebSocket TLS","VLESS gRPC TLS","VMess TCP","Trojan TLS","Shadowsocks AEAD","Shadowsocks 2022","VLESS HTTPUpgrade TLS"};
            for(int i=0;i<names.length;i++){
                final int index=i;
                check("UI TUN "+names[i],()->{require(count()==names.length,"Extended list unavailable");connectAndCheck(index);});
            }
            check("Repeat TCP REALITY after all protocol switches",()->{
                require(count()==names.length,"Extended list unavailable");
                connectAndCheck(1);connectAndCheck(1);
            });
            check("Repeat XHTTP REALITY after all protocol switches",()->{
                paste(second());
                waitFor(()->count()==1&&groups()==3,"Reimport failed");
                connectAndCheck(0);connectAndCheck(0);
            });
            check("Provider Xray chains preserve dependency and carry real TUN traffic",()->{
                JSONObject entry=TestProfiles.parse(first().replace(":18443",":18458")).profiles.get(0).outbound.put("tag","entry");
                JSONObject root=TestProfiles.parse(vless(18448,"type=xhttp&path=%2Ffixture&security=tls&sni=fixture.test&pinSHA256="+pin,"ChainVLESS").replace("10.0.2.2","198.18.0.2")).profiles.get(0).outbound.put("tag","exit");
                root.getJSONObject("streamSettings").put("sockopt",new JSONObject().put("dialerProxy","entry"));
                JSONObject doc=new JSONObject().put("remarks","Provider VLESS chain").put("outbounds",new JSONArray().put(root).put(entry));
                TestProfiles.Result parsed=TestProfiles.parse(doc.toString());
                require(parsed.profiles.size()==1&&parsed.skipped==0&&parsed.ignored==1,"Chain root count "+parsed.report());
                TestProfiles.Profile p=parsed.profiles.get(0);
                require("Provider VLESS chain".equals(p.name)&&p.dependencies.length()==1,"Chain name or dependency");
                require(TestProfiles.parse(p.serialized().toString()).profiles.get(0).dependencies.length()==1,"Chain roundtrip");
                JSONObject broken=new JSONObject(doc.toString());
                broken.getJSONArray("outbounds").remove(1);
                require(TestProfiles.parse(broken.toString()).report().contains("VLESS_CHAIN_REFERENCE"),"Missing chain accepted");
                JSONObject circular=new JSONObject(doc.toString());
                circular.getJSONArray("outbounds").getJSONObject(1).getJSONObject("streamSettings").put("sockopt",new JSONObject().put("dialerProxy","exit"));
                require(TestProfiles.parse(circular.toString()).profiles.isEmpty(),"Cyclic chain accepted");
                JSONObject trojan=TestProfiles.parse("trojan://fixture-password@198.18.0.2:18453?type=tcp&security=tls&sni=fixture.test&pinSHA256="+pin+"#ChainTrojan").profiles.get(0).outbound.put("tag","exit");
                trojan.put("proxySettings",new JSONObject().put("tag","entry").put("transportLayer",true));
                JSONObject legacy=new JSONObject().put("remarks","Provider Trojan chain").put("outbounds",new JSONArray().put(trojan).put(entry));
                TestProfiles.Result converted=TestProfiles.parse(legacy.toString());
                require(converted.profiles.size()==1&&converted.profiles.get(0).dependencies.length()==1&&!converted.profiles.get(0).outbound.has("proxySettings"),"Legacy L4 normalization");
                JSONObject unsupported=new JSONObject(legacy.toString());
                unsupported.getJSONArray("outbounds").getJSONObject(0).getJSONObject("proxySettings").put("transportLayer",false);
                require(TestProfiles.parse(unsupported.toString()).report().contains("TROJAN_CHAIN_LEGACY_LAYER"),"Legacy protocol layer silently changed");
                JSONObject direct=TestProfiles.parse(vless(18448,"type=xhttp&path=%2Ffixture&security=tls&sni=fixture.test&pinSHA256="+pin,"Fragment")).profiles.get(0).outbound.put("tag","exit");
                direct.getJSONObject("streamSettings").put("sockopt",new JSONObject().put("dialerProxy","fragment"));
                JSONObject helper=new JSONObject().put("protocol","freedom").put("tag","fragment").put("settings",new JSONObject().put("fragment",new JSONObject().put("packets","tlshello").put("length","40-80").put("interval","1-2")));
                JSONObject fragment=new JSONObject().put("remarks","Provider transport helper").put("outbounds",new JSONArray().put(direct).put(helper));
                require(TestProfiles.parse(fragment.toString()).profiles.size()==1,"Terminal helper not parsed");
                JSONObject unsafe=new JSONObject(fragment.toString());
                unsafe.getJSONArray("outbounds").getJSONObject(1).getJSONObject("settings").put("redirect","127.0.0.1:1");
                require(TestProfiles.parse(unsafe.toString()).report().contains("VLESS_CHAIN_FREEDOM_REDIRECT"),"Unexpected endpoint override accepted");
                paste(new JSONArray().put(doc).put(legacy).put(fragment).toString());
                waitFor(()->groups()==4&&count()==3&&importReady(),"Chain UI import");
                java.util.ArrayList<TestSubscriptions.Group> restored=TestSubscriptions.load(getTargetContext());
                require(restored.get(3).result.profiles.get(1).dependencies.length()==1,"Stored chain dependency lost");
                connectAndCheck(0);connectAndCheck(1);connectAndCheck(2);
                runOnMainSync(()->ui.deleteAt(3));
                waitFor(()->groups()==3&&importReady(),"Delete chain fixture");
            });
            check("Empty gRPC service and custom VLESS credential pass real TUN",()->{
                String link=vless(18459,"type=grpc&security=tls&sni=fixture.test&pinSHA256="+pin,"Default-gRPC").replace(UUID,"fixture-custom");
                TestProfiles.Result parsed=TestProfiles.parse(link);
                require(parsed.profiles.size()==1&&parsed.skipped==0,"Default gRPC parse "+parsed.report());
                require("fixture-custom".equals(parsed.profiles.get(0).outbound.getJSONObject("settings").getString("id")),"Credential changed");
                require(TestProfiles.parse(vless(18446,"type=tcp&security=reality&sni=fixture.test","MissingKey")).report().contains("REALITY_KEY"),"Missing REALITY key not diagnosed");
                int before=groups();
                try{
                    paste(link);
                    waitFor(()->groups()==before+1&&count()==1&&importReady(),"Default gRPC UI import");
                    connectAndCheck(0);
                }finally{
                    // A transport failure must remain a failure, but must not contaminate
                    // all following provider/storage assertions with a leftover test group.
                    stopped();
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Delete gRPC fixture");}
                }
            });
            check("Provider balancer is one connectable logical row; actual round-robin TUN",()->{
                JSONObject one=TestProfiles.parse(first()).profiles.get(0).outbound.put("tag","member-a");
                JSONObject two=TestProfiles.parse(second()).profiles.get(0).outbound.put("tag","member-b");
                JSONObject direct=new JSONObject().put("protocol","freedom").put("tag","direct");
                JSONObject auto=new JSONObject().put("remarks","Provider AUTO fixture").put("outbounds",new JSONArray().put(one).put(two).put(direct))
                    .put("routing",new JSONObject().put("balancers",new JSONArray().put(new JSONObject().put("tag","auto").put("selector",new JSONArray().put("member-")).put("strategy",new JSONObject().put("type","roundRobin"))))
                        .put("rules",new JSONArray().put(new JSONObject().put("type","field").put("network","tcp,udp").put("balancerTag","auto"))));
                TestProfiles.Result parsed=TestProfiles.parse(auto.toString());
                require(parsed.rows.size()==1&&parsed.profiles.size()==1&&parsed.skipped==0&&"Provider AUTO fixture".equals(parsed.rows.get(0).name)&&"GROUP".equals(parsed.rows.get(0).protocol),"Group flattened or rejected: "+parsed.report());
                TestProfiles.Profile group=parsed.profiles.get(0);
                require(group.group.getJSONArray("outbounds").length()==2&&TestProfiles.parse(group.serialized().toString()).profiles.size()==1,"Group members or roundtrip lost");
                JSONObject unsafe=new JSONObject(auto.toString());unsafe.getJSONObject("routing").getJSONArray("balancers").getJSONObject(0).getJSONArray("selector").put("direct");
                require(TestProfiles.parse(unsafe.toString()).profiles.isEmpty(),"Direct selected by provider group");
                JSONObject fallback=new JSONObject(auto.toString());fallback.getJSONObject("routing").getJSONArray("balancers").getJSONObject(0).put("fallbackTag","member-a");
                require(TestProfiles.parse(fallback.toString()).profiles.isEmpty(),"Unobservable explicit fallback accepted");
                JSONObject partial=new JSONObject(auto.toString());partial.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).put("domain",new JSONArray().put("example.test"));
                require(TestProfiles.parse(partial.toString()).profiles.isEmpty(),"Partial routing interpreted as default");
                JSONObject least=new JSONObject(auto.toString());least.getJSONObject("routing").getJSONArray("balancers").getJSONObject(0).getJSONObject("strategy").put("type","leastPing");
                require(TestProfiles.parse(least.toString()).profiles.isEmpty(),"leastPing without observations accepted");
                least.put("observatory",new JSONObject().put("subjectSelector",new JSONArray().put("member-")).put("probeURL","https://www.gstatic.com/generate_204").put("probeInterval","60s"));
                TestProfiles.Result probe=TestProfiles.parse(least.toString());
                require(probe.profiles.size()==1&&probe.profiles.get(0).group.has("observatory"),"leastPing observation lost");
                JSONObject cfg=new JSONObject(probe.profiles.get(0).group.toString()).put("inbounds",new JSONArray().put(new JSONObject().put("protocol","http").put("listen","127.0.0.1").put("port",19999).put("settings",new JSONObject())));
                JSONObject validation=new JSONObject(libXray.LibXray.invoke(new JSONObject().put("apiVersion",3).put("method","testXray").put("payload",new JSONObject().put("xrayJson",cfg.toString())).toString()));
                require(validation.optBoolean("success"),"Native leastPing config rejected");
                least.getJSONObject("observatory").put("probeURL","https://untrusted.invalid/probe");
                require(TestProfiles.parse(least.toString()).profiles.isEmpty(),"Unapproved observatory target accepted");
                int before=groups();
                try{
                    paste(auto.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Logical group UI import");
                    TestProfiles.Profile restored=TestSubscriptions.load(getTargetContext()).get(before).result.profiles.get(0);
                    require(restored.group!=null&&restored.group.getJSONArray("outbounds").length()==2,"Encrypted group roundtrip");
                    connectAndCheck(0);
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove balancer fixture");}
                }
            });
            check("Complete logical server list preserves unavailable names and provider order",()->{
                String missing=vless(18446,"type=tcp&security=reality&sni=fixture.test","MissingKey");
                JSONObject auto=new JSONObject().put("remarks","Provider AUTO").put("outbounds",new JSONArray().put(TestProfiles.parse(first()).profiles.get(0).outbound.put("tag","member"))).put("routing",new JSONObject().put("balancers",new JSONArray().put(new JSONObject().put("tag","auto").put("selector",new JSONArray().put("member")).put("strategy",new JSONObject().put("type","leastLoad")))).put("rules",new JSONArray().put(new JSONObject().put("balancerTag","auto"))));
                String mixed=new JSONArray().put(first()).put(missing).put(auto).put(second()).put("tuic://fixture@example.test:443#Named%20TUIC").toString();
                TestProfiles.Result parsed=TestProfiles.parse(mixed);
                require(parsed.rows.size()==5&&parsed.profiles.size()==2&&parsed.skipped==3,"Missing logical rows");
                require(parsed.rows.get(0).name.startsWith("Test")&&"MissingKey".equals(parsed.rows.get(1).name)&&"REALITY_KEY".equals(parsed.rows.get(1).reason)&&"Provider AUTO".equals(parsed.rows.get(2).name)&&"GROUP_BALANCER".equals(parsed.rows.get(2).reason)&&"Test-REALITY".equals(parsed.rows.get(3).name)&&"Named TUIC".equals(parsed.rows.get(4).name),"Provider order or names");
                paste(mixed);waitFor(()->groups()==4&&count()==5&&importReady(),"UI omitted provider records");
                runOnMainSync(()->ui.selectProfile(1,true));
                waitFor(()->{AtomicBoolean disabled=new AtomicBoolean();runOnMainSync(()->disabled.set(!ui.findViewById(TestActivity.CONNECT_ID).isEnabled()));return disabled.get();},"Unavailable row connect not disabled");
                runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                require(!TestVpnService.active&&!TestVpnService.busy,"Unavailable row started VPN");
                java.util.ArrayList<TestSubscriptions.Group> saved=TestSubscriptions.load(getTargetContext());TestProfiles.Result restored=saved.get(3).result;
                require(restored.rows.size()==5&&restored.profiles.size()==2&&restored.skipped==3&&"Provider AUTO".equals(restored.rows.get(2).name)&&"GROUP_BALANCER".equals(restored.rows.get(2).reason),"Unavailable rows lost while saving");
                runOnMainSync(()->ui.selectProfile(3,true));
                waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.CONNECT_ID).isEnabled()));return enabled.get();},"Valid row connection disabled");
                connectAndCheck(3);
                runOnMainSync(()->ui.deleteAt(3));waitFor(()->groups()==3&&importReady(),"Remove row fixture");
                paste("tuic://fixture@example.test:443#Only%20unsupported");waitFor(()->groups()==4&&count()==1&&importReady(),"Only unsupported provider list was dropped");
                runOnMainSync(()->ui.deleteAt(3));waitFor(()->groups()==3&&importReady(),"Remove unavailable-only fixture");
            });
            check("Real HTTPS subscriptions, stable HWID, denial and format fallback",()->{
                javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                // Trust only the ephemeral local fixture certificate, in instrumentation process only.
                try{
                    byte[] der=android.util.Base64.decode(certDer,android.util.Base64.DEFAULT);
                    java.security.cert.Certificate signed=java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
                    java.security.KeyStore trust=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
                    trust.load(null,null);trust.setCertificateEntry("fixture",signed);
                    javax.net.ssl.TrustManagerFactory tm=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                    tm.init(trust);
                    javax.net.ssl.SSLContext context=javax.net.ssl.SSLContext.getInstance("TLS");context.init(null,tm.getTrustManagers(),null);
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(context.getSocketFactory());
                    paste("https://10.0.2.2:18456/sub1");
                    waitFor(()->groups()==4&&count()==1&&importReady(),"Alpha HTTPS import");
                    require(TestDiagnostics.snapshot().contains("FETCH_HTTP code=200"),"HTTPS fetch diagnostic missing");
                    require(lastImportRequests()==1,"Default import queried alternate formats");
                    TestSubscriptions.ProviderInfo meta=TestSubscriptions.load(getTargetContext()).get(3).provider;
                    require(meta.upload==120&&meta.download==345&&meta.total==1000000&&meta.expire==1924992000L&&meta.interval==6&&meta.received>0&&meta.notice.equals("First provider line\nSecond provider line"),"Provider metadata lost");
                    AtomicReference<String> detail=new AtomicReference<>();
                    runOnMainSync(()->detail.set(((TextView)ui.findViewById(TestActivity.PROVIDER_INFO_ID)).getText().toString()));
                    require(detail.get().contains("First provider line\nSecond provider line"),"Provider notice missing from UI");
                    captureFixture("provider-ui",TestActivity.PROVIDER_INFO_ID);
                    String oldSnapshot=TestSubscriptions.load(getTargetContext()).get(3).snapshotId;
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                    waitFor(()->importReady(),"Alpha TCP check failed");
                    require(TestPing.cached(oldSnapshot)!=null,"Alpha cache missing before refresh");
                    paste("https://10.0.2.2:18456/sub2");
                    waitFor(()->groups()==5&&count()==1&&importReady(),"Beta HTTPS import");
                    require(TestSubscriptions.load(getTargetContext()).get(4).provider.notice.isEmpty(),"Metadata leaked across subscriptions");
                    selectGroup(3,1);
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Alpha update unavailable");
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->groups()==5&&count()==2&&importReady(),"Independent refresh failed");
                    require(lastImportRequests()==1,"Refresh queried alternate formats");
                    String refreshedSnapshot=TestSubscriptions.load(getTargetContext()).get(3).snapshotId;
                    require(!oldSnapshot.equals(refreshedSnapshot)&&TestPing.cached(oldSnapshot)==null&&TestPing.cached(refreshedSnapshot)==null,"Successful refresh reused stale TCP cache");
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                    waitFor(()->importReady(),"Refreshed Alpha TCP check failed");
                    TestPing.Batch refreshedCache=TestPing.cached(refreshedSnapshot);
                    require(refreshedCache!=null,"Refreshed Alpha cache unavailable");
                    runOnMainSync(()->{
                        require(ui.selectedProfileIndex()==1,"Selected exact profile lost after provider reorder");
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.getItemAtPosition(0).toString().startsWith("Alpha updated")&&list.getItemAtPosition(1).toString().startsWith("Alpha "),"Provider reordered list not retained");
                        TextView update=ui.findViewById(TestActivity.UPDATE_ID);
                        require(update.getLineCount()==1,"Refresh button label wrapped");
                    });
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->TestDiagnostics.snapshot().contains("REFRESH_PRESERVED old=2 received=1")&&importReady(),"Incomplete refresh not preserved");
                    require(count()==2&&groups()==5,"Incomplete refresh lost servers");
                    require(TestSubscriptions.load(getTargetContext()).get(3).snapshotId.equals(refreshedSnapshot)&&TestPing.cached(refreshedSnapshot)==refreshedCache,"Failed refresh lost fresh TCP results");
                    runOnMainSync(()->require(ui.selectedProfileIndex()==1,"Failed refresh changed selected profile"));
                    selectGroup(4,1);selectGroup(0,2);selectGroup(1,11);
                    paste("https://10.0.2.2:18456/formats?token=fixture%2Fvalue");
                    waitFor(()->groups()==6&&count()==1&&importReady(),"Default provider format");
                    require(lastImportRequests()==1,"Default comparison not disabled");
                    pasteCompared("https://10.0.2.2:18456/formats?token=fixture%2Fvalue");
                    waitFor(()->groups()==6&&count()==3&&importReady(),"Full Xray format not selected");
                    require(TestDiagnostics.snapshot().contains("FORMAT_SELECTED source=XRAY_JSON accepted=3"),"Xray format selected log");
                    AtomicReference<String> firstName=new AtomicReference<>(),lastName=new AtomicReference<>();
                    runOnMainSync(()->{
                        ListView spinner=ui.findViewById(TestActivity.PROFILES_ID);
                        firstName.set(spinner.getItemAtPosition(0).toString());lastName.set(spinner.getItemAtPosition(2).toString());
                    });
                    require(firstName.get().startsWith("Finland #2")&&lastName.get().startsWith("LTE Germany"),"Provider names/order");
                    connectAndCheck(1);
                    runOnMainSync(()->ui.deleteAt(5));
                    waitFor(()->groups()==5&&importReady(),"Delete format fixture");
                    pasteCompared("https://10.0.2.2:18456/sb?token=fixture%2Fvalue");
                    waitFor(()->groups()==6&&count()==2&&importReady(),"Full sing-box format not selected");
                    require(TestDiagnostics.snapshot().contains("FORMAT_SELECTED source=SINGBOX_JSON accepted=2"),"sing-box format selected log");
                    connectAndCheck(0);
                    runOnMainSync(()->ui.deleteAt(5));
                    waitFor(()->groups()==5&&importReady(),"Delete sing-box fixture");
                    // Actual HTTPS provider checks: same stable ID on initial and alternate format,
                    // informational quota announcement must not be interpreted as a denial.
                    pasteCompared("https://10.0.2.2:18456/hwid");
                    waitFor(()->groups()==6&&count()==2&&importReady(),"HWID provider import");
                    String stable=TestActivity.providerHwid(getTargetContext(),new URL("https://10.0.2.2:18456/hwid"));
                    require(stable.equals(TestActivity.providerHwid(getTargetContext(),new URL("https://10.0.2.2:18456/hwid/json"))),"Identity changed by format");
                    require(!stable.equals(TestActivity.providerHwid(getTargetContext(),new URL("https://fixture.test:18456/hwid"))),"Identity not origin scoped");
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->groups()==6&&count()==2&&importReady(),"HWID refresh failed");
                    require(lastImportRequests()==1&&TestSubscriptions.load(getTargetContext()).get(5).format.equals("XRAY_JSON"),"Selected format refresh fanned out");
                    require(!TestDiagnostics.snapshot().contains(stable),"Device identifier leaked");
                    runOnMainSync(()->ui.deleteAt(5));
                    waitFor(()->groups()==5&&importReady(),"Delete HWID fixture");
                    paste("https://10.0.2.2:18456/denied");
                    waitFor(()->TestDiagnostics.snapshot().contains("category=PROVIDER_RESTRICTED_DEVICE_LIMIT")&&importReady(),"Device limit not respected");
                    require(groups()==5&&lastImportRequests()==1,"Rejected subscription added or retried");
                    pasteCompared("https://10.0.2.2:18456/denied-base64");
                    waitFor(()->TestDiagnostics.snapshot().contains("category=PROVIDER_RESTRICTED_NOTICE_HEADER")&&importReady(),"Encoded provider denial not respected");
                    require(groups()==5&&lastImportRequests()==1,"Encoded denial retried");
                    pasteCompared("https://10.0.2.2:18456/fallback");
                    waitFor(()->groups()==6&&count()==31&&importReady(),"Full provider import");
                    runOnMainSync(()->ui.selectProfile(30,true));
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->TestDiagnostics.snapshot().contains("IMPORT_FAILED phase=FETCH category=HTTP")&&importReady(),"Missing selected format not reported");
                    require(lastImportRequests()==1,"Unavailable format retried alternatives");
                    require(count()==31&&groups()==6,"Clean fallback lost servers");
                    runOnMainSync(()->require(ui.selectedProfileIndex()==30,"Failed refresh changed late selected server"));
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->count()==12&&importReady(),"Authoritative legitimate removal not accepted");
                    require(lastImportRequests()==1,"Authoritative refresh made extra requests");
                    runOnMainSync(()->require(ui.selectedProfileIndex()==-1&&!ui.findViewById(TestActivity.CONNECT_ID).isEnabled(),"Removed profile silently selected a replacement"));
                    require(TestSubscriptions.load(getTargetContext()).get(5).format.equals("XRAY_JSON"),"Format provenance not retained");
                    // Same label and UUID, different transport: don't match by name or address.
                    TestProfiles.Result previous=TestProfiles.parse(first().replace("#Test-TCP","#Same")+"\n"+second().replace("#Test-REALITY","#Same"));
                    TestProfiles.Result updated=TestProfiles.parse(second().replace("#Test-REALITY","#Same")+"\n"+first().replace("#Test-TCP","#Same"));
                    require(previous.rows.size()==2&&updated.rows.size()==2&&TestSelection.find(previous,0,updated)==1,"Exact selection matched wrong same-name transport");
                    require(TestSelection.find(previous,0,TestProfiles.parse(second().replace("#Test-REALITY","#Same")))==-1,"Changed transport accepted as same node");
                    runOnMainSync(()->ui.deleteAt(5));
                    waitFor(()->groups()==5&&importReady(),"Delete fallback fixture");
                    selectGroup(4,1);selectGroup(0,2);selectGroup(1,11);
                    // The proxy fixture responds differently from the physical
                    // peer at the same HTTPS URL. The two-row update proves the
                    // actual UI action used the VPN, not merely a status label.
                    paste("https://10.0.2.2:18456/active");
                    waitFor(()->groups()==6&&count()==1&&importReady(),"Active-refresh initial direct import");
                    try{
                        clickConnect(0);
                        waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Active-refresh TUN unavailable");
                        ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                        long session=TestVpnService.connectedAtElapsed;
                        Network vpn=TestVpnService.ownVpn(cm);
                        require(vpn!=null,"Missing exact own VPN network");
                        waitFor(()->{
                            AtomicBoolean enabled=new AtomicBoolean();
                            runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));
                            return enabled.get();
                        },"Active subscription refresh not enabled");
                        runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                        waitFor(()->count()==2,"Active VPN refresh did not receive distinct proxy response");
                        require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Refresh restarted active TUN");
                        TestSubscriptions.Group activeUpdatedGroup=TestSubscriptions.load(getTargetContext()).get(5);
                        require(activeUpdatedGroup.result.rows.size()==2&&activeUpdatedGroup.result.rows.get(0).name.equals("Active-refresh"),"Active proxy response not persisted");
                        require(TestDiagnostics.snapshot().contains("SUBSCRIPTION_ROUTE mode=VPN"),"Active VPN refresh mode not reported");
                        // The next proxy response deliberately stalls after the
                        // response headers. Stop before its body can be saved.
                        waitFor(()->{
                            AtomicBoolean enabled=new AtomicBoolean();
                            runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));
                            return enabled.get();
                        },"Second active refresh not enabled");
                        String previousLog=TestDiagnostics.snapshot();
                        int previousStart=previousLog.lastIndexOf("REFRESH_START");
                        require(previousStart>=0,"First refresh marker missing");
                        // Wait for a new timestamped stage as well as a new HTTP response.
                        String previousLine=previousLog.substring(previousLog.lastIndexOf('\n',previousStart-1)+1,previousLog.indexOf('\n',previousStart));
                        SubscriptionLease oldLease=new SubscriptionLease(cm,vpn,session);
                        try{
                            runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                            waitFor(()->{
                                String log=TestDiagnostics.snapshot();
                                int start=log.lastIndexOf("REFRESH_START");
                                return start>=0&&!previousLine.equals(log.substring(log.lastIndexOf('\n',start-1)+1,log.indexOf('\n',start)))
                                    &&log.substring(start).contains("FETCH_HTTP code=200");
                            },"Stalled active proxy response headers missing");
                            runOnMainSync(()->ui.findViewById(TestActivity.CONNECT_ID).performClick());
                            stopped();waitFor(()->importReady(),"Active refresh did not cancel after stop");
                            boolean refused=false;try{oldLease.requireCurrent();}catch(IOException expected){refused=true;}
                            require(refused,"Stopped VPN subscription lease remained current");
                            TestSubscriptions.Group after=TestSubscriptions.load(getTargetContext()).get(5);
                            require(after.snapshotId.equals(activeUpdatedGroup.snapshotId)&&after.result.rows.size()==2&&count()==2,"Interrupted VPN refresh changed saved list");
                            report.append("ACTIVE_SUBSCRIPTION_VPN_ROUTE_PASS session-stable; disconnect cancelled; snapshot preserved\n");
                        }finally{oldLease.close();}
                    }finally{stopped();}
                    runOnMainSync(()->ui.deleteAt(5));
                    waitFor(()->groups()==5&&importReady(),"Remove active refresh fixture");
                    selectGroup(1,11);
                } finally {javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);}
            });
            check("Scheduled refresh transfers only through verified TUN and retires held request",()->{
                android.content.Context context=getTargetContext();
                javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                java.util.concurrent.ExecutorService background=java.util.concurrent.Executors.newSingleThreadExecutor();
                final long interval=1800000L;
                final long now=System.currentTimeMillis();
                TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
                require(initial.groups.size()==5,"Unexpected baseline before scheduled fixture");
                java.util.ArrayList<TestSubscriptions.Group> seeded=new java.util.ArrayList<>(initial.groups);
                TestSubscriptions.Group[] sources=new TestSubscriptions.Group[4];
                String[] modes={"success","partial","denied","hold"};
                for(int i=0;i<modes.length;i++){
                    TestProfiles.Result parsed=TestProfiles.parse(i==1?first()+"\n"+second():first());
                    sources[i]=new TestSubscriptions.Group("Scheduled "+modes[i],"https://10.0.2.2:18456/scheduled/"+modes[i],parsed,"BASE").withSort("name");
                    seeded.add(sources[i]);
                }
                TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
                try{
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
                    require(TestRefreshEngine.runOne(context,sources[0].snapshotId,interval,now)==TestRefreshEngine.Outcome.NO_ROUTE,"Unconnected refresh allowed");
                    // Select a real fixture-backed VPN using the existing guarded AUTO UI.
                    selectGroup(0,2);
                    javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                    runOnMainSync(()->{
                        ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                        ui.findViewById(TestActivity.AUTO_ID).performClick();
                    });
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.status.endsWith("HTTPS доступен"),"Verified VPN needed for scheduled refresh");
                    long session=TestVpnService.connectedAtElapsed;
                    require(TestRefreshEngine.runOne(context,sources[0].snapshotId,interval,now)==TestRefreshEngine.Outcome.UPDATED,"Scheduled TLS update failed");
                    TestSubscriptions.Snapshot updated=TestSubscriptions.snapshot(context);
                    TestSubscriptions.Group success=updated.groups.get(5);
                    require(success.result.rows.size()==2&&success.result.rows.get(0).name.equals("Scheduled-new")
                        &&success.name.equals(sources[0].name)&&success.localSort.equals(sources[0].localSort),"Scheduled update lost rows, label or sort");
                    require(TestRefreshEngine.runOne(context,success.snapshotId,interval,now+1)==TestRefreshEngine.Outcome.NOT_DUE,"Duplicate automatic request allowed");
                    require(TestRefreshEngine.runOne(context,sources[1].snapshotId,interval,now)==TestRefreshEngine.Outcome.INCOMPLETE,"Partial scheduled response saved");
                    require(TestRefreshEngine.runOne(context,sources[2].snapshotId,interval,now)==TestRefreshEngine.Outcome.FAILED,"Provider 429 not rejected");
                    require(TestRefreshEngine.runOne(context,sources[2].snapshotId,interval,now+1)==TestRefreshEngine.Outcome.NOT_DUE,"Provider denial retried");
                    String previousLog=TestDiagnostics.snapshot();
                    int previous=previousLog.lastIndexOf("SCHEDULED_REFRESH_START");
                    require(previous>=0,"Missing scheduled request marker");
                    String previousLine=previousLog.substring(previousLog.lastIndexOf('\n',previous-1)+1,previousLog.indexOf('\n',previous));
                    java.util.concurrent.Future<TestRefreshEngine.Outcome> held=background.submit(()->TestRefreshEngine.runOne(context,sources[3].snapshotId,interval,now));
                    waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_REFRESH_START");return at>=0
                        &&!previousLine.equals(log.substring(log.lastIndexOf('\n',at-1)+1,log.indexOf('\n',at)))
                        &&log.substring(at).contains("FETCH_HTTP code=200");},"Held scheduled TLS headers missing");
                    long start=SystemClock.elapsedRealtime();
                    TestRefreshOwnership.Permit manual=TestRefreshOwnership.SHARED.beginManual(sources[3].snapshotId);
                    require(manual!=null,"Manual writer not admitted during scheduled refresh");
                    try{
                        require(held.get(6,java.util.concurrent.TimeUnit.SECONDS)==TestRefreshEngine.Outcome.STALE,"Retired scheduled request committed");
                        require(SystemClock.elapsedRealtime()-start<6000,"Held request not retired promptly");
                        require(TestRefreshOwnership.SHARED.valid(manual),"Late automatic finish retired manual writer");
                        TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
                        require(current.revision==updated.revision&&current.groups.get(6).snapshotId.equals(sources[1].snapshotId)
                            &&current.groups.get(7).snapshotId.equals(sources[2].snapshotId)&&current.groups.get(8).snapshotId.equals(sources[3].snapshotId),"Rejected request overwrote a saved catalog");
                        for(int i=0;i<5;i++)require(initial.groups.get(i).snapshotId.equals(current.groups.get(i).snapshotId),"Sibling source changed");
                    }finally{TestRefreshOwnership.SHARED.finish(manual);}
                    require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Scheduled refresh disturbed active tunnel");
                    report.append("SCHEDULED_REFRESH_ROUTE_PASS complete=1 cooldown=1 partial_preserved=1 denial_preserved=1 held_retired=1 no_route=1\n");
                }finally{
                    TestRefreshOwnership.SHARED.retireAutomatic();background.shutdownNow();
                    stopped();runOnMainSync(()->ui.autoProbeForTest=null);
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);
                    TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
                    TestSubscriptions.saveIfCurrent(context,new java.util.ArrayList<>(current.groups.subList(0,5)),current.revision);
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Scheduled test Activity not destroyed");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==5&&importReady(),"Catalog not restored after scheduled fixture");
                    selectGroup(1,11);
                }
            });
            check("Framework scheduled refresh opt-in, exact selection and disabling a held job",()->{
                Context context=getTargetContext();
                android.app.job.JobScheduler scheduler=context.getSystemService(android.app.job.JobScheduler.class);
                require(scheduler!=null&&!TestRefreshSchedule.read(context).enabled
                    &&scheduler.getPendingJob(TestRefreshSchedule.JOB_ID)==null,"Schedule was enabled without opt-in");
                javax.net.ssl.SSLSocketFactory before=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
                require(initial.groups.size()==5,"Unexpected baseline before framework job");
                TestProfiles.Result jobRows=TestProfiles.parse(first().replace("#Test-TCP","#Job-A")+"\n"+first().replace("#Test-TCP","#Job-B"));
                TestProfiles.Result holdRows=TestProfiles.parse(first().replace("#Test-TCP","#Hold-A")+"\n"+first().replace("#Test-TCP","#Hold-B"));
                require(jobRows.rows.size()==2&&holdRows.rows.size()==2,"Fixture distinct rows missing");
                TestSubscriptions.Group jobSource=new TestSubscriptions.Group("Job label","https://10.0.2.2:18456/scheduled/job",jobRows,"BASE");
                TestSubscriptions.Group holdSource=new TestSubscriptions.Group("Job hold","https://10.0.2.2:18456/scheduled/job-hold",holdRows,"BASE");
                ArrayList<TestSubscriptions.Group> seeded=new ArrayList<>(initial.groups);
                seeded.add(jobSource);seeded.add(holdSource);
                long seededRevision=TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
                try{
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
                    qaAutomation=getUiAutomation();
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Job fixture Activity not destroyed");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==7&&importReady(),"Job fixture catalog not restored");
                    selectGroup(5,2);
                    setScheduleForFixture(true,0);
                    forceRefreshJob();
                    waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0
                        &&log.substring(at).contains("SCHEDULED_JOB_DEFERRED reason=NO_ROUTE")
                        &&log.substring(at).contains("SCHEDULED_JOB_FINISHED");},"Unconnected framework job did not defer");
                    require(TestSubscriptions.snapshot(context).revision==seededRevision,"Unconnected job changed catalog");
                    javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                    runOnMainSync(()->{
                        ui.autoProbeForTest=(vpn,current)->TestAuto.https204(vpn,new URL("https://198.18.0.1:18456/auto204"),trust,current);
                        ui.findViewById(TestActivity.AUTO_ID).performClick();
                    });
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy&&TestVpnService.status.endsWith("HTTPS доступен"),"Verified VPN needed for framework job");
                    long session=TestVpnService.connectedAtElapsed;
                    String connected=TestVpnService.connectedName;
                    require("Job-A".equals(connected)||"Job-B".equals(connected),"Wrong connected test row");
                    int previousRow="Job-A".equals(connected)?0:1,expectedRow=1-previousRow;
                    waitFor(()->{
                        AtomicBoolean selected=new AtomicBoolean();
                        runOnMainSync(()->selected.set(ui.selectedProfileIndex()==previousRow));
                        return selected.get();
                    },"AUTO selection not published");
                    forceRefreshJob();
                    waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");if(at<0)return false;
                        int committed=log.indexOf("SCHEDULED_REFRESH_COMMITTED",at);if(committed<0)return false;
                        int held=log.indexOf("SCHEDULED_REFRESH_START",committed);return held>=0&&log.substring(held).contains("FETCH_HTTP code=200");
                    },"Framework successful update and held TLS response missing");
                    TestSubscriptions.Snapshot updated=TestSubscriptions.snapshot(context);
                    TestSubscriptions.Group current=updated.groups.get(5);
                    require(current.result.rows.size()==2&&current.result.rows.get(0).name.equals("Job-B")&&current.result.rows.get(1).name.equals("Job-A")
                        &&current.name.equals(jobSource.name)&&!current.snapshotId.equals(jobSource.snapshotId),"Framework job did not publish reordered catalog");
                    waitFor(()->{
                        AtomicBoolean picked=new AtomicBoolean();
                        runOnMainSync(()->picked.set(ui.selectedProfileIndex()==expectedRow
                            &&((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()==5));
                        SharedPreferences prefs=context.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
                        return picked.get()&&current.snapshotId.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==expectedRow;
                    },"Selected identity was not remapped after job");
                    long disableStart=SystemClock.elapsedRealtime();
                    setScheduleForFixture(false,0);
                    waitFor(()->{String log=TestDiagnostics.snapshot();int at=log.lastIndexOf("SCHEDULED_JOB_STARTED");return at>=0&&log.substring(at).contains("SCHEDULED_JOB_WORKER_RETIRED");},"Disabled held job did not retire");
                    require(SystemClock.elapsedRealtime()-disableStart<6000,"Disabled held job did not cancel promptly");
                    // Wait past the fixture's delayed body to reject an obsolete late commit.
                    SystemClock.sleep(8500);
                    TestSubscriptions.Snapshot after=TestSubscriptions.snapshot(context);
                    require(after.revision==updated.revision&&after.groups.get(6).snapshotId.equals(holdSource.snapshotId),"Disabled job overwrote preserved catalog");
                    for(int i=0;i<5;i++)require(initial.groups.get(i).snapshotId.equals(after.groups.get(i).snapshotId),"Framework job changed sibling source");
                    require(scheduler.getPendingJob(TestRefreshSchedule.JOB_ID)==null&&!TestRefreshSchedule.read(context).enabled,"Disabled periodic job remained registered");
                    require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&connected.equals(TestVpnService.connectedName),"Framework refresh disturbed active tunnel");
                    report.append("SCHEDULED_JOB_ROUTE_PASS no_route=1 updated=1 selected_identity=1 disable_held=1\n");
                }finally{
                    TestRefreshSchedule.configure(context,false,TestRefreshTiming.DEFAULT_MS);
                    TestRefreshOwnership.SHARED.retireAutomatic();
                    stopped();runOnMainSync(()->ui.autoProbeForTest=null);
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(before);
                    TestSubscriptions.Snapshot current=TestSubscriptions.snapshot(context);
                    TestSubscriptions.saveIfCurrent(context,new ArrayList<>(current.groups.subList(0,5)),current.revision);
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Framework test Activity not destroyed");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==5&&importReady(),"Catalog not restored after framework job");
                    selectGroup(1,11);
                }
            });
            check("Legacy selection migrates once and stale snapshot cannot select another row",()->{
                Context context=getTargetContext();
                require(!TestVpnService.active&&!TestVpnService.busy&&!TestRefreshSchedule.read(context).enabled,"Unexpected network/schedule during selection test");
                selectGroup(1,11);runOnMainSync(()->ui.selectProfile(2,true));
                SharedPreferences prefs=context.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
                String exact=TestSubscriptions.snapshot(context).groups.get(1).snapshotId;
                require(exact.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==2,"Initial selection not saved");
                runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Legacy fixture Activity not destroyed");
                require(prefs.edit().remove("snapshot").commit(),"Legacy selection seed failed");
                ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                waitFor(()->groups()==5&&count()==11&&importReady(),"Legacy group not restored");
                AtomicBoolean selected=new AtomicBoolean();
                runOnMainSync(()->selected.set(ui.selectedProfileIndex()==2&&((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()==1));
                require(selected.get()&&exact.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==2,"Legacy row not bound to exact snapshot");
                require(TestDiagnostics.snapshot().contains("STORE_SELECTION_LEGACY_MIGRATED"),"Legacy migration diagnostic missing");
                runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Stale fixture Activity not destroyed");
                require(prefs.edit().putString("snapshot","stale-fixture-snapshot-id").putInt("row",2).commit(),"Stale seed failed");
                ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                waitFor(()->groups()==5&&count()==11&&importReady(),"Stale group not restored");
                AtomicBoolean rejected=new AtomicBoolean();
                runOnMainSync(()->rejected.set(ui.selectedProfileIndex()==-1&&!ui.findViewById(TestActivity.CONNECT_ID).isEnabled()
                    &&((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()==1));
                require(rejected.get()&&exact.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",0)==-1,"Stale snapshot selected an unrelated server");
                require(!TestVpnService.active&&!TestVpnService.busy&&TestDiagnostics.snapshot().contains("STORE_SELECTION_STALE_REJECTED"),"Stale selection was not rejected");
                runOnMainSync(()->ui.selectProfile(2,true));
                require(exact.equals(prefs.getString("snapshot",""))&&prefs.getInt("row",-1)==2,"Explicit reselection failed");
                report.append("LEGACY_SELECTION_MIGRATION_PASS migrated=1 stale_rejected=1 explicit_reselect=1\n");
            });
            check("Encrypted groups restore after Activity recreation",()->{
                java.io.File file=new java.io.File(getTargetContext().getNoBackupFilesDir(),"subscriptions-v1.enc");
                require(file.isFile(),"Encrypted file missing");
                String raw=new String(java.nio.file.Files.readAllBytes(file.toPath()),StandardCharsets.ISO_8859_1);
                require(!raw.contains(UUID)&&!raw.contains("fixture-password")&&!raw.contains("https://10.0.2.2"),"Plaintext secret found");
                AtomicInteger savedGroup=new AtomicInteger(-1),savedRow=new AtomicInteger(-1);
                runOnMainSync(()->{savedGroup.set(((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition());savedRow.set(ui.selectedProfileIndex());});
                runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Activity not destroyed");
                Intent i=new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ui=(TestActivity)startActivitySync(i);
                waitFor(()->groups()==5&&importReady(),"Stored groups not restored");
                waitFor(()->TestDiagnostics.snapshot().contains("STORE_LOAD groups=5"),"Store restore diagnostic missing");
                String history=TestDiagnostics.snapshot();
                require(!history.contains(UUID)&&!history.contains("fixture-password")&&!history.contains("10.0.2.2")&&!history.contains("https://")&&!history.contains(key),"Private details in restored-store log");
                AtomicBoolean selectionRestored=new AtomicBoolean();
                runOnMainSync(()->selectionRestored.set(((Spinner)ui.findViewById(TestActivity.GROUPS_ID)).getSelectedItemPosition()==savedGroup.get()&&ui.selectedProfileIndex()==savedRow.get()));
                require(selectionRestored.get(),"Last selected subscription or server not restored");
                selectGroup(3,2);selectGroup(4,1);selectGroup(0,2);
            });
            check("Stale catalog writer cannot erase a newer encrypted snapshot",()->{
                require(groups()==5&&importReady(),"Catalog not ready");
                TestSubscriptions.Snapshot stale=TestSubscriptions.snapshot(getTargetContext());
                require(stale.groups.size()==5,"Unexpected initial catalog");
                java.util.ArrayList<TestSubscriptions.Group> newer=new java.util.ArrayList<>(stale.groups);
                TestSubscriptions.Group changed=newer.get(4);
                String newSort="name".equals(changed.localSort)?"none":"name";
                newer.set(4,changed.withSort(newSort));
                long current=TestSubscriptions.saveIfCurrent(getTargetContext(),newer,stale.revision);
                require(current>stale.revision,"Revision did not advance");
                java.util.ArrayList<TestSubscriptions.Group> staleDelete=new java.util.ArrayList<>(stale.groups);
                staleDelete.remove(3);
                boolean rejected=false;
                try{TestSubscriptions.saveIfCurrent(getTargetContext(),staleDelete,stale.revision);}
                catch(TestSubscriptions.StaleWriteException expected){rejected=true;}
                require(rejected,"Stale encrypted write accepted");
                // The live Activity still has the old snapshot. Its real delete
                // path must refuse publication, reload, and keep the newer data.
                selectGroup(3,2);
                runOnMainSync(()->ui.deleteAt(3));
                waitFor(()->TestDiagnostics.snapshot().contains("STORE_STALE_WRITE_REJECTED")&&groups()==5&&importReady(),"Stale Activity did not reload");
                TestSubscriptions.Snapshot restored=TestSubscriptions.snapshot(getTargetContext());
                require(restored.revision==current&&restored.groups.size()==5,"Stale Activity changed persisted data");
                require(restored.groups.get(4).localSort.equals(newSort),"New sort overwritten");
                for(int n=0;n<5;n++){
                    require(restored.groups.get(n).snapshotId.equals(newer.get(n).snapshotId),"Source identity overwritten");
                    require(restored.groups.get(n).result.rows.size()==newer.get(n).result.rows.size(),"Server rows lost");
                }
                report.append("STALE_CATALOG_WRITE_REJECTED_AND_ACTIVITY_RELOADED_PASS\n");
            });
            check("Remove one group without modifying the others",()->{
                selectGroup(3,2);runOnMainSync(()->ui.deleteAt(3));
                waitFor(()->groups()==4&&count()==1&&importReady(),"Delete group failed");
                selectGroup(0,2);selectGroup(1,11);selectGroup(3,1);
                require(TestSubscriptions.load(getTargetContext()).size()==4,"Deletion not persisted");
            });
            check("Local SAF document import is explicit, offline and bounded",()->{
                int before=groups();
                ContentResolver resolver=getTargetContext().getContentResolver();
                ContentValues values=new ContentValues();
                values.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME,"vento-ci-fixture-"+SystemClock.elapsedRealtime()+".txt");
                values.put(android.provider.MediaStore.MediaColumns.MIME_TYPE,"text/plain");
                values.put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH,Environment.DIRECTORY_DOWNLOADS);
                Uri uri=resolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI,values);
                require(uri!=null,"Synthetic document creation");
                try{
                    try(OutputStream out=resolver.openOutputStream(uri,"wt")){out.write(("\uFEFF"+first()+"\n"+second()).getBytes(StandardCharsets.UTF_8));}
                    String logBefore=TestDiagnostics.snapshot();
                    runOnMainSync(()->ui.fileResultForTest(uri));
                    require(groups()==before&&TestDiagnostics.snapshot().equals(logBefore),"File selection started import without confirmation");
                    runOnMainSync(()->ui.confirmFileForTest());
                    waitFor(()->groups()==before+1&&count()==2&&importReady(),"Local document import");
                    require(TestSubscriptions.load(getTargetContext()).get(before).url.isEmpty(),"File accidentally saved as subscription URL");
                    String log=TestDiagnostics.snapshot();
                    int start=log.lastIndexOf("IMPORT_START source=FILE");
                    require(start>=0&&log.substring(start).contains("FILE_READ_OK")&&!log.substring(start).contains("FETCH_HTTP")&&!log.contains(uri.toString()),"File import network/privacy");
                    runOnMainSync(()->ui.deleteAt(before));
                    waitFor(()->groups()==before&&importReady(),"Local fixture removal");
                    try(OutputStream out=resolver.openOutputStream(uri,"wt")){out.write("https://example.invalid/never-fetch".getBytes(StandardCharsets.UTF_8));}
                    runOnMainSync(()->{ui.fileResultForTest(uri);ui.confirmFileForTest();});
                    waitFor(()->TestDiagnostics.snapshot().contains("IMPORT_FAILED phase=FILE")&&importReady(),"HTTPS URL file was not rejected");
                    require(groups()==before,"Invalid file changed stored groups");
                    String failed=TestDiagnostics.snapshot();int attempt=failed.lastIndexOf("IMPORT_START source=FILE");
                    require(attempt>=0&&!failed.substring(attempt).contains("FETCH_HTTP")&&!failed.contains("example.invalid"),"URL file triggered provider request or leak");
                    try{TestLocalFile.readText(new ByteArrayInputStream(new byte[]{(byte)0xff}));throw new AssertionError("Invalid UTF-8 accepted");}
                    catch(TestLocalFile.InvalidFile expected){}
                    try{TestLocalFile.readText(new ByteArrayInputStream(new byte[TestProfiles.MAX_INPUT+1]));throw new AssertionError("Oversize accepted");}
                    catch(TestLocalFile.InvalidFile expected){}
                } finally {
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove synthetic local fixture");}
                    resolver.delete(uri,null,null);
                }
            });
            check("Clash YAML named rows, safe schema and real TUN traffic",()->{
                String yaml="proxies:\n"
                    +"  - name: 'Польша fixture #1'\n    type: vless\n    server: 10.0.2.2\n    port: 18443\n    uuid: "+UUID+"\n"
                    +"  - {name: TUIC fixture, type: tuic, server: 10.0.2.2, port: 18443}\n"
                    +"  - name: 'WS TLS fixture'\n    type: vless\n    server: 10.0.2.2\n    port: 18450\n    uuid: "+UUID+"\n    network: ws\n    ws-opts: {path: /fixture}\n    tls: true\n    servername: fixture.test\n    fingerprint: '"+pin+"'\n"
                    +"  - name: 'REALITY fixture'\n    type: vless\n    server: 10.0.2.2\n    port: 18446\n    uuid: "+UUID+"\n    tls: true\n    servername: fixture.test\n    client-fingerprint: chrome\n    reality-opts: {public-key: '"+key+"', short-id: '0123456789abcdef'}\n"
                    +"  - {name: 'Hysteria2 fixture', type: hysteria2, server: 10.0.2.2, port: 18449, password: fixture-password, sni: fixture.test, fingerprint: '"+pin+"'}\n"
                    +"  - {name: 'Unsafe fixture', type: trojan, server: 10.0.2.2, port: 18453, password: fixture-password, skip-cert-verify: true}\n"
                    +"proxy-groups:\n  - {name: 'Auto fixture', type: url-test, proxies: ['Польша fixture #1']}\n"
                    +"proxy-providers:\n  External fixture: {type: http, url: 'https://example.invalid/never-fetch'}\n";
                TestProfiles.Result parsed=TestProfiles.parse(yaml);
                require("YAML".equals(parsed.format)&&parsed.rows.size()==8&&parsed.profiles.size()==4&&parsed.skipped==4,"Wrong YAML profile counts");
                String[] expected={"Польша fixture #1","TUIC fixture","WS TLS fixture","REALITY fixture","Hysteria2 fixture","Unsafe fixture","Auto fixture","External fixture"};
                for(int i=0;i<expected.length;i++)require(expected[i].equals(parsed.rows.get(i).name),"YAML provider row order/name lost");
                require("INSECURE_TLS".equals(parsed.rows.get(5).reason)&&"CLASH_GROUP".equals(parsed.rows.get(6).reason)&&"CLASH_EXTERNAL_PROVIDER".equals(parsed.rows.get(7).reason),"Unsupported YAML rows were not honest");
                TestProfiles.Result b64Yaml=TestProfiles.parse(b64(yaml));
                require("BASE64_YAML".equals(b64Yaml.format)&&b64Yaml.rows.size()==8,"Base64 YAML not detected");
                JSONObject simple=new JSONObject().put("proxies",new JSONArray().put(new JSONObject().put("name","Clash JSON fixture").put("type","vless").put("server","10.0.2.2").put("port",18443).put("uuid",UUID)));
                require(TestProfiles.parse(simple.toString()).profiles.size()==1,"Clash JSON row not parsed");
                String[] malformed={
                    "proxies: []\nproxies: []\n",
                    "proxies: &nodes [{name: fixture, type: tuic}]\nproxy-groups: *nodes\n",
                    "proxies: !!java.util.ArrayList []\n"
                };
                for(String bad:malformed){
                    try{TestProfiles.parse(bad);throw new AssertionError("Unsafe YAML accepted");}catch(Exception expectedFailure){}
                }
                int before=groups();
                try{
                    paste(yaml);waitFor(()->groups()==before+1&&count()==8&&importReady(),"YAML UI import");
                    String log=TestDiagnostics.snapshot();int start=log.lastIndexOf("IMPORT_START source=PASTE");
                    require(start>=0&&!log.substring(start).contains("FETCH_HTTP")&&!log.contains("example.invalid"),"YAML external provider fetched or logged");
                    TestSubscriptions.Group persisted=TestSubscriptions.load(getTargetContext()).get(before);
                    for(int i=0;i<expected.length;i++)require(expected[i].equals(persisted.result.rows.get(i).name),"YAML stored names changed");
                    connectAndCheck(0);connectAndCheck(2);connectAndCheck(3);connectAndCheck(4);
                } finally {
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove YAML fixture");}
                }
            });
            check("Clash fixed select keeps exact provider group and actual TUN peer",()->{
                String yaml="proxy-groups:\n"
                    +"  - {name: 'Group A', type: select, proxies: ['Peer A'], description: 'provider note'}\n"
                    +"  - {name: 'Group B', type: select, proxies: ['Peer B']}\n"
                    +"  - {name: 'Group dead', type: select, proxies: ['Peer dead']}\n"
                    +"  - {name: Multiple, type: select, proxies: ['Peer A','Peer B']}\n"
                    +"  - {name: Health, type: url-test, proxies: ['Peer A']}\n"
                    +"  - {name: Missing, type: select, proxies: ['No peer']}\n"
                    +"  - {name: Direct, type: select, proxies: ['DIRECT']}\n"
                    +"  - {name: Nested, type: select, proxies: ['Group A']}\n"
                    +"  - {name: 'Dup ref', type: select, proxies: ['Peer dup']}\n"
                    +"  - {name: Self, type: select, proxies: ['Self']}\n"
                    +"  - {name: External, type: select, use: [External provider], proxies: ['Peer A']}\n"
                    +"proxies:\n";
                String[] leafNames={"Peer A","Peer B","Peer dead","Peer dup","Peer dup"};
                int[] ports={19510,19511,19512,19510,19511};
                for(int i=0;i<ports.length;i++)yaml+="  - {name: '"+leafNames[i]+"', type: vless, server: 10.0.2.2, port: "+ports[i]+", uuid: "+UUID+"}\n";
                String[] expected={"Group A","Group B","Group dead","Multiple","Health","Missing","Direct","Nested","Dup ref","Self","External","Peer A","Peer B","Peer dead","Peer dup","Peer dup"};
                TestProfiles.Result parsed=TestProfiles.parse(yaml);
                require(parsed.rows.size()==16&&parsed.profiles.size()==8&&parsed.skipped==7&&parsed.pendingChoices()==1,"Fixed select row counts");
                for(int i=0;i<expected.length;i++){
                    TestProfiles.Row row=parsed.rows.get(i);
                    require(expected[i].equals(row.name),"Fixed select publication changed: "+i);
                    if(i<3){
                        require("GROUP".equals(row.protocol)&&row.profile.group!=null,"Missing logical group");
                        JSONArray members=row.profile.group.getJSONArray("outbounds");
                        require(members.length()==1&&members.getJSONObject(0).getJSONObject("settings").getInt("port")==ports[i],"Fixed group wrong member");
                    } else if(i==3)require(row.profile==null&&row.selector!=null&&row.memberIndex==-1&&row.selector.names.equals(java.util.Arrays.asList("Peer A","Peer B")),"Multi-select not pending");
                    else if(i<11)require(row.profile==null&&"CLASH_GROUP".equals(row.reason),"Unsafe group admitted: "+i);
                }
                require("provider note".equals(parsed.rows.get(0).providerDescription),"Provider note lost");
                require(TestProfiles.parse(b64(yaml)).rows.size()==16,"Base64 fixed select inventory");
                JSONObject jsonSelect=new JSONObject().put("proxy-groups",new JSONArray().put(new JSONObject().put("name","JSON choice").put("type","select").put("proxies",new JSONArray().put("Peer A").put("Peer B"))))
                    .put("proxies",new JSONArray().put(new JSONObject().put("name","Peer A").put("type","vless").put("server","10.0.2.2").put("port",19510).put("uuid",UUID))
                    .put(new JSONObject().put("name","Peer B").put("type","vless").put("server","10.0.2.2").put("port",19511).put("uuid",UUID)));
                TestProfiles.Result jsonChoice=TestProfiles.parse(jsonSelect.toString());
                require(jsonChoice.rows.size()==3&&jsonChoice.pendingChoices()==1&&jsonChoice.rows.get(0).profile==null,"JSON selector inventory");
                require(TestSelection.same(jsonChoice.rows.get(0).selector.serialized(),TestProfiles.restoreSelector(jsonChoice.rows.get(0).selector.serialized()).serialized()),"Selector encrypted codec canonical roundtrip");

                int before=groups();
                try{
                    paste(yaml);waitFor(()->groups()==before+1&&count()==16&&importReady(),"Fixed select UI import");
                    TestSubscriptions.Group persisted=TestSubscriptions.load(getTargetContext()).get(before);
                    for(int i=0;i<expected.length;i++)require(expected[i].equals(persisted.result.rows.get(i).name),"Fixed select stored names changed");
                    for(int i=0;i<2;i++){
                        clickConnect(i);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Fixed select TUN");
                        String path=i==0?"/clash-select-a":"/clash-select-b";
                        http("198.18.0.1","10.78.0.2",path);http("198.18.0.1","10.78.0.2",path);stopped();
                    }
                    clickConnect(2);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Dead fixed select TUN");
                    try(Socket socket=new Socket(java.net.Proxy.NO_PROXY)){
                        socket.connect(new InetSocketAddress("198.18.0.1",18080),4000);
                        require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Dead group route");
                        socket.setSoTimeout(4000);
                        socket.getOutputStream().write("GET /clash-select-dead HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();
                        require(socket.getInputStream().read()==-1,"Dead group leaked or fell back");
                    }catch(java.io.IOException expectedFailure){}
                    stopped();
                    report.append("CLASH_FIXED_SELECT_TUN_PASS groups=3 unavailable=7 pending=1 exact=2 dead_blocked=1\n");
                    // Pending groups are never silently selected. Open the actual
                    // row through ListView, cancel without selecting, then choose.
                    runOnMainSync(()->{
                        android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,3,3),"Selector row click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Selector dialog missing");
                        require(!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Unchosen selector can connect");
                        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
                    });
                    require(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(3).profile==null,"Cancelled choice persisted");
                    for(int i=0;i<2;i++){
                        final int chosen=i;
                        runOnMainSync(()->{
                            android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                            require(list.performItemClick(null,3,3),"Selector row action");
                            AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Selector dialog missing");
                            android.widget.ListView options=dialog.getListView();
                            require(options.performItemClick(null,chosen,chosen),"Selector member click");
                            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                        });
                        waitFor(()->importReady()&&ui.selectedProfileIndex()==3,"Persisted explicit group choice");
                        TestSubscriptions.Group chosenGroup=TestSubscriptions.load(getTargetContext()).get(before);
                        TestProfiles.Row selected=chosenGroup.result.rows.get(3);
                        require(selected.memberIndex==i&&selected.profile!=null&&"Multiple".equals(selected.name),"Wrong saved member");
                        require(selected.profile.outbound.getJSONObject("settings").getInt("port")==ports[i],"Saved member wrong port");
                        runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Selector Activity not closed");
                        ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                        waitFor(()->groups()==before+1&&count()==16&&importReady()&&ui.selectedProfileIndex()==3,"Selector Activity did not restore exact selected row");
                        TestSubscriptions.Group reopened=TestSubscriptions.load(getTargetContext()).get(before);
                        require(reopened.snapshotId.equals(chosenGroup.snapshotId)&&reopened.result.rows.get(3).memberIndex==i,"Selector reopened wrong member");

                        TestProfiles.Result refreshed=TestProfiles.parse(yaml.replace("['Peer A','Peer B']","['Peer B','Peer A']")).preserveChoices(chosenGroup.result);
                        require(refreshed.rows.get(3).memberIndex==1-i&&TestSelection.find(chosenGroup.result,3,refreshed)==3,"Exact refreshed member lost");
                        TestProfiles.Result changed=TestProfiles.parse(yaml.replace("port: "+ports[i]+", uuid: "+UUID,"port: 19512, uuid: "+UUID)).preserveChoices(chosenGroup.result);
                        require(changed.rows.get(3).profile==null,"Changed endpoint silently kept selected");
                        clickConnect(3);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Explicit multi-select TUN");
                        http("198.18.0.1","10.78.0.2",i==0?"/clash-multi-a":"/clash-multi-b");stopped();
                    }
                    report.append("CLASH_MULTI_SELECT_TUN_PASS cancel=1 exact=2 persisted=2 reopened=2 reorder=2 changed_pending=2\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove fixed select fixture");}
                }
            });
            check("Sing-box final selector is one row with explicit exact TUN member",()->{
                JSONObject a=new JSONObject().put("type","vless").put("tag","Sing A").put("server","10.0.2.2").put("server_port",19513).put("uuid",UUID);
                JSONObject b=new JSONObject(a.toString()).put("tag","Sing B").put("server_port",19514);
                JSONObject selector=new JSONObject().put("type","selector").put("tag","Final choice").put("outbounds",new JSONArray().put("Sing A").put("Sing B"));
                JSONObject doc=new JSONObject().put("remarks","Sing provider AUTO").put("description","Original note")
                    .put("outbounds",new JSONArray().put(selector).put(a).put(b)).put("route",new JSONObject().put("final","Final choice"));
                String json=doc.toString();
                TestProfiles.Result parsed=TestProfiles.parse(json);
                require(parsed.rows.size()==1&&parsed.pendingChoices()==1&&parsed.profiles.isEmpty()&&parsed.skipped==0,"Sing selector must be one pending publication");
                TestProfiles.Row published=parsed.rows.get(0);
                require("Sing provider AUTO".equals(published.name)&&"Original note".equals(published.providerDescription)&&published.selector.names.equals(java.util.Arrays.asList("Sing A","Sing B")),"Sing publication metadata");
                require(TestProfiles.parse(b64(json)).pendingChoices()==1,"Sing selector Base64 import");
                require(TestSelection.same(published.selector.serialized(),TestProfiles.restoreSelector(published.selector.serialized()).serialized()),"Sing selector canonical codec");
                JSONObject fixedDoc=new JSONObject(doc.toString());
                fixedDoc.put("outbounds",new JSONArray().put(new JSONObject(selector.toString()).put("outbounds",new JSONArray().put("Sing A"))).put(a));
                TestProfiles.Result fixed=TestProfiles.parse(fixedDoc.toString());
                require(fixed.rows.size()==1&&fixed.profiles.size()==1&&fixed.rows.get(0).profile.group!=null,"Sing single-member group");
                JSONObject defaultDoc=new JSONObject(json);
                defaultDoc.remove("remarks");defaultDoc.remove("description");
                defaultDoc.getJSONArray("outbounds").getJSONObject(0).put("default","Sing B")
                    .put("displayName","Sing provider AUTO").put("serverDescription","Original note");
                TestProfiles.Result defaultResult=TestProfiles.parse(defaultDoc.toString());
                TestProfiles.Row defaultRow=defaultResult.rows.get(0);
                require(defaultResult.rows.size()==1&&defaultResult.profiles.size()==1&&"default".equals(defaultRow.choiceOrigin)&&defaultRow.memberIndex==1
                    &&"Sing provider AUTO".equals(defaultRow.name)&&"Original note".equals(defaultRow.providerDescription)
                    &&19514==defaultRow.profile.outbound.getJSONObject("settings").getInt("port"),"Sing exact published default and aliases");
                require(TestProfiles.parse(b64(defaultDoc.toString())).rows.get(0).memberIndex==1&&
                    TestSelection.same(defaultRow.selector.serialized(),TestProfiles.restoreSelector(defaultRow.selector.serialized()).serialized()),"Sing default encoded/canonical codec");
                JSONObject defaultA=new JSONObject(defaultDoc.toString());
                defaultA.getJSONArray("outbounds").getJSONObject(0).put("default","Sing A").put("outbounds",new JSONArray().put("Sing B").put("Sing A"));
                TestProfiles.Result defaultAResult=TestProfiles.parse(defaultA.toString());
                TestProfiles.Row updatedDefault=defaultAResult.preserveChoices(defaultResult).rows.get(0);
                require("default".equals(updatedDefault.choiceOrigin)&&updatedDefault.memberIndex==1
                    &&19513==updatedDefault.profile.outbound.getJSONObject("settings").getInt("port"),"Sing updated provider default not honored");
                TestProfiles.Result explicitDefault=defaultResult.withChoice(0,1);
                TestProfiles.Row kept=defaultAResult.preserveChoices(explicitDefault).rows.get(0);
                require("user".equals(kept.choiceOrigin)&&kept.memberIndex==0&&19514==kept.profile.outbound.getJSONObject("settings").getInt("port"),"Sing exact explicit override lost when default changed");
                JSONObject changedDefaultPeer=new JSONObject(defaultA.toString());
                changedDefaultPeer.getJSONArray("outbounds").getJSONObject(2).put("server_port",19515);
                TestProfiles.Result pendingDefault=TestProfiles.parse(changedDefaultPeer.toString()).preserveChoices(explicitDefault);
                require(pendingDefault.rows.get(0).profile==null&&"pending".equals(pendingDefault.rows.get(0).choiceOrigin)&&
                    defaultAResult.preserveChoices(pendingDefault).rows.get(0).profile==null,"Sing changed explicit member silently fell back or reactivated");
                JSONObject fixedDefaultA=new JSONObject(fixedDoc.toString());
                fixedDefaultA.getJSONArray("outbounds").getJSONObject(0).put("default","Sing A");
                TestProfiles.Row shrink=TestProfiles.parse(fixedDefaultA.toString()).preserveChoices(explicitDefault).rows.get(0);
                require(shrink.selector!=null&&shrink.profile==null&&"pending".equals(shrink.choiceOrigin),"Sing shrinking group silently replaced user member");
                // All incompatible publications remain one unavailable row.
                ArrayList<JSONObject> bad=new ArrayList<>();
                bad.add(new JSONObject(json).put("dns",new JSONObject()));
                bad.add(new JSONObject(json).put("route",new JSONObject().put("final","Final choice").put("rules",new JSONArray())));
                JSONObject badType=new JSONObject(json);badType.getJSONArray("outbounds").getJSONObject(0).put("type","urltest");bad.add(badType);
                for(Object invalidDefault:new Object[]{"Missing","DIRECT","","Final choice",Boolean.TRUE,new JSONArray().put("Sing B"),JSONObject.NULL}){
                    JSONObject badDefault=new JSONObject(json);badDefault.getJSONArray("outbounds").getJSONObject(0).put("default",invalidDefault);bad.add(badDefault);
                }
                for(boolean interrupt:new boolean[]{false,true}){
                    JSONObject unsupportedSwitch=new JSONObject(defaultDoc.toString());
                    unsupportedSwitch.getJSONArray("outbounds").getJSONObject(0).put("interrupt_exist_connections",interrupt);bad.add(unsupportedSwitch);
                }
                JSONObject badDirect=new JSONObject(json);badDirect.getJSONArray("outbounds").getJSONObject(2).put("type","direct");bad.add(badDirect);
                JSONObject badNested=new JSONObject(json);badNested.getJSONArray("outbounds").getJSONObject(2).put("type","selector");bad.add(badNested);
                JSONObject badDuplicate=new JSONObject(json);badDuplicate.getJSONArray("outbounds").getJSONObject(2).put("tag","Sing A");bad.add(badDuplicate);
                JSONObject badRef=new JSONObject(json);badRef.getJSONArray("outbounds").getJSONObject(0).put("outbounds",new JSONArray().put("Sing A").put("Missing"));bad.add(badRef);
                JSONObject badExtra=new JSONObject(json);badExtra.getJSONArray("outbounds").getJSONObject(2).put("detour","Sing A");bad.add(badExtra);
                JSONObject badPort=new JSONObject(json);badPort.getJSONArray("outbounds").getJSONObject(2).put("server_port","19514");bad.add(badPort);
                for(JSONObject invalid:bad){
                    TestProfiles.Result unavailable=TestProfiles.parse(invalid.toString());
                    require(unavailable.rows.size()==1&&unavailable.skipped==1&&unavailable.profiles.isEmpty()&&unavailable.pendingChoices()==0&&"Sing provider AUTO".equals(unavailable.rows.get(0).name),"Sing incompatible policy was flattened/admitted");
                }
                JSONObject single=new JSONObject().put("outbounds",new JSONArray().put(new JSONObject(a.toString()).put("remarks","Exact published leaf").put("description","Leaf note")))
                    .put("route",new JSONObject().put("final","Sing A"));
                TestProfiles.Result singleParsed=TestProfiles.parse(single.toString());
                require(singleParsed.rows.size()==1&&singleParsed.profiles.size()==1&&"Exact published leaf".equals(singleParsed.rows.get(0).name)
                    &&"Leaf note".equals(singleParsed.rows.get(0).providerDescription)&&singleParsed.rows.get(0).profile.group==null
                    &&19513==singleParsed.rows.get(0).profile.outbound.getJSONObject("settings").getInt("port"),"Exact single final leaf");
                ArrayList<JSONObject> badScope=new ArrayList<>();
                for(Object invalidRoute:new Object[]{JSONObject.NULL,true,"Final choice",new JSONArray(),new JSONObject()})
                    badScope.add(new JSONObject(json).put("route",invalidRoute));
                for(Object invalidFinal:new Object[]{JSONObject.NULL,1,true,"","Missing","Sing A"})
                    badScope.add(new JSONObject(json).put("route",new JSONObject().put("final",invalidFinal)));
                JSONObject numeric=new JSONObject(json);numeric.getJSONArray("outbounds").getJSONObject(0).put("tag",1);
                numeric.put("route",new JSONObject().put("final","1"));badScope.add(numeric);
                JSONObject duplicateFinal=new JSONObject(json);duplicateFinal.getJSONArray("outbounds").getJSONObject(1).put("tag","Final choice");badScope.add(duplicateFinal);
                JSONObject mixed=new JSONObject(json).put("routing",new JSONObject());badScope.add(mixed);
                badScope.add(new JSONObject(json).put("proxy-groups",new JSONArray()).put("proxies",new JSONArray()));
                badScope.add(new JSONObject(json).put("outbounds",JSONObject.NULL));
                JSONObject extraLeaf=new JSONObject(single.toString()).put("remarks","Sing provider AUTO");extraLeaf.getJSONArray("outbounds").put(b);badScope.add(extraLeaf);
                JSONObject directLeaf=new JSONObject(single.toString()).put("remarks","Sing provider AUTO");directLeaf.getJSONArray("outbounds").getJSONObject(0).put("type","direct");badScope.add(directLeaf);
                JSONObject customLeaf=new JSONObject(single.toString()).put("remarks","Sing provider AUTO");customLeaf.getJSONArray("outbounds").getJSONObject(0).put("detour","hidden");badScope.add(customLeaf);
                JSONObject ruleLeaf=new JSONObject(single.toString()).put("remarks","Sing provider AUTO");ruleLeaf.getJSONObject("route").put("rules",new JSONArray());badScope.add(ruleLeaf);
                for(JSONObject invalid:badScope){
                    TestProfiles.Result unavailable=TestProfiles.parse(invalid.toString());
                    require(unavailable.rows.size()==1&&unavailable.skipped==1&&unavailable.profiles.isEmpty()&&unavailable.pendingChoices()==0
                        &&"Sing provider AUTO".equals(unavailable.rows.get(0).name),"Explicit route escaped as independently connectable nodes");
                }
                JSONObject flat=new JSONObject().put("outbounds",new JSONArray().put(a).put(b));
                require(TestProfiles.parse(flat.toString()).profiles.size()==2,"Route-free catalog incorrectly treated as hidden policy");
                int before=groups();
                try{
                    paste(single.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Exact final single import");
                    TestProfiles.Row singleSaved=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0);
                    require("Exact published leaf".equals(singleSaved.name)&&"Leaf note".equals(singleSaved.providerDescription)&&singleSaved.profile.group==null,"Single route persistence");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Exact final leaf TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-single-route");singSelectorUdp("single-route");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove final leaf");
                    report.append("SINGBOX_ROUTE_SCOPE_PASS single=1 tcp=1 udp=1 persisted=1 blocked="+badScope.size()+" flat=2\n");
                    paste(fixedDoc.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Sing fixed selector import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Sing fixed selector TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-fixed");singSelectorUdp("fixed");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Sing fixed selector cleanup");
                    JSONObject wrong=new JSONObject(fixedDoc.toString());
                    wrong.getJSONArray("outbounds").getJSONObject(1).put("uuid","00000000-0000-4000-8000-000000000001");
                    paste(wrong.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Sing wrong credential import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Sing wrong credential TUN");
                    try(Socket socket=new Socket(java.net.Proxy.NO_PROXY)){
                        socket.connect(new InetSocketAddress("198.18.0.1",18080),4000);
                        require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Sing wrong credential outside TUN");
                        socket.setSoTimeout(4000);
                        socket.getOutputStream().write("GET /sing-select-denied HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();
                        require(socket.getInputStream().read()==-1,"Sing wrong credential delivered payload");
                    }catch(java.io.IOException denied){}
                    stopped();runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove wrong sing selector");
                    paste(json);waitFor(()->groups()==before+1&&count()==1&&importReady(),"Sing multi selector import");
                    runOnMainSync(()->{
                        android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,0,0),"Sing selector row click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Sing selector dialog missing");
                        require(!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Unchosen sing selector can connect");
                        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
                    });
                    require(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile==null,"Cancelled sing choice persisted");
                    for(int i=0;i<2;i++){
                        final int chosen=i;
                        runOnMainSync(()->{
                            android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                            require(list.performItemClick(null,0,0),"Sing selector row action");
                            AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Sing selector dialog missing");
                            require(dialog.getListView().performItemClick(null,chosen,chosen),"Sing selector member click");
                            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                        });
                        waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"Persisted explicit sing choice");
                        TestSubscriptions.Group saved=TestSubscriptions.load(getTargetContext()).get(before);
                        TestProfiles.Row row=saved.result.rows.get(0);
                        require(row.memberIndex==i&&row.profile.outbound.getJSONObject("settings").getInt("port")==19513+i,"Sing saved wrong member");
                        runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Sing selector Activity not closed");
                        ui=(TestActivity)startActivitySync(new Intent(getTargetContext(),TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                        waitFor(()->groups()==before+1&&count()==1&&importReady()&&ui.selectedProfileIndex()==0,"Sing selector restore");
                        TestSubscriptions.Group reopened=TestSubscriptions.load(getTargetContext()).get(before);
                        require(saved.snapshotId.equals(reopened.snapshotId)&&reopened.result.rows.get(0).memberIndex==i,"Sing reopened wrong member");
                        JSONObject reverse=new JSONObject(json);
                        reverse.getJSONArray("outbounds").getJSONObject(0).put("outbounds",new JSONArray().put("Sing B").put("Sing A"));
                        TestProfiles.Result refreshed=TestProfiles.parse(reverse.toString()).preserveChoices(saved.result);
                        require(refreshed.rows.get(0).memberIndex==1-i&&TestSelection.find(saved.result,0,refreshed)==0,"Sing reordered choice changed");
                        JSONObject changed=new JSONObject(json);changed.getJSONArray("outbounds").getJSONObject(i+1).put("server_port",19515);
                        require(TestProfiles.parse(changed.toString()).preserveChoices(saved.result).rows.get(0).profile==null,"Sing stale changed endpoint retained");
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Sing explicit selector TUN");
                        http("198.18.0.1","10.78.0.2",i==0?"/sing-select-a":"/sing-select-b");singSelectorUdp(i==0?"a":"b");stopped();
                    }
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove manual sing selector");
                    paste(defaultDoc.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Sing published default import");
                    TestSubscriptions.Group persistedDefault=TestSubscriptions.load(getTargetContext()).get(before);
                    TestProfiles.Row actualDefault=persistedDefault.result.rows.get(0);
                    require("default".equals(actualDefault.choiceOrigin)&&actualDefault.memberIndex==1&&
                        19514==actualDefault.profile.outbound.getJSONObject("settings").getInt("port"),"Sing exact default persistence");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Sing default actual TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-default-b");singSelectorUdp("default-b");stopped();
                    runOnMainSync(()->{
                        android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,0,0),"Sing default selector row action");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Sing default selector dialog missing");
                        require(dialog.getListView().performItemClick(null,0,0),"Sing explicit default override");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"Sing default override saved");
                    TestProfiles.Row actualOverride=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0);
                    require("user".equals(actualOverride.choiceOrigin)&&actualOverride.memberIndex==0&&
                        19513==actualOverride.profile.outbound.getJSONObject("settings").getInt("port"),"Sing explicit override persistence");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Sing explicit default override actual TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-default-user-a");singSelectorUdp("default-user-a");stopped();
                    report.append("SINGBOX_SELECTOR_TUN_PASS fixed=1 exact=2 udp=5 pending=1 cancel=1 persisted=2 reopened=2 reorder=2 changed_pending=2 unavailable="+bad.size()+" wrong_credential_blocked=1 default=1 override=1 provider_update=1 explicit_retained=1 retired=1 shrink_pending=1\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove sing selector fixture");}
                }
            });
            check("Sing-box exact TCP REALITY publication and selector through TUN",()->{
                JSONObject tls=new JSONObject().put("enabled",true).put("server_name","fixture.test")
                    .put("utls",new JSONObject().put("enabled",true).put("fingerprint","chrome"))
                    .put("reality",new JSONObject().put("enabled",true).put("public_key",key).put("short_id","0123456789abcdef"));
                JSONObject a=new JSONObject().put("type","vless").put("tag","Reality A").put("server","10.0.2.2")
                    .put("server_port",19630).put("uuid",UUID).put("tls",tls);
                JSONObject b=new JSONObject(a.toString()).put("tag","Reality B").put("server_port",19631);
                JSONObject single=new JSONObject().put("remarks","REALITY published leaf").put("description","Original leaf note")
                    .put("outbounds",new JSONArray().put(a)).put("route",new JSONObject().put("final","Reality A"));
                JSONObject group=new JSONObject().put("remarks","REALITY provider selection").put("description","Original selection note")
                    .put("outbounds",new JSONArray().put(new JSONObject().put("type","selector").put("tag","Reality selector")
                        .put("outbounds",new JSONArray().put("Reality A").put("Reality B")).put("default","Reality B")).put(a).put(b))
                    .put("route",new JSONObject().put("final","Reality selector"));
                TestProfiles.Result parsed=TestProfiles.parse(group.toString());
                require(parsed.rows.size()==1&&parsed.skipped==0&&parsed.profiles.size()==1
                    &&"default".equals(parsed.rows.get(0).choiceOrigin)&&parsed.rows.get(0).memberIndex==1
                    &&"REALITY provider selection".equals(parsed.rows.get(0).name),"REALITY group publication");
                for(TestProfiles.Result r:java.util.Arrays.asList(TestProfiles.parse(single.toString()),parsed,parsed.withChoice(0,0))){
                    JSONObject stream=r.rows.get(0).profile.outbound.getJSONObject("streamSettings");
                    JSONObject auth=stream.getJSONObject("realitySettings");
                    require("reality".equals(stream.getString("security"))&&"tcp".equals(stream.getString("network"))
                        &&key.equals(auth.getString("password"))&&"0123456789abcdef".equals(auth.getString("shortId"))
                        &&"fixture.test".equals(auth.getString("serverName"))&&"chrome".equals(auth.getString("fingerprint")),"REALITY route parameters changed");
                }
                require(TestSelection.same(parsed.rows.get(0).selector.serialized(),TestProfiles.restoreSelector(parsed.rows.get(0).selector.serialized()).serialized()),"REALITY selector codec");
                ArrayList<JSONObject> bad=new ArrayList<>();
                for(String extra:new String[]{"flow","packet_encoding","transport","detour"}){
                    JSONObject row=new JSONObject(a.toString()).put(extra,"unsupported");bad.add(row);
                }
                for(Object invalid:new Object[]{false,"true",JSONObject.NULL}){
                    JSONObject row=new JSONObject(a.toString());row.getJSONObject("tls").put("enabled",invalid);bad.add(row);
                }
                for(Object invalid:new Object[]{true,"false"}){
                    JSONObject row=new JSONObject(a.toString());row.getJSONObject("tls").put("insecure",invalid);bad.add(row);
                }
                JSONObject unknown=new JSONObject(a.toString());unknown.getJSONObject("tls").put("certificate","ignored");bad.add(unknown);
                JSONObject disabled=new JSONObject(a.toString());disabled.getJSONObject("tls").getJSONObject("utls").put("enabled",false);bad.add(disabled);
                JSONObject fp=new JSONObject(a.toString());fp.getJSONObject("tls").getJSONObject("utls").put("fingerprint","random");bad.add(fp);
                JSONObject noKey=new JSONObject(a.toString());noKey.getJSONObject("tls").getJSONObject("reality").remove("public_key");bad.add(noKey);
                JSONObject keyType=new JSONObject(a.toString());keyType.getJSONObject("tls").getJSONObject("reality").put("public_key",123);bad.add(keyType);
                JSONObject sid=new JSONObject(a.toString());sid.getJSONObject("tls").getJSONObject("reality").put("short_id","123");bad.add(sid);
                JSONObject sni=new JSONObject(a.toString());sni.getJSONObject("tls").put("server_name","127.0.0.1");bad.add(sni);
                for(JSONObject invalid:bad){
                    JSONObject publication=new JSONObject(single.toString()).put("outbounds",new JSONArray().put(invalid));
                    TestProfiles.Result unavailable=TestProfiles.parse(publication.toString());
                    require(unavailable.rows.size()==1&&unavailable.skipped==1&&unavailable.profiles.isEmpty()
                        &&"REALITY published leaf".equals(unavailable.rows.get(0).name),"Unsupported REALITY route admitted");
                }
                int before=groups();
                try{
                    paste(single.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"REALITY single import");
                    TestProfiles.Row saved=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0);
                    require("REALITY published leaf".equals(saved.name)&&"Original leaf note".equals(saved.providerDescription),"REALITY single persisted name");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"REALITY single TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-reality-single");singSelectorUdp("reality-single");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove REALITY single");
                    paste(group.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"REALITY selector import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"REALITY default TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-reality-default");singSelectorUdp("reality-default");stopped();
                    runOnMainSync(()->{
                        android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,0,0),"REALITY selector row action");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"REALITY selector dialog missing");
                        require(dialog.getListView().performItemClick(null,0,0),"REALITY explicit override");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"REALITY explicit override saved");
                    TestProfiles.Row override=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0);
                    require("user".equals(override.choiceOrigin)&&override.memberIndex==0,"REALITY override persistence");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"REALITY explicit TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-reality-override");singSelectorUdp("reality-override");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove REALITY selector");
                    JSONObject wrong=new JSONObject(group.toString());
                    byte[] wrongKey=android.util.Base64.decode(key,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
                    wrongKey[0]^=1;
                    wrong.getJSONArray("outbounds").getJSONObject(2).getJSONObject("tls").getJSONObject("reality")
                        .put("public_key",android.util.Base64.encodeToString(wrongKey,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING));
                    paste(wrong.toString());waitFor(()->groups()==before+1&&count()==1&&importReady(),"Wrong REALITY key import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Wrong REALITY key TUN");
                    try(Socket socket=new Socket(java.net.Proxy.NO_PROXY)){
                        socket.connect(new InetSocketAddress("198.18.0.1",18080),4000);
                        require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Wrong REALITY key outside TUN");
                        socket.setSoTimeout(4000);
                        socket.getOutputStream().write("GET /sing-select-reality-denied HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();
                        require(socket.getInputStream().read()==-1,"Wrong REALITY key delivered payload");
                    }catch(java.io.IOException denied){}
                    stopped();
                    report.append("SINGBOX_REALITY_ROUTE_PASS single=1 default=1 override=1 exact_tcp=3 exact_udp=3 wrong_key_blocked=1 invalid="+bad.size()+" persisted=1\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove REALITY route fixture");}
                }
            });
            check("Sing-box route-free REALITY catalog exact fixed and manual choices through TUN",()->{
                JSONObject tls=new JSONObject().put("enabled",true).put("server_name","fixture.test")
                    .put("utls",new JSONObject().put("enabled",true).put("fingerprint","chrome"))
                    .put("reality",new JSONObject().put("enabled",true).put("public_key",key).put("short_id","0123456789abcdef"));
                JSONObject a=new JSONObject().put("type","vless").put("tag","Catalog A").put("server","10.0.2.2")
                    .put("server_port",19630).put("uuid",UUID).put("tls",tls);
                JSONObject b=new JSONObject(a.toString()).put("tag","Catalog B").put("server_port",19631);
                JSONObject fixedGroup=new JSONObject().put("type","selector").put("tag","Catalog fixed")
                    .put("remarks","AUTO fixed catalog").put("description","Original fixed note").put("outbounds",new JSONArray().put("Catalog A"));
                JSONObject multiGroup=new JSONObject().put("type","selector").put("tag","Catalog selector")
                    .put("remarks","AUTO catalog group").put("description","Original group note")
                    .put("outbounds",new JSONArray().put("Catalog A").put("Catalog B")).put("default","Catalog B");
                JSONObject fixed=new JSONObject().put("outbounds",new JSONArray().put(fixedGroup).put(a).put(b));
                JSONObject multi=new JSONObject().put("outbounds",new JSONArray().put(multiGroup).put(a).put(b));
                TestProfiles.Result fixedRows=TestProfiles.parse(fixed.toString()),multiRows=TestProfiles.parse(multi.toString());
                require(fixedRows.rows.size()==3&&fixedRows.skipped==0&&fixedRows.profiles.size()==3
                    &&"AUTO fixed catalog".equals(fixedRows.rows.get(0).name)&&"Original fixed note".equals(fixedRows.rows.get(0).providerDescription)
                    &&"Catalog A".equals(fixedRows.rows.get(1).name)&&"Catalog B".equals(fixedRows.rows.get(2).name),"Catalog fixed inventory");
                require(multiRows.rows.size()==3&&multiRows.skipped==0&&multiRows.profiles.size()==3
                    &&multiRows.rows.get(0).selector.names.equals(java.util.Arrays.asList("Catalog A","Catalog B"))
                    &&"AUTO catalog group".equals(multiRows.rows.get(0).name)&&"Original group note".equals(multiRows.rows.get(0).providerDescription)
                    &&"default".equals(multiRows.rows.get(0).choiceOrigin)&&multiRows.rows.get(0).memberIndex==1,"Catalog selector inventory");
                JSONObject pending=new JSONObject(multi.toString());pending.getJSONArray("outbounds").getJSONObject(0).remove("default");
                TestProfiles.Row pendingRow=TestProfiles.parse(pending.toString()).rows.get(0);
                require(pendingRow.selector!=null&&pendingRow.profile==null&&pendingRow.memberIndex==-1,"Catalog silently selected missing default");
                ArrayList<JSONObject> bad=new ArrayList<>();
                for(String ref:new String[]{"Catalog selector","Missing","Catalog A ","DIRECT","DNS","BLOCK"}){
                    JSONObject x=new JSONObject(multi.toString());x.getJSONArray("outbounds").getJSONObject(0)
                        .put("outbounds",new JSONArray().put(ref).put("Catalog B"));bad.add(x);
                }
                JSONObject dup=new JSONObject(multi.toString());dup.getJSONArray("outbounds").put(new JSONObject(a.toString()));bad.add(dup);
                JSONObject alias=new JSONObject(multi.toString());alias.getJSONArray("outbounds").put(new JSONObject(a.toString()).put("tag","Catalog A "));bad.add(alias);
                JSONObject duplicateGroup=new JSONObject(multi.toString());duplicateGroup.getJSONArray("outbounds").put(new JSONObject(multiGroup.toString()));bad.add(duplicateGroup);
                JSONObject generated=new JSONObject(multi.toString());generated.getJSONArray("outbounds").getJSONObject(1).remove("tag");generated.getJSONArray("outbounds").getJSONObject(1).put("remarks","Catalog A");bad.add(generated);
                JSONObject outside=new JSONObject(multi.toString());outside.getJSONArray("outbounds").getJSONObject(0).put("default","Outside");bad.add(outside);
                JSONObject extra=new JSONObject(multi.toString());extra.getJSONArray("outbounds").getJSONObject(0).put("interrupt_exist_connections",true);bad.add(extra);
                JSONObject untrusted=new JSONObject(multi.toString());untrusted.getJSONArray("outbounds").getJSONObject(1).getJSONObject("tls").put("insecure",true);bad.add(untrusted);
                JSONObject hybrid=new JSONObject(multi.toString()).put("dns",new JSONObject());bad.add(hybrid);
                for(JSONObject invalid:bad){
                    TestProfiles.Result unavailable=TestProfiles.parse(invalid.toString());
                    TestProfiles.Row row=unavailable.rows.get(0);
                    require(row.selector==null&&row.profile==null&&"AUTO catalog group".equals(row.name),"Unsupported catalog selector admitted");
                }
                int before=groups();
                try{
                    paste(fixed.toString());waitFor(()->groups()==before+1&&count()==3&&importReady(),"Catalog fixed import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Catalog fixed TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-catalog-fixed");singSelectorUdp("catalog-fixed");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove catalog fixed");
                    paste(multi.toString());waitFor(()->groups()==before+1&&count()==3&&importReady(),"Catalog selector import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Catalog default TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-catalog-default");singSelectorUdp("catalog-default");stopped();
                    runOnMainSync(()->{
                        android.widget.ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,0,0),"Catalog selector row action");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Catalog selector dialog missing");
                        require(dialog.getListView().performItemClick(null,0,0),"Catalog explicit override");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"Catalog explicit override saved");
                    TestProfiles.Row override=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0);
                    require("user".equals(override.choiceOrigin)&&override.memberIndex==0,"Catalog explicit persistence");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Catalog override TUN");
                    http("198.18.0.1","10.78.0.2","/sing-select-catalog-override");singSelectorUdp("catalog-override");stopped();
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove catalog selector");
                    JSONObject wrong=new JSONObject(multi.toString());
                    byte[] wrongKey=android.util.Base64.decode(key,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
                    wrongKey[0]^=1;
                    wrong.getJSONArray("outbounds").getJSONObject(2).getJSONObject("tls").getJSONObject("reality")
                        .put("public_key",android.util.Base64.encodeToString(wrongKey,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING));
                    paste(wrong.toString());waitFor(()->groups()==before+1&&count()==3&&importReady(),"Wrong catalog REALITY key import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Wrong catalog REALITY key TUN");
                    try(Socket socket=new Socket(java.net.Proxy.NO_PROXY)){
                        socket.connect(new InetSocketAddress("198.18.0.1",18080),4000);
                        require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Wrong catalog REALITY key outside TUN");
                        socket.setSoTimeout(4000);
                        socket.getOutputStream().write("GET /sing-select-catalog-denied HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();
                        require(socket.getInputStream().read()==-1,"Wrong catalog REALITY key delivered payload");
                    }catch(java.io.IOException denied){}
                    stopped();
                    report.append("SINGBOX_REALITY_CATALOG_PASS fixed=1 default=1 override=1 exact_tcp=3 exact_udp=3 wrong_key_blocked=1 invalid="+bad.size()+" persisted=1 rows=3\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove catalog fixture");}
                }
            });
            check("Bounded AUTO health retry only before HTTP on exact TUN",()->{
                int before=groups();
                paste(first().replace("#Test-TCP","#Health-retry"));
                try{
                    waitFor(()->groups()==before+1&&count()==1&&importReady(),"Health retry fixture import");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Health retry TUN");
                    ConnectivityManager cm=getTargetContext().getSystemService(ConnectivityManager.class);
                    Network vpn=TestVpnService.ownVpn(cm);
                    require(vpn!=null,"Missing exact retry route");
                    long session=TestVpnService.connectedAtElapsed;
                    javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                    AtomicReference<javax.net.ssl.HttpsURLConnection> current=new AtomicReference<>();
                    require(TestAuto.https204(vpn,new URL("https://198.18.0.1:19517/auto204"),trust,current),"Pre-request retry failed");
                    require(current.get()==null&&TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&vpn.equals(TestVpnService.ownVpn(cm)),"Retry changed route or leaked connection");
                    require(!TestProofHttps.retryableTlsTransport(new javax.net.ssl.SSLHandshakeException("fixture trust refusal")),"Handshake rejection eligible for retry");
                    javax.net.ssl.SSLHandshakeException wrapped=new javax.net.ssl.SSLHandshakeException("fixture trust refusal");wrapped.initCause(new java.net.SocketException("fixture reset"));
                    require(!TestProofHttps.retryableTlsTransport(wrapped),"Wrapped certificate failure eligible for retry");
                    require(TestProofHttps.retryableTlsTransport(new java.net.SocketException("fixture reset")),"Socket transport refusal not eligible");
                    // On the actual Android 14 TLS implementation, an abrupt
                    // reset after ClientHello surfaces as SSLHandshakeException.
                    // Ambiguous handshake failures remain denied, even with a
                    // nested transport exception; only unambiguous transport
                    // errors before the request can qualify for health retry.
                    boolean resetBlocked=false;
                    try{TestAuto.https204(vpn,new URL("https://198.18.0.1:19520/auto204"),trust,current);}
                    catch(IOException expected){resetBlocked="tls_handshake".equals(TestProofHttps.failureKind(expected))&&!(expected instanceof TestProofHttps.BeforeRequestTlsTransport);}
                    require(resetBlocked&&current.get()==null&&TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&vpn.equals(TestVpnService.ownVpn(cm)),"Ambiguous handshake reset not denied or route/connection changed");
                    require(!TestAuto.https204(vpn,new URL("https://198.18.0.1:19518/auto204"),trust,current),"Non-204 response treated as verified");
                    javax.net.ssl.SSLContext system=javax.net.ssl.SSLContext.getInstance("TLS");system.init(null,null,null);
                    boolean rejected=false;try{TestAuto.https204(vpn,new URL("https://198.18.0.1:19519/auto204"),system.getSocketFactory(),current);}catch(IOException expected){rejected=true;}
                    require(rejected&&current.get()==null&&vpn.equals(TestVpnService.ownVpn(cm)),"Untrusted health TLS accepted or route changed");
                    report.append("AUTO_TLS_RETRY_PASS exact_route=1 recovered=1 non204=1 untrusted_blocked=1 connection_closed=1 handshake_reset_blocked=1\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove health retry fixture");}
                }
            });
            check("Clash selector manual live refresh preserves exact member and retires changed endpoint",()->{
                int before=groups();
                javax.net.ssl.SSLSocketFactory previousTrust=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                try{
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
                    paste("https://10.0.2.2:18456/clash-choice");
                    waitFor(()->groups()==before+1&&count()==3&&importReady(),"Remote selector initial inventory");
                    TestSubscriptions.Group initial=TestSubscriptions.load(getTargetContext()).get(before);
                    require(initial.result.rows.get(0).selector!=null&&initial.result.rows.get(0).profile==null,"Remote group selected automatically");
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,0,0),"Remote group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Remote group dialog");
                        require(dialog.getListView().performItemClick(null,1,1),"Remote member B click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==0,"Remote selected group saved");
                    TestSubscriptions.Group chosen=TestSubscriptions.load(getTargetContext()).get(before);
                    require(chosen.result.rows.get(0).memberIndex==1&&!chosen.snapshotId.equals(initial.snapshotId),"Remote choice snapshot did not rotate");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Remote group real TUN");
                    long session=TestVpnService.connectedAtElapsed;
                    http("198.18.0.1","10.78.0.2","/clash-refresh-b1");
                    for(int i=0;i<2;i++){
                        waitFor(()->{
                            AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));
                            return enabled.get();
                        },"Selector active refresh unavailable");
                        long revision=TestSubscriptions.currentRevision();
                        runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                        waitFor(()->TestSubscriptions.currentRevision()>revision,"Selector active refresh not saved");
                        waitFor(()->{
                            AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));
                            return enabled.get();
                        },"Selector active refresh UI not applied");
                        TestSubscriptions.Group updated=TestSubscriptions.load(getTargetContext()).get(before);
                        TestProfiles.Row row=updated.result.rows.get(0);
                        require(updated.result.rows.size()==3&&row.selector!=null&&"Remote choice".equals(row.name),"Remote group rows lost");
                        require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Selector refresh restarted live TUN");
                        require(row.selector.names.equals(java.util.Arrays.asList("Choice B","Choice A")),"Reordered provider members lost");
                        if(i==0){
                            require(row.memberIndex==0&&row.profile!=null&&row.profile.outbound.getJSONObject("settings").getInt("port")==19511,"Live refresh changed exact chosen member");
                            http("198.18.0.1","10.78.0.2","/clash-refresh-b2");
                        }else require(row.memberIndex==-1&&row.profile==null,"Changed remote member silently selected");
                    }
                    stopped();
                    runOnMainSync(()->require(ui.selectedProfileIndex()==-1&&!ui.findViewById(TestActivity.CONNECT_ID).isEnabled(),"Changed selector silently made another server connectable"));
                    report.append("CLASH_SELECTOR_LIVE_REFRESH_PASS exact_reorder=1 changed_pending=1 session_stable=1 no_fallback=1\n");
                }finally{
                    stopped();javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(previousTrust);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove remote selector fixture");}
                }
            });
            check("Mihomo nested URI/Base64 catalog, provider identity and safe refresh over real TUN",()->{
                String root="proxy-groups:\n  - {name: AUTO fixture, type: fallback, use: [a, b]}\n"
                    +"proxy-providers:\n  a: {type: http, url: /a}\n  b: {type: http, url: /b}\n";
                TestProfiles.NestedClashPlan plan=TestProfiles.nestedClashPlan(root);
                require(plan!=null&&new ArrayList<>(plan.sources.keySet()).equals(java.util.Arrays.asList("a","b")),"Nested declaration order");
                StringBuilder large=new StringBuilder();
                for(int i=1;i<=500;i++){
                    if(i>1)large.append('\n');
                    large.append(vless(18443,"type=tcp&security=none","Helsinki%20VPN%20"+i));
                }
                TestProfiles.Result first=TestProfiles.nestedClashLeaf(large.toString());
                String encoded=android.util.Base64.encodeToString(vless(18443,"type=ws&security=none&path=%2Fa","Nested%20WS").getBytes(StandardCharsets.UTF_8),android.util.Base64.NO_WRAP);
                TestProfiles.Result second=TestProfiles.nestedClashLeaf(encoded);
                java.util.LinkedHashMap<String,TestProfiles.Result> leaves=new java.util.LinkedHashMap<>();leaves.put("a",first);leaves.put("b",second);
                TestProfiles.Result combined=plan.resolve(leaves);
                require(combined.rows.size()==502&&combined.profiles.size()==501&&"AUTO fixture".equals(combined.rows.get(0).name)
                    &&"Helsinki VPN 1".equals(combined.rows.get(1).name)&&"Helsinki VPN 500".equals(combined.rows.get(500).name)
                    &&"Nested WS".equals(combined.rows.get(501).name)&&"ws".equals(combined.rows.get(501).profile.outbound.getJSONObject("streamSettings").getString("network")),
                    "Nested URI aliases, exact names or transport lost");
                require(!combined.losesLogicalRows(TestProfiles.parse(root)),"Complete provider migration incorrectly treated as missing group");
                int bad=0;
                for(String malformed:new String[]{large.toString()+"\nerror: 503",vless(18443,"type=tcp&security=none","One")+" "+vless(18443,"type=tcp&security=none","Two"),
                    "proxies: []\nproxy-providers: {hidden: {type: http, url: /x}}","incy://routing/invalid"}){
                    try{TestProfiles.nestedClashLeaf(malformed);}catch(Exception expected){bad++;}
                }
                require(bad==4,"Partial/mixed/second-level publication admitted");
                boolean missing=false;try{plan.resolve(java.util.Collections.singletonMap("a",first));}catch(Exception expected){missing=true;}
                require(missing,"Missing leaf admitted");
                boolean unknown=false;try{TestProfiles.nestedClashPlan(root.replace("use: [a, b]","use: [a, absent]"));}catch(Exception expected){unknown=true;}
                require(unknown,"Unresolved named provider admitted");
                int before=groups();
                javax.net.ssl.SSLSocketFactory previousTrust=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                java.util.List<String> expected=java.util.Arrays.asList("Nested root","Nested AUTO","Nested plain A","Nested plain B","Nested unsupported","Nested inline","Nested Base64");
                try{
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
                    // Validate every URL before opening a leaf, including a
                    // same-origin first provider followed by a foreign origin.
                    paste("https://10.0.2.2:18456/nested/unsafe?token=fixture");
                    waitFor(()->importReady(),"Nested unsafe root did not finish");
                    require(groups()==before,"Cross-origin provider published a partial group");
                    paste("https://10.0.2.2:18456/nested/start?token=fixture");
                    waitFor(()->groups()==before+1&&count()==7&&importReady(),"Nested provider import did not produce all rows");
                    TestSubscriptions.Group initial=TestSubscriptions.load(getTargetContext()).get(before);
                    require(initial.result.profiles.size()==5&&initial.result.rows.size()==7&&initial.provider.interval==25
                        &&initial.provider.total==1000000&&"Nested fixture".equals(initial.name),"Nested metadata or availability mismatch");
                    java.util.ArrayList<String> initialNames=new java.util.ArrayList<>();
                    for(TestProfiles.Row row:initial.result.rows)initialNames.add(row.name);
                    require(initialNames.equals(expected)&&"CLASH_GROUP".equals(initial.result.rows.get(1).reason)
                        &&"PROTOCOL".equals(initial.result.rows.get(4).reason),"Nested provider display order or unsupported row");
                    clickConnect(0);
                    waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Nested root actual TUN");
                    http("198.18.0.1","10.78.0.2");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested protected refresh unavailable");
                    long session=TestVpnService.connectedAtElapsed, revision=TestSubscriptions.currentRevision();
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->TestSubscriptions.currentRevision()>revision,"Nested protected refresh not committed");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested protected refresh UI not applied");
                    TestSubscriptions.Group updated=TestSubscriptions.load(getTargetContext()).get(before);
                    java.util.ArrayList<String> updatedNames=new java.util.ArrayList<>();
                    for(TestProfiles.Row row:updated.result.rows)updatedNames.add(row.name);
                    require(updatedNames.equals(expected)&&updated.provider.interval==25&&!updated.snapshotId.equals(initial.snapshotId),"Nested refresh changed catalog");
                    long retainedRevision=TestSubscriptions.currentRevision();
                    runOnMainSync(()->{
                        View button=ui.findViewById(TestActivity.UPDATE_ID);
                        require(button.isEnabled()&&button.performClick()&&!button.isEnabled(),"Nested failed refresh was not started");
                    });
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested failed refresh did not finish");
                    TestSubscriptions.Group retained=TestSubscriptions.load(getTargetContext()).get(before);
                    require(TestSubscriptions.currentRevision()==retainedRevision&&retained.snapshotId.equals(updated.snapshotId)&&retained.provider.received==updated.provider.received
                        &&retained.result.rows.size()==7&&TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Failed nested response replaced old catalog or restarted VPN");
                    http("198.18.0.1","10.78.0.2");
                    report.append("XRAY_NESTED_PROVIDER_PASS rows=7 profiles=5 synthetic=500 ordered=1 retained=1 real_tun=1 foreign_blocked=1\n");
                }finally{
                    stopped();javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(previousTrust);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove nested provider fixture");}
                }
            });
            check("Mihomo nested explicit select exact runtime and reload",()->{
                String root="proxy-groups:\n  - {name: Manual remote, type: select, use: [a, b]}\n"
                    +"proxy-providers:\n  a: {type: http, url: /a}\n  b: {type: http, url: /b}\n";
                String a=vless(19521,"type=tcp&security=none","Nested%20Peer%20A");
                String b=vless(19522,"type=tcp&security=none","Nested%20Peer%20B");
                java.util.LinkedHashMap<String,TestProfiles.Result> leaves=new java.util.LinkedHashMap<>();
                leaves.put("a",TestProfiles.nestedClashLeaf(a));
                leaves.put("b",TestProfiles.nestedClashLeaf(android.util.Base64.encodeToString(b.getBytes(StandardCharsets.UTF_8),android.util.Base64.NO_WRAP)));
                TestProfiles.Result result=TestProfiles.nestedClashPlan(root).resolve(leaves);
                require(result.rows.size()==3&&result.rows.get(0).profile==null&&result.rows.get(0).selector!=null
                    &&result.rows.get(0).selector.names.equals(java.util.Arrays.asList("Nested Peer A","Nested Peer B")),"Nested explicit choice/order");
                TestProfiles.Result chosen=result.withChoice(0,1);
                TestProfiles.Result reordered=TestProfiles.nestedClashPlan(root.replace("use: [a, b]","use: [b, a]")).resolve(leaves).preserveChoices(chosen);
                require(reordered.rows.get(0).memberIndex==0,"Exact nested choice did not survive reordering");
                leaves.put("b",TestProfiles.nestedClashLeaf(b.replace(":19522",":19523")));
                require(TestProfiles.nestedClashPlan(root).resolve(leaves).preserveChoices(chosen).rows.get(0).profile==null,"Changed nested choice retained");
                int blocked=0;
                for(String policy:new String[]{root+"rules: ['MATCH,Manual remote']\n",root.replace("url: /a","url: /a, health-check: {enable: true}"),
                    root.replace("use: [a, b]","use: [a, a]"),root.replace("type: select","type: fallback")}){
                    TestProfiles.Row row=TestProfiles.nestedClashPlan(policy).resolve(leaves).rows.get(0);
                    require(row.selector==null&&row.profile==null,"Translated unsupported nested policy");blocked++;
                }
                leaves.put("b",TestProfiles.nestedClashLeaf(a));
                require(TestProfiles.nestedClashPlan(root).resolve(leaves).rows.get(0).selector==null,"Duplicate nested name admitted");blocked++;
                leaves.put("b",TestProfiles.nestedClashLeaf(b+"\ntuic://fixture@10.0.2.2:19522#Unsupported"));
                require(TestProfiles.nestedClashPlan(root).resolve(leaves).rows.get(0).selector==null,"Missing nested member silently dropped");blocked++;
                int before=groups();
                javax.net.ssl.SSLSocketFactory previousTrust=javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory();
                try{
                    javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(fixtureTls());
                    paste("https://10.0.2.2:18456/nested-select/root?token=fixture");
                    waitFor(()->groups()==before+1&&count()==7&&importReady(),"Nested explicit root inventory");
                    TestSubscriptions.Group initial=TestSubscriptions.load(getTargetContext()).get(before);
                    require(initial.result.rows.get(0).profile!=null&&initial.result.rows.get(1).selector!=null&&initial.result.rows.get(1).profile==null
                        &&initial.result.rows.get(2).profile==null&&initial.result.rows.get(3).profile!=null,"Nested fixed/manual/dynamic/dead groups");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Nested fixed TUN");
                    http("198.18.0.1","10.78.0.2","/nested-select-fixed");stopped();
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,1,1),"Nested remote group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Nested remote group dialog");
                        require(!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Unchosen nested selection enabled");
                        require(dialog.getListView().performItemClick(null,1,1),"Nested remote member click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==1,"Nested explicit choice persisted");
                    TestSubscriptions.Group saved=TestSubscriptions.load(getTargetContext()).get(before);
                    require(saved.result.rows.get(1).memberIndex==1&&saved.result.rows.get(1).profile.outbound.getJSONObject("settings").getInt("port")==19522,"Nested selected wrong member");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Nested chosen TUN");
                    http("198.18.0.1","10.78.0.2","/nested-select-b");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested select refresh unavailable");
                    long session=TestVpnService.connectedAtElapsed,revision=TestSubscriptions.currentRevision();
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->TestSubscriptions.currentRevision()>revision,"Nested select refresh not committed");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested select refresh UI not applied");
                    TestSubscriptions.Group refreshed=TestSubscriptions.load(getTargetContext()).get(before);
                    require(refreshed.result.rows.get(1).memberIndex==0&&refreshed.result.rows.get(1).profile.outbound.getJSONObject("settings").getInt("port")==19522
                        &&TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Nested reorder changed selected member or session");
                    http("198.18.0.1","10.78.0.2","/nested-select-b-refresh");
                    long shrinkRevision=TestSubscriptions.currentRevision();
                    runOnMainSync(()->ui.findViewById(TestActivity.UPDATE_ID).performClick());
                    waitFor(()->TestSubscriptions.currentRevision()>shrinkRevision,"Nested shrink refresh not committed");
                    waitFor(()->{AtomicBoolean enabled=new AtomicBoolean();runOnMainSync(()->enabled.set(ui.findViewById(TestActivity.UPDATE_ID).isEnabled()));return enabled.get();},"Nested shrink refresh UI not applied");
                    TestProfiles.Row shrunk=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(1);
                    require(shrunk.profile==null&&shrunk.memberIndex==-1&&shrunk.selector!=null
                        &&shrunk.selector.names.equals(java.util.Collections.singletonList("Nested Peer A"))
                        &&TestVpnService.active&&session==TestVpnService.connectedAtElapsed,"Nested shrink replaced choice or active session");
                    http("198.18.0.1","10.78.0.2","/nested-select-b-shrink-active");stopped();
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,1,1),"Shrunk nested group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Shrunk nested group dialog");
                        require(!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Shrunk selection enabled without user choice");
                        require(dialog.getListView().performItemClick(null,0,0),"Shrunk nested member click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==1,"Shrunk explicit selection not persisted");
                    TestProfiles.Row explicit=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(1);
                    require(explicit.memberIndex==0&&explicit.profile!=null&&explicit.profile.outbound.getJSONObject("settings").getInt("port")==19521,"Shrunk explicit choice incorrect");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Shrunk explicit TUN");
                    http("198.18.0.1","10.78.0.2","/nested-select-shrink-selected-a");stopped();
                    clickConnect(3);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Nested dead TUN");
                    try(Socket socket=new Socket(java.net.Proxy.NO_PROXY)){
                        socket.connect(new InetSocketAddress("198.18.0.1",18080),4000);
                        require(InetAddress.getByName("10.78.0.2").equals(socket.getLocalAddress()),"Nested dead outside TUN");
                        socket.setSoTimeout(4000);
                        socket.getOutputStream().write("GET /nested-select-dead HTTP/1.0\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();require(socket.getInputStream().read()==-1,"Nested dead fell back");
                    }catch(java.io.IOException denied){}
                    stopped();
                    report.append("XRAY_NESTED_SELECT_PASS fixed=1 manual=1 reorder=1 changed_pending=1 blocked=6 dead_blocked=1 exact_tun=5 shrink_pending=1 explicit_single=1 session_stable=1\n");
                }finally{
                    stopped();javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(previousTrust);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove nested explicit fixture");}
                }
            });
            check("Mihomo inline provider explicit selection local paste and actual TUN",()->{
                String groupsYaml="proxy-groups:\n  - {name: Inline Fixed, type: select, use: [a]}\n"
                    +"  - {name: Inline Manual, type: select, use: [b, a]}\n"
                    +"  - {name: Inline Dynamic, type: fallback, use: [a, b]}\n"
                    +"  - {name: Inline Dead, type: select, use: [dead]}\n";
                String yaml=groupsYaml+"proxy-providers:\n"
                    +"  a: {type: inline, payload: [{name: Inline A, type: vless, server: 10.0.2.2, port: 19521, uuid: "+UUID+"}]}\n"
                    +"  b: {type: inline, payload: [{name: Inline B, type: vless, server: 10.0.2.2, port: 19522, uuid: "+UUID+"}]}\n"
                    +"  dead: {type: inline, payload: [{name: Inline Dead Peer, type: vless, server: 10.0.2.2, port: 19523, uuid: "+UUID+"}]}\n";
                JSONObject json=new JSONObject();JSONArray groups=new JSONArray();JSONObject providers=new JSONObject();
                String[] groupNames={"Inline Fixed","Inline Manual","Inline Dynamic","Inline Dead"};
                String[][] uses={{"a"},{"b","a"},{"a","b"},{"dead"}};
                for(int i=0;i<groupNames.length;i++){
                    JSONArray refs=new JSONArray();for(String ref:uses[i])refs.put(ref);
                    groups.put(new JSONObject().put("name",groupNames[i]).put("type",i==2?"fallback":"select").put("use",refs));
                }
                for(int i=0;i<3;i++){
                    String[] keys={"a","b","dead"},inlinePeerNames={"Inline A","Inline B","Inline Dead Peer"};
                    JSONObject member=new JSONObject().put("name",inlinePeerNames[i]).put("type","vless").put("server","10.0.2.2").put("port",19521+i).put("uuid",UUID);
                    providers.put(keys[i],new JSONObject().put("type","inline").put("payload",new JSONArray().put(member)));
                }
                json.put("proxy-groups",groups).put("proxy-providers",providers);
                for(String representation:new String[]{yaml,b64(yaml),json.toString(),b64(json.toString())}){
                    TestProfiles.Result rows=TestProfiles.parse(representation);
                    require(rows.rows.size()==7&&rows.rows.get(0).profile!=null&&rows.rows.get(1).selector!=null
                        &&rows.rows.get(1).selector.names.equals(java.util.Arrays.asList("Inline B","Inline A"))
                        &&rows.rows.get(2).profile==null&&rows.rows.get(3).profile!=null,"Inline exact inventory");
                    require(rows.withChoice(1,0).rows.get(1).profile.outbound.getJSONObject("settings").getInt("port")==19522,"Inline wrong choice");
                }
                int blocked=0;
                for(String policy:new String[]{yaml+"rules: ['MATCH,Inline Manual']\n",
                    yaml.replace("type: inline, payload: [{name: Inline B","type: inline, health-check: {enable: true}, payload: [{name: Inline B"),
                    yaml.replace("name: Inline B, type: vless","name: Inline A, type: vless"),
                    yaml.replace("name: Inline B, type: vless","name: Inline B, type: tuic"),
                    yaml.replace("use: [b, a]","use: [b, b]"),
                    yaml.replace("use: [b, a]","use: [foreign, a]")}){
                    TestProfiles.Row row=TestProfiles.parse(policy).rows.get(1);
                    require(row.selector==null&&row.profile==null,"Inline policy incorrectly translated");blocked++;
                }
                String allYaml=yaml.replace("use: [b, a]","include-all-providers: true")
                    .replaceAll("(?m)^(  a: .+)\\n(  b: .+)\\n","$2\n$1\n");
                TestProfiles.Result allRows=TestProfiles.parse(allYaml);
                require(allRows.rows.get(1).selector.names.equals(java.util.Arrays.asList("Inline A","Inline B","Inline Dead Peer")),"All inline provider name sorting");
                for(String policy:new String[]{"include-all-providers: false","include-all-providers: 'true'","include-all-providers: true, filter: Inline","include-all-providers: true, exclude-filter: Dead"}){
                    TestProfiles.Row row=TestProfiles.parse(allYaml.replace("include-all-providers: true",policy)).rows.get(1);
                    require(row.selector==null&&row.profile==null,"All inline provider unproven policy");
                }
                String explicitRoot=allYaml.replace("include-all-providers: true","include-all-providers: true, use: [b], proxies: [Inline Root]")
                    +"proxies:\n  - {name: Inline Root, type: vless, server: 10.0.2.2, port: 19521, uuid: "+UUID+"}\n";
                TestProfiles.Result overridden=TestProfiles.parse(explicitRoot);
                require(overridden.rows.get(1).selector.names.equals(java.util.Arrays.asList("Inline Root","Inline A","Inline B","Inline Dead Peer")),"All provider use override or explicit root order");
                TestProfiles.Result explicitDisabled=TestProfiles.parse(allYaml.replace("include-all-providers: true","include-all-providers: false, use: [b, a]"));
                require(explicitDisabled.rows.get(1).selector.names.equals(java.util.Arrays.asList("Inline B","Inline A")),"Explicit false changed use semantics");
                String remoteAll="proxy-groups:\n  - {name: All remote, type: select, include-all-providers: true, use: [z]}\nproxy-providers:\n  z: {type: http, url: /z}\n  a: {type: http, url: /a}\n";
                java.util.LinkedHashMap<String,TestProfiles.Result> remoteLeaves=new java.util.LinkedHashMap<>();
                remoteLeaves.put("z",TestProfiles.nestedClashLeaf(vless(19521,"type=tcp&security=none","Remote%20Z")));
                remoteLeaves.put("a",TestProfiles.nestedClashLeaf(vless(19522,"type=tcp&security=none","Remote%20A")));
                TestProfiles.Result remoteRows=TestProfiles.nestedClashPlan(remoteAll).resolve(remoteLeaves);
                require(remoteRows.rows.get(0).selector.names.equals(java.util.Arrays.asList("Remote A","Remote Z")),"All remote provider name sorting");
                String defaultYaml=yaml.replace("use: [b, a]","use: [b, a], default-selected: Inline B");
                TestProfiles.Result defaultResult=TestProfiles.parse(defaultYaml);
                TestProfiles.Row publishedDefault=defaultResult.rows.get(1);
                require("default".equals(publishedDefault.choiceOrigin)&&publishedDefault.memberIndex==0&&publishedDefault.profile.outbound.getJSONObject("settings").getInt("port")==19522,"Exact provider default");
                TestProfiles.Result changedDefault=TestProfiles.parse(defaultYaml.replace("default-selected: Inline B","default-selected: Inline A"));
                require(changedDefault.preserveChoices(defaultResult).rows.get(1).memberIndex==1,"Prior provider default treated as explicit choice");
                TestProfiles.Result explicit=defaultResult.withChoice(1,0);
                TestProfiles.Row retained=changedDefault.preserveChoices(explicit).rows.get(1);
                require("user".equals(retained.choiceOrigin)&&retained.memberIndex==0,"Exact explicit same-member choice lost");
                TestProfiles.Result changedEndpoint=TestProfiles.parse(defaultYaml.replace("default-selected: Inline B","default-selected: Inline A").replace("port: 19522","port: 19524"));
                TestProfiles.Result pending=changedEndpoint.preserveChoices(explicit);
                require("pending".equals(pending.rows.get(1).choiceOrigin)&&pending.rows.get(1).profile==null&&changedEndpoint.preserveChoices(pending).rows.get(1).profile==null,"Stale explicit choice silently fell back");
                // Regression: a user-selected group must not become an unrelated fixed
                // profile when the provider removes all but one member.
                String shrunkA=defaultYaml.replace("use: [b, a], default-selected: Inline B","use: [a], default-selected: Inline A");
                String shrunkB=defaultYaml.replace("use: [b, a], default-selected: Inline B","use: [b], default-selected: Inline B");
                TestProfiles.Result soleA=TestProfiles.parse(shrunkA).preserveChoices(explicit);
                TestProfiles.Row soleARow=soleA.rows.get(1);
                require(soleARow.selector!=null&&soleARow.selector.names.equals(java.util.Collections.singletonList("Inline A"))
                    &&soleARow.memberIndex==-1&&soleARow.profile==null&&"pending".equals(soleARow.choiceOrigin),"Shrunk selector silently replaced explicit member");
                TestProfiles.Row soleB=TestProfiles.parse(shrunkB).preserveChoices(explicit).rows.get(1);
                require(soleB.selector!=null&&soleB.memberIndex==0&&"user".equals(soleB.choiceOrigin)
                    &&soleB.profile.outbound.getJSONObject("settings").getInt("port")==19522,"Shrunk selector lost exact explicit member");
                TestProfiles.Row explicitA=soleA.withChoice(1,0).rows.get(1);
                require("user".equals(explicitA.choiceOrigin)&&explicitA.profile.outbound.getJSONObject("settings").getInt("port")==19521,"Explicit single option not applied");
                TestProfiles.Row expandedAgain=changedDefault.preserveChoices(soleA).rows.get(1);
                require(expandedAgain.profile==null&&"pending".equals(expandedAgain.choiceOrigin),"Expansion silently applied provider default");
                TestProfiles.Result unavailable=TestProfiles.parse(defaultYaml.replace("use: [b, a], default-selected: Inline B","use: [foreign], default-selected: Inline A")).preserveChoices(soleA);
                require(unavailable.rows.get(1).profile==null&&changedDefault.preserveChoices(unavailable).rows.get(1).profile==null,"Unavailable interim lost pending choice");
                for(String invalidDefault:new String[]{"Missing","DIRECT","Inline Manual","true","''","[Inline B]"}){
                    TestProfiles.Row invalid=TestProfiles.parse(defaultYaml.replace("default-selected: Inline B","default-selected: "+invalidDefault)).rows.get(1);
                    require(invalid.selector==null&&invalid.profile==null,"Invalid default admitted");
                }
                TestProfiles.Result remoteDefault=TestProfiles.nestedClashPlan(remoteAll.replace("use: [z]","use: [z], default-selected: Remote A")).resolve(remoteLeaves);
                require("default".equals(remoteDefault.rows.get(0).choiceOrigin)&&remoteDefault.rows.get(0).memberIndex==0,"Remote default exact source");
                int before=groups();
                try{
                    paste(yaml);
                    waitFor(()->groups()==before+1&&count()==7&&importReady(),"Inline paste inventory");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Inline fixed TUN");
                    http("198.18.0.1","10.78.0.2","/nested-inline-fixed");stopped();
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,1,1),"Inline group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Inline group dialog");
                        require(!dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled(),"Unchosen inline selection enabled");
                        require(dialog.getListView().performItemClick(null,0,0),"Inline member click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==1,"Inline explicit choice persisted");
                    TestSubscriptions.Group saved=TestSubscriptions.load(getTargetContext()).get(before);
                    require(saved.result.rows.get(1).memberIndex==0&&saved.result.rows.get(1).profile.outbound.getJSONObject("settings").getInt("port")==19522,"Inline persisted wrong member");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Inline manual TUN");
                    http("198.18.0.1","10.78.0.2","/nested-inline-b");stopped();
                    runOnMainSync(()->ui.deleteAt(before));
                    waitFor(()->groups()==before&&importReady(),"Remove inline group before all-provider");
                    paste(allYaml.replace("include-all-providers: true","include-all-providers: true, use: [b]"));waitFor(()->groups()==before+1&&count()==7&&importReady(),"All-provider paste inventory");
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,1,1),"All-provider group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"All-provider group dialog");
                        require(dialog.getListView().performItemClick(null,1,1),"All-provider member click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==1,"All-provider explicit choice persisted");
                    saved=TestSubscriptions.load(getTargetContext()).get(before);
                    require(saved.result.rows.get(1).memberIndex==1&&saved.result.rows.get(1).profile.outbound.getJSONObject("settings").getInt("port")==19522,"All-provider persisted wrong member");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"All-provider TUN");
                    http("198.18.0.1","10.78.0.2","/nested-inline-all-b");stopped();
                    runOnMainSync(()->ui.deleteAt(before));
                    waitFor(()->groups()==before&&importReady(),"Remove all-provider group before default");
                    paste(defaultYaml);waitFor(()->groups()==before+1&&count()==7&&importReady(),"Provider default paste inventory");
                    saved=TestSubscriptions.load(getTargetContext()).get(before);
                    require("default".equals(saved.result.rows.get(1).choiceOrigin)&&saved.result.rows.get(1).memberIndex==0,"Default origin persistence");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Provider default TUN");
                    http("198.18.0.1","10.78.0.2","/nested-inline-default-b");stopped();
                    runOnMainSync(()->{
                        ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                        require(list.performItemClick(null,1,1),"Default group click");
                        AlertDialog dialog=ui.selectorForFixture();require(dialog!=null&&dialog.isShowing(),"Default group dialog");
                        require(dialog.getListView().performItemClick(null,1,1),"Override default member click");
                        dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady()&&ui.selectedProfileIndex()==1,"Explicit default override persisted");
                    saved=TestSubscriptions.load(getTargetContext()).get(before);
                    require("user".equals(saved.result.rows.get(1).choiceOrigin)&&saved.result.rows.get(1).memberIndex==1,"Explicit default override origin");
                    clickConnect(1);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Explicit default override TUN");
                    http("198.18.0.1","10.78.0.2","/nested-inline-default-user-a");stopped();
                    report.append("XRAY_INLINE_SELECT_PASS formats=4 blocked="+blocked+" fixed=1 manual=1 all_providers=1 default=1 override=1 exact_tun=5\n");
                }finally{
                    stopped();if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove inline fixture");}
                }
            });
            check("Authenticated simple proxies import and real TUN traffic",()->{
                int before=groups();
                String socks="socks5://fixture:test%3Asecret@10.0.2.2:18461#SOCKS";
                String http="http://fixture:test%3Asecret@10.0.2.2:18462#HTTP";
                String https="https://fixture:test%3Asecret@10.0.2.2:18463?sni=fixture.test&pinSHA256="+pin+"#HTTPS";
                String json=new JSONObject().put("protocol","socks").put("settings",
                    new JSONObject().put("servers",new JSONArray().put(new JSONObject().put("address","10.0.2.2").put("port",18461)
                        .put("users",new JSONArray().put(new JSONObject().put("user","fixture").put("pass","test:secret")))))).toString();
                String sing=new JSONObject().put("type","http").put("tag","SingHTTP").put("server","10.0.2.2")
                    .put("server_port",18462).put("username","fixture").put("password","test:secret").toString();
                String yaml="proxies:\n  - {name: ClashSOCKS, type: socks5, server: 10.0.2.2, port: 18461, username: fixture, password: 'test:secret', udp: true}";
                for(String raw:java.util.Arrays.asList(socks,http,https,json,sing,yaml)){
                    TestProfiles.Result parsed=TestProfiles.parse(raw);
                    require(parsed.profiles.size()==1&&parsed.skipped==0,"Simple proxy format");
                    TestProfiles.Profile p=parsed.profiles.get(0);
                    require("fixture".equals(p.outbound.getJSONObject("settings").optString("user"))&&
                        "test:secret".equals(p.outbound.getJSONObject("settings").optString("pass")),"Authentication roundtrip");
                    require(TestProfiles.parse(p.serialized().toString()).profiles.size()==1,"Canonical proxy reload");
                }
                require(https.equals(TestLocalFile.readText(new java.io.ByteArrayInputStream(https.getBytes(StandardCharsets.UTF_8)))),"Local HTTPS proxy file");
                require(http.equals(TestLocalFile.readText(new java.io.ByteArrayInputStream(http.getBytes(StandardCharsets.UTF_8)))),"Local HTTP proxy file");
                require(TestProfiles.parse("https://10.0.2.2:18463/path").profiles.isEmpty(),"Subscription URL misread as proxy");
                require(TestProfiles.parse(http.replace("#HTTP","?security=tls&allowInsecure=1#Unsafe")).profiles.isEmpty(),"Insecure proxy accepted");
                require(TestProfiles.parse(socks.replace("#SOCKS","?security=tls#Unsupported")).profiles.isEmpty(),"SOCKS TLS silently downgraded");
                require(TestProfiles.parse(http.replace("#HTTP","/path#Unsupported")).profiles.isEmpty(),"HTTP proxy path discarded");
                try{
                    // Explicit HTTPS proxy must be imported locally, not fetched as subscription.
                    paste(https);waitFor(()->groups()==before+1&&count()==1&&importReady(),"HTTPS proxy UI import failed");
                    require(lastImportRequests()==0&&TestSubscriptions.load(getTargetContext()).get(before).url.isEmpty(),"HTTPS proxy was fetched as a subscription");
                    connectAndCheck(0);
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove HTTPS proxy fixture");
                    paste(socks+"\n"+http);waitFor(()->groups()==before+1&&count()==2&&importReady(),"Simple proxy UI import failed");
                    connectAndCheck(0);connectAndCheck(1);
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove proxy fixture");
                    // Positive native source/flow witness through an authenticated HTTP CONNECT.
                    paste(http);waitFor(()->groups()==before+1&&count()==1&&importReady(),"HTTP proof fixture");
                    javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"HTTP proof VPN");
                    runOnMainSync(()->{
                        ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                        ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                    });
                    AtomicReference<String> result=new AtomicReference<>("");
                    waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected HTTP CONNECT HTTPS proof");
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove proof fixture");
                    paste(http.replace("test%3Asecret","wrong")+"\n"+https.replace(pin,"0000000000000000000000000000000000000000000000000000000000000000"));
                    waitFor(()->groups()==before+1&&count()==2&&importReady(),"Negative proxy fixtures");
                    for(int i=0;i<2;i++){
                        try{
                            clickConnect(i);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Invalid auth or pin manual TUN should start");
                            boolean blocked=false;
                            try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                            require(blocked,"Invalid auth or pin allowed data");
                            require(!TestVpnService.status.endsWith("HTTPS доступен"),"Invalid auth or pin falsely verified");
                        }finally{stopped();}
                    }

                }finally{
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove simple fixture");}
                }
            });
            check("TLS fragment preference exact scope, protected TUN and peer payload",()->{
                int before=groups();
                String tls="&security=tls&sni=fixture.test&pinSHA256="+pin;
                ArrayList<String> profiles=new ArrayList<>();
                for(int mode=0;mode<2;mode++){
                    int port=18464+mode*4;
                    profiles.add(vless(port,"type=tcp"+tls,"Fragment-VLESS-"+mode));
                    // Use the canonical Xray JSON for this VMess case; URI VMess
                    // does not supply the exact test certificate pin.
                    profiles.add(new JSONObject().put("remarks","Fragment-VMess-"+mode)
                        .put("outbounds",new JSONArray().put(new JSONObject().put("protocol","vmess")
                            .put("settings",new JSONObject().put("address","10.0.2.2").put("port",port+1).put("id",UUID).put("security","auto"))
                            .put("streamSettings",new JSONObject().put("network","tcp").put("security","tls")
                                .put("tlsSettings",new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",pin))))).toString());
                    profiles.add("trojan://fixture-password@10.0.2.2:"+(port+2)+"?type=tcp"+tls+"#Fragment-Trojan-"+mode);
                    profiles.add("https://fixture:test%3Asecret@10.0.2.2:"+(port+3)+"?sni=fixture.test&pinSHA256="+pin+"#Fragment-HTTPS-"+mode);
                }
                // Independent scope check on the canonical config: OFF identity,
                // ON exact additive delta, no mutation or altered certificate.
                for(String profile:profiles){
                    TestProfiles.Result parsed=TestProfiles.parse(profile);
                    require(parsed.profiles.size()==1,"Fragment test profile");
                    JSONObject canonical=new JSONObject().put("outbounds",new JSONArray().put(parsed.profiles.get(0).outbound));
                    String original=canonical.toString();
                    require(TestVpnService.withFragmentPreference(canonical,false)==canonical,"OFF modified config");
                    JSONObject next=TestVpnService.withFragmentPreference(canonical,true);
                    require(next!=canonical&&original.equals(canonical.toString()),"ON mutated canonical config");
                    JSONObject stream=next.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                    require(stream.has("finalmask"),"No native TLS fragment option");
                    stream.remove("finalmask");
                    require(original.equals(next.toString()),"Changed provider configuration");
                    for(String key:new String[]{"routing","observatory"}){
                        JSONObject incompatible=new JSONObject(original).put(key,new JSONObject());
                        require(TestVpnService.withFragmentPreference(incompatible,true)==incompatible,"Complex route changed");
                    }
                    JSONObject incompatible=new JSONObject(original);
                    incompatible.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("tlsSettings").put("fingerprint","unknown-fixture-fingerprint");
                    require(TestVpnService.withFragmentPreference(incompatible,true)==incompatible,"Unverified uTLS changed");
                }
                try{
                    for(int i=0;i<profiles.size();i++){
                        boolean enabled=i>=4;
                        setFragmentPreference(enabled);
                        paste(profiles.get(i));waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import fragment fixture");
                        TestSubscriptions.Group persisted=TestSubscriptions.load(getTargetContext()).get(before);
                        String stored=persisted.result.rows.get(0).profile.serialized().toString();
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Fragment TUN");
                        require(TestVpnService.fragmentActive()==enabled,"Runtime fragment status");
                        http("198.18.0.1","10.78.0.2");
                        javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                        runOnMainSync(()->{
                            ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                            ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                        });
                        AtomicReference<String> result=new AtomicReference<>("");
                        waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected fragment HEAD");
                        // Editing the preference on an active connection must not
                        // change the live core or session.
                        long session=TestVpnService.connectedAtElapsed;
                        setFragmentPreference(!enabled);
                        require(TestVpnService.active&&session==TestVpnService.connectedAtElapsed&&TestVpnService.fragmentActive()==enabled,"Preference affected current session");
                        http("198.18.0.1","10.78.0.2");
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        persisted=TestSubscriptions.load(getTargetContext()).get(before);
                        require(stored.equals(persisted.result.rows.get(0).profile.serialized().toString()),"Stored profile modified");
                        runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove fragment fixture");
                        report.append("FRAGMENT_CASE_PASS index=").append(i).append(" enabled=").append(enabled).append('\n');
                    }
                    // Targeted recurrence check for the rare HTTPS proxy TLS failure:
                    // fresh TUN sessions, distinct loopback peer per cycle, exact HEAD
                    // witness, no retry and no change to production verification.
                    for(int stress=0;stress<12;stress++){
                        final int stressPort=19420+stress;
                        final boolean stressEnabled=(stress%2)==1;
                        report.append("FRAGMENT_HTTPS_STRESS_BEGIN port=").append(stressPort)
                            .append(" enabled=").append(stressEnabled).append('\n');
                        setFragmentPreference(stressEnabled);
                        paste("https://fixture:test%3Asecret@10.0.2.2:"+stressPort+"?sni=fixture.test&pinSHA256="+pin+"#HTTPS-stress-"+stressPort);
                        waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import HTTPS stress "+stressPort);
                        clickConnect(0);
                        waitFor(()->TestVpnService.active&&!TestVpnService.busy,"HTTPS stress TUN "+stressPort);
                        require(TestVpnService.fragmentActive()==stressEnabled,"HTTPS stress runtime "+stressPort);
                        http("198.18.0.1","10.78.0.2");
                        final javax.net.ssl.SSLSocketFactory stressTrust=fixtureTls();
                        runOnMainSync(()->{
                            ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/fragment-https-stress-"+stressPort),stressTrust,"HEAD");
                            ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                        });
                        AtomicReference<String> stressResult=new AtomicReference<>("");
                        waitFor(()->{runOnMainSync(()->stressResult.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return stressResult.get().startsWith("HTTPS доступен через VPN:");},"Protected HTTPS stress HEAD "+stressPort);
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        runOnMainSync(()->ui.deleteAt(before));
                        waitFor(()->groups()==before&&importReady(),"Remove HTTPS stress "+stressPort);
                        report.append("FRAGMENT_HTTPS_STRESS_PASS port=").append(stressPort)
                            .append(" enabled=").append(stressEnabled).append('\n');
                    }
                    setFragmentPreference(true);
                    paste("https://fixture:test%3Asecret@10.0.2.2:18472?sni=fixture.test&pinSHA256="+
                        "0000000000000000000000000000000000000000000000000000000000000000#Wrong-pin");
                    waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import negative fragment fixture");
                    clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Negative manual TUN");
                    require(TestVpnService.fragmentActive(),"Negative fragment runtime not applied");
                    boolean blocked=false;try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                    require(blocked&&!TestVpnService.status.endsWith("HTTPS доступен"),"Fragment bypassed bad certificate");
                }finally{
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    setFragmentPreference(false);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove negative fragment fixture");}
                }
            });
            check("TLS fragment VLESS Chrome and transport matrix with pinned peer",()->{
                int before=groups();
                String tls="&security=tls&sni=fixture.test&pinSHA256=";
                String badPin="0000000000000000000000000000000000000000000000000000000000000000";
                String[] variants={
                    "type=tcp&fp=chrome",
                    "type=ws&path=%2Ffixture",
                    "type=ws&path=%2Ffixture&fp=chrome",
                    "type=grpc&serviceName=fixture&alpn=h2",
                    "type=grpc&serviceName=fixture&alpn=h2&fp=chrome",
                    "type=httpupgrade&host=fixture.test&path=%2Ffixture",
                    "type=httpupgrade&host=fixture.test&path=%2Ffixture&fp=chrome"
                };
                try{
                    // Ports unique by case and mode. Mode 0=OFF, 1=ON, 2=ON
                    // with a wrong pin. The peer records all ClientHellos.
                    for(int mode=0;mode<3;mode++)for(int i=0;i<variants.length;i++){
                        boolean enabled=mode!=0,negative=mode==2;
                        int port=18500+mode*variants.length+i;
                        String profile=vless(port,variants[i]+tls+(negative?badPin:pin),"Fragment-Transport-"+port);
                        TestProfiles.Result parsed=TestProfiles.parse(profile);
                        require(parsed.profiles.size()==1,"Transport fragment import "+port);
                        JSONObject canonical=new JSONObject().put("outbounds",new JSONArray().put(parsed.profiles.get(0).outbound));
                        String original=canonical.toString();
                        require(TestVpnService.withFragmentPreference(canonical,false)==canonical,"OFF changed transport "+port);
                        JSONObject altered=TestVpnService.withFragmentPreference(canonical,true);
                        require(altered!=canonical&&original.equals(canonical.toString()),"ON changed canonical "+port);
                        JSONObject stream=altered.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                        require(stream.has("finalmask"),"Missing native fragment "+port);
                        stream.remove("finalmask");
                        require(original.equals(altered.toString()),"Changed provider transport "+port);
                        JSONObject unknown=new JSONObject(original);
                        unknown.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").put("finalmask",new JSONObject());
                        require(TestVpnService.withFragmentPreference(unknown,true)==unknown,"Existing mask overridden "+port);
                        setFragmentPreference(enabled);
                        paste(profile);waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import transport fragment "+port);
                        String stored=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString();
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Transport fragment TUN "+port);
                        require(TestVpnService.fragmentActive()==enabled,"Runtime transport fragmentation "+port);
                        if(negative){
                            boolean blocked=false;
                            try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                            require(blocked&&!TestVpnService.status.endsWith("HTTPS доступен"),"Transport pin bypass "+port);
                        }else{
                            http("198.18.0.1","10.78.0.2");
                            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                            runOnMainSync(()->{
                                ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                                ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                            });
                            AtomicReference<String> result=new AtomicReference<>("");
                            waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected transport HEAD "+port);
                        }
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        require(stored.equals(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString()),"Stored transport modified "+port);
                        runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment "+port);
                        report.append("FRAGMENT_TRANSPORT_PASS port=").append(port).append(" mode=").append(mode).append('\n');
                    }
                }finally{
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    setFragmentPreference(false);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment");}
                }
            });
            check("TLS fragment VMess and Trojan Chrome and transport matrix with pinned peer",()->{
                int before=groups();
                String tls="&security=tls&sni=fixture.test&pinSHA256=";
                String badPin="0000000000000000000000000000000000000000000000000000000000000000";
                String[] variants={
                    "type=tcp&fp=chrome",
                    "type=ws&path=%2Ffixture",
                    "type=ws&path=%2Ffixture&fp=chrome",
                    "type=grpc&serviceName=fixture&alpn=h2",
                    "type=grpc&serviceName=fixture&alpn=h2&fp=chrome",
                    "type=httpupgrade&host=fixture.test&path=%2Ffixture",
                    "type=httpupgrade&host=fixture.test&path=%2Ffixture&fp=chrome"
                };
                try{
                    // Ports unique by case and mode. Mode 0=OFF, 1=ON, 2=ON
                    // with a wrong pin. The peer records all ClientHellos.
                    for(int mode=0;mode<3;mode++)for(int pi=0;pi<2;pi++)for(int i=0;i<variants.length;i++){
                        boolean enabled=mode!=0,negative=mode==2;
                        int port=18800+mode*14+pi*variants.length+i;
                        String protocol=pi==0?"vmess":"trojan";
                        String network=i==0?"tcp":i<=2?"ws":i<=4?"grpc":"httpupgrade";
                        JSONObject tlsConfig=new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",negative?badPin:pin);
                        if(variants[i].contains("fp=chrome"))tlsConfig.put("fingerprint","chrome");
                        JSONObject streamConfig=new JSONObject().put("network",network).put("security","tls").put("tlsSettings",tlsConfig);
                        if("ws".equals(network)||"httpupgrade".equals(network))
                            streamConfig.put(network+"Settings",new JSONObject().put("host","fixture.test").put("path","/fixture"));
                        if("grpc".equals(network)){
                            streamConfig.put("grpcSettings",new JSONObject().put("serviceName","fixture").put("multiMode",false));
                            tlsConfig.put("alpn",new JSONArray().put("h2"));
                        }
                        JSONObject credentials=new JSONObject().put("address","10.0.2.2").put("port",port);
                        if(pi==0)credentials.put("id",UUID).put("security","auto");else credentials.put("password","fixture-password");
                        String profile=new JSONObject().put("remarks","Fragment-Transport-"+port)
                            .put("outbounds",new JSONArray().put(new JSONObject().put("protocol",protocol).put("settings",credentials).put("streamSettings",streamConfig))).toString();
                        TestProfiles.Result parsed=TestProfiles.parse(profile);
                        require(parsed.profiles.size()==1,"Transport fragment import "+port);
                        JSONObject canonical=new JSONObject().put("outbounds",new JSONArray().put(parsed.profiles.get(0).outbound));
                        String original=canonical.toString();
                        require(TestVpnService.withFragmentPreference(canonical,false)==canonical,"OFF changed transport "+port);
                        JSONObject altered=TestVpnService.withFragmentPreference(canonical,true);
                        require(altered!=canonical&&original.equals(canonical.toString()),"ON changed canonical "+port);
                        JSONObject stream=altered.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                        require(stream.has("finalmask"),"Missing native fragment "+port);
                        stream.remove("finalmask");
                        require(original.equals(altered.toString()),"Changed provider transport "+port);
                        JSONObject unknown=new JSONObject(original);
                        unknown.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").put("finalmask",new JSONObject());
                        require(TestVpnService.withFragmentPreference(unknown,true)==unknown,"Existing mask overridden "+port);
                        setFragmentPreference(enabled);
                        paste(profile);waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import transport fragment "+port);
                        String stored=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString();
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Transport fragment TUN "+port);
                        require(TestVpnService.fragmentActive()==enabled,"Runtime transport fragmentation "+port);
                        if(negative){
                            boolean blocked=false;
                            try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                            require(blocked&&!TestVpnService.status.endsWith("HTTPS доступен"),"Transport pin bypass "+port);
                        }else{
                            http("198.18.0.1","10.78.0.2");
                            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                            runOnMainSync(()->{
                                ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                                ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                            });
                            AtomicReference<String> result=new AtomicReference<>("");
                            waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected transport HEAD "+port);
                        }
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        require(stored.equals(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString()),"Stored transport modified "+port);
                        runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment "+port);
                        report.append("FRAGMENT_TRANSPORT_PASS port=").append(port).append(" mode=").append(mode).append('\n');
                    }
                }finally{
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    setFragmentPreference(false);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment");}
                }
            });
            check("TLS fragment VLESS explicit XHTTP mode and ALPN matrix with pinned peer",()->{
                int before=groups();
                String badPin="0000000000000000000000000000000000000000000000000000000000000000";
                String[] xModes={"stream-one","stream-up","packet-up"};
                String[] alpns={"h2","http/1.1"};
                try{
                    // Ports unique by case and mode. Mode 0=OFF, 1=ON, 2=ON
                    // with a wrong pin. The peer records all ClientHellos.
                    for(int mode=0;mode<3;mode++)for(int xi=0;xi<3;xi++)for(int ai=0;ai<2;ai++)for(int fp=0;fp<2;fp++){
                        boolean enabled=mode!=0,negative=mode==2;
                        int port=19000+mode*12+xi*4+ai*2+fp;
                        String protocol="vless";
                        JSONObject tlsConfig=new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",negative?badPin:pin)
                            .put("alpn",new JSONArray().put(alpns[ai]));
                        if(fp==1)tlsConfig.put("fingerprint","chrome");
                        JSONObject streamConfig=new JSONObject().put("network","xhttp").put("security","tls").put("tlsSettings",tlsConfig)
                            .put("xhttpSettings",new JSONObject().put("host","fixture.test").put("path","/fixture").put("mode",xModes[xi]));
                        JSONObject credentials=new JSONObject().put("address","10.0.2.2").put("port",port).put("id",UUID).put("encryption","none");
                        String profile=new JSONObject().put("remarks","Fragment-XHTTP-"+port)
                            .put("outbounds",new JSONArray().put(new JSONObject().put("protocol",protocol).put("settings",credentials).put("streamSettings",streamConfig))).toString();
                        TestProfiles.Result parsed=TestProfiles.parse(profile);
                        require(parsed.profiles.size()==1,"Transport fragment import "+port);
                        JSONObject canonical=new JSONObject().put("outbounds",new JSONArray().put(parsed.profiles.get(0).outbound));
                        String original=canonical.toString();
                        require(TestVpnService.withFragmentPreference(canonical,false)==canonical,"OFF changed transport "+port);
                        JSONObject altered=TestVpnService.withFragmentPreference(canonical,true);
                        require(altered!=canonical&&original.equals(canonical.toString()),"ON changed canonical "+port);
                        JSONObject stream=altered.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                        require(stream.has("finalmask"),"Missing native fragment "+port);
                        stream.remove("finalmask");
                        require(original.equals(altered.toString()),"Changed provider transport "+port);
                        JSONObject unknown=new JSONObject(original);
                        unknown.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").put("finalmask",new JSONObject());
                        require(TestVpnService.withFragmentPreference(unknown,true)==unknown,"Existing mask overridden "+port);
                        if(mode==0){
                            for(String excluded:new String[]{"auto","extra","h3","implicit-alpn"}){
                                JSONObject untested=new JSONObject(original);
                                JSONObject us=untested.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                                if("auto".equals(excluded))us.getJSONObject("xhttpSettings").put("mode","auto");
                                if("extra".equals(excluded))us.getJSONObject("xhttpSettings").put("extra",new JSONObject());
                                if("h3".equals(excluded))us.getJSONObject("tlsSettings").put("alpn",new JSONArray().put("h3"));
                                if("implicit-alpn".equals(excluded))us.getJSONObject("tlsSettings").remove("alpn");
                                require(TestVpnService.withFragmentPreference(untested,true)==untested,"Untested XHTTP applied "+excluded);
                            }
                        }
                        setFragmentPreference(enabled);
                        paste(profile);waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import transport fragment "+port);
                        String stored=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString();
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Transport fragment TUN "+port);
                        require(TestVpnService.fragmentActive()==enabled,"Runtime transport fragmentation "+port);
                        if(negative){
                            boolean blocked=false;
                            try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                            require(blocked&&!TestVpnService.status.endsWith("HTTPS доступен"),"Transport pin bypass "+port);
                        }else{
                            http("198.18.0.1","10.78.0.2");
                            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                            runOnMainSync(()->{
                                ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                                ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                            });
                            AtomicReference<String> result=new AtomicReference<>("");
                            waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected transport HEAD "+port);
                        }
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        require(stored.equals(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString()),"Stored transport modified "+port);
                        runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment "+port);
                        report.append("FRAGMENT_TRANSPORT_PASS port=").append(port).append(" mode=").append(mode).append('\n');
                    }
                }finally{
                    stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                    setFragmentPreference(false);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove transport fragment");}
                }
            });
            check("TLS fragment VLESS Vision and REALITY matrix with exact inner TLS payload",()->{
                int before=groups();
                String badPin="0000000000000000000000000000000000000000000000000000000000000000";
                String badKey="hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
                try{
                    for(int mode=0;mode<3;mode++)for(int variant=0;variant<4;variant++){
                        boolean enabled=mode!=0,negative=mode==2,reality=variant>=2,vision=variant!=2;
                        int port=19200+mode*4+variant;
                        JSONObject streamConfig=new JSONObject().put("network","tcp").put("security",reality?"reality":"tls");
                        if(reality)streamConfig.put("realitySettings",new JSONObject().put("serverName","fixture.test").put("fingerprint","chrome")
                            .put("password",negative?badKey:key).put("shortId","0123456789abcdef"));
                        else{
                            JSONObject tlsConfig=new JSONObject().put("serverName","fixture.test").put("pinnedPeerCertSha256",negative?badPin:pin);
                            if(variant==1)tlsConfig.put("fingerprint","chrome");
                            streamConfig.put("tlsSettings",tlsConfig);
                        }
                        JSONObject credentials=new JSONObject().put("address","10.0.2.2").put("port",port).put("id",UUID).put("encryption","none");
                        if(vision)credentials.put("flow","xtls-rprx-vision");
                        String profile=new JSONObject().put("remarks","Fragment-Vision-"+port).put("outbounds",new JSONArray().put(new JSONObject()
                            .put("protocol","vless").put("settings",credentials).put("streamSettings",streamConfig))).toString();
                        TestProfiles.Result parsed=TestProfiles.parse(profile);
                        require(parsed.profiles.size()==1,"Vision fragment import "+port);
                        JSONObject canonical=new JSONObject().put("outbounds",new JSONArray().put(parsed.profiles.get(0).outbound));
                        String original=canonical.toString();
                        require(TestVpnService.withFragmentPreference(canonical,false)==canonical,"OFF changed Vision "+port);
                        JSONObject altered=TestVpnService.withFragmentPreference(canonical,true);
                        require(altered!=canonical&&original.equals(canonical.toString()),"ON changed canonical "+port);
                        JSONObject stream=altered.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
                        require(stream.has("finalmask"),"Missing native fragment "+port);stream.remove("finalmask");
                        require(original.equals(altered.toString()),"Changed provider settings "+port);
                        if(mode==0){
                            for(String excluded:new String[]{"mask","flow","custom-security","network"}){
                                JSONObject untested=new JSONObject(original);JSONObject uo=untested.getJSONArray("outbounds").getJSONObject(0),us=uo.getJSONObject("streamSettings");
                                if("mask".equals(excluded))us.put("finalmask",new JSONObject());
                                if("flow".equals(excluded))uo.getJSONObject("settings").put("flow","xtls-rprx-vision-udp443");
                                if("custom-security".equals(excluded)){
                                    if(reality)us.getJSONObject("realitySettings").put("spiderX","/custom");
                                    else us.getJSONObject("tlsSettings").put("maxVersion","1.2");
                                }
                                if("network".equals(excluded))us.put("network","xhttp").put("xhttpSettings",new JSONObject().put("mode","stream-one"));
                                require(TestVpnService.withFragmentPreference(untested,true)==untested,"Untested Vision/REALITY modified "+excluded);
                            }
                        }
                        setFragmentPreference(enabled);
                        paste(profile);waitFor(()->groups()==before+1&&count()==1&&importReady(),"Import Vision fragment "+port);
                        String stored=TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString();
                        clickConnect(0);waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Vision fragment TUN "+port);
                        require(TestVpnService.fragmentActive()==enabled,"Runtime Vision fragmentation "+port);
                        if(negative){
                            boolean blocked=false;
                            try{http("198.18.0.1","10.78.0.2");}catch(IOException expected){blocked=true;}
                            require(blocked&&!TestVpnService.status.endsWith("HTTPS доступен"),"Vision/REALITY authentication bypass "+port);
                        }else{
                            TestTraffic.Sample counters=trafficReady();
                            http("198.18.0.1","10.78.0.2");
                            if(port==19200||port==19201){
                                require(!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().isEmpty(),"Recording without opt-in");
                                trafficDialogFixture(true,()->{
                                    AlertDialog d=ui.trafficForFixture();
                                    require(d.findViewById(TestActivity.TRAFFIC_HISTORY_RECORD_ID).performClick(),"Record button");
                                    require(TestVpnService.trafficHistoryRecording(),"Recording did not start");
                                });
                            }
                            visionPayload();
                            if(port==19200||port==19201){
                                waitFor(()->{
                                    TestTraffic.Interval observed=TestVpnService.trafficHistoryObserved();
                                    return observed!=null&&observed.down>="VENTO_VISION_PAYLOAD_0123456789\n".length()*16384L&&observed.up>0;
                                },"Closed dialog history did not measure TUN payload");
                                if(port==19201){
                                    trafficDialogFixture(true,()->{
                                        AlertDialog d=ui.trafficForFixture();
                                        require(d.findViewById(TestActivity.TRAFFIC_HISTORY_RECORD_ID).performClick(),"Stop recording button");
                                        require(!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().size()==1,"Explicit stop did not retain interval");
                                        require(d.findViewById(TestActivity.TRAFFIC_HISTORY_CLEAR_ID).performClick(),"Clear button");
                                        require(!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().isEmpty(),"Clear did not discard interval");
                                    });
                                }
                            }
                            TestTraffic.Sample after=trafficAdvance(counters,"VENTO_VISION_PAYLOAD_0123456789\n".length()*16384L);
                            require(after.elapsed>=counters.elapsed,"Traffic time decreased");
                            report.append("TUN_TRAFFIC_PAYLOAD_PASS port=").append(port).append(" measured=1\n");
                            if(port==19200)trafficDialogFixture(true);
                            javax.net.ssl.SSLSocketFactory trust=fixtureTls();
                            runOnMainSync(()->{
                                ui.manualTaskForTest=check->check.https(new URL("https://198.18.0.1:18456/auto204"),trust,"HEAD");
                                ui.findViewById(TestActivity.PROBE_HEAD_ID).performClick();
                            });
                            AtomicReference<String> result=new AtomicReference<>("");
                            waitFor(()->{runOnMainSync(()->result.set(((TextView)ui.findViewById(TestActivity.PROBE_STATUS_ID)).getText().toString()));return result.get().startsWith("HTTPS доступен через VPN:");},"Protected Vision HEAD "+port);
                            report.append("FRAGMENT_VISION_PAYLOAD_PASS port=").append(port).append('\n');
                        }
                        stopped();runOnMainSync(()->ui.manualTaskForTest=null);
                        require(TestVpnService.trafficSample()==null,"Stopped TUN exposed prior counters");
                        if(port==19200){
                            waitFor(()->!TestVpnService.trafficHistoryRecording()&&TestVpnService.trafficHistory().size()==1,"History did not retire on stop");
                            TestTraffic.Interval entry=TestVpnService.trafficHistory().get(0);
                            require(entry.down>="VENTO_VISION_PAYLOAD_0123456789\n".length()*16384L&&entry.up>0,"Retired measured interval lost payload");
                            require(TestHistoryStore.read(getTargetContext()).isEmpty(),"Archive written without opt-in");
                            trafficDialogFixture(false,true,()->{
                                AlertDialog d=ui.trafficForFixture();
                                TextView history=d.findViewById(TestActivity.TRAFFIC_HISTORY_TEXT_ID);
                                require(history!=null&&history.getText().toString().contains("Интервалы: 1/30"),"History not visible after stop");
                                require(!d.findViewById(TestActivity.TRAFFIC_HISTORY_RECORD_ID).isEnabled(),"Stopped history record enabled");
                                View save=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_SAVE_ID);
                                require(save.isEnabled()&&save.performClick(),"Explicit archive button unavailable");
                                require(d.findViewById(TestActivity.TRAFFIC_HISTORY_CLEAR_ID).performClick(),"Stopped clear button");
                                require(TestVpnService.trafficHistory().isEmpty(),"Stopped clear retained history");
                            });
                            waitFor(()->{try{return TestHistoryStore.read(getTargetContext()).size()==1;}catch(Exception e){return false;}},"Archive not saved");
                            TestHistoryCodec.Entry archived=TestHistoryStore.read(getTargetContext()).get(0);
                            require(archived.elapsedMs==entry.elapsedMs&&archived.up==entry.up&&archived.down==entry.down,"Archive changed measured data");
                            File archiveFile=new File(getTargetContext().getNoBackupFilesDir(),"measured-history-v1.enc");
                            require(archiveFile.isFile()&&archiveFile.length()==58,"Archive ciphertext format invalid");
                            byte[] oldArchive;try(FileInputStream source=new FileInputStream(archiveFile)){ByteArrayOutputStream data=new ByteArrayOutputStream();byte[] buf=new byte[128];int n;while((n=source.read(buf))!=-1)data.write(buf,0,n);oldArchive=data.toByteArray();}
                            trafficDialogFixture(false,true,()->{
                                AlertDialog d=ui.trafficForFixture();TextView saved=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_TEXT_ID);
                                require(saved.getText().toString().contains("Сохранено: 1/30"),"Saved entry unavailable after dialog reopen");
                                require(!d.findViewById(TestActivity.TRAFFIC_ARCHIVE_SAVE_ID).isEnabled(),"Empty RAM overwrites saved archive");
                            });
                            // Isolated fixture only: damage ciphertext, confirm no fabricated data and explicit delete recovers.
                            byte[] corrupted=oldArchive.clone();corrupted[corrupted.length-1]^=1;
                            try(FileOutputStream file=new FileOutputStream(archiveFile)){file.write(corrupted);}
                            boolean refused=false;try{TestHistoryStore.read(getTargetContext());}catch(Exception expected){refused=true;}require(refused,"Corrupted archive accepted");
                            trafficDialogFixture(false,true,()->{
                                AlertDialog d=ui.trafficForFixture();TextView saved=d.findViewById(TestActivity.TRAFFIC_ARCHIVE_TEXT_ID);
                                require(saved.getText().toString().contains("Архив недоступен"),"Corrupted archive shown as valid");
                                require(!d.findViewById(TestActivity.TRAFFIC_ARCHIVE_SAVE_ID).isEnabled(),"Corrupted archive silently overwritten");
                                require(d.findViewById(TestActivity.TRAFFIC_ARCHIVE_DELETE_ID).performClick(),"Delete archive button unavailable");
                            });
                            waitFor(()->{try{return !archiveFile.exists()&&TestHistoryStore.read(getTargetContext()).isEmpty();}catch(Exception e){return false;}},"Archive not deleted");
                            report.append("TUN_TRAFFIC_ARCHIVE_PASS explicit=1 exact=1 reopened=1 tamper_blocked=1 deleted=1\n");
                            report.append("TUN_TRAFFIC_UI_PASS active=1 stopped_unavailable=1\n");
                            report.append("TUN_TRAFFIC_HISTORY_PASS background=1 payload=1 retired=1 cleared=1\n");
                        }
                        if(port==19201)report.append("TUN_TRAFFIC_HISTORY_UI_PASS manual_stop=1 cleared=1\n");
                        require(stored.equals(TestSubscriptions.load(getTargetContext()).get(before).result.rows.get(0).profile.serialized().toString()),"Stored Vision profile modified "+port);
                        runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove Vision fragment "+port);
                        report.append("FRAGMENT_TRANSPORT_PASS port=").append(port).append(" mode=").append(mode).append('\n');
                    }
                }finally{
                    stopped();runOnMainSync(()->{ui.manualTaskForTest=null;TestVpnService.clearTrafficHistory();});setFragmentPreference(false);
                    if(groups()>before){runOnMainSync(()->ui.deleteAt(before));waitFor(()->groups()==before&&importReady(),"Remove Vision fragment");}
                }
            });
            check("Exact APK version and explicit diagnostic TXT export",()->{
                android.content.pm.PackageInfo packageInfo=getTargetContext().getPackageManager().getPackageInfo(getTargetContext().getPackageName(),0);
                String actual=packageInfo.versionName.replaceFirst("-test$","");
                require(TestDiagnostics.snapshot().startsWith("Vento Xray TEST "+actual+" • build "+packageInfo.getLongVersionCode()+" • Android "),"Incorrect diagnostic build label");
                runOnMainSync(()->require(("XRAY · TEST "+actual).contentEquals(((TextView)ui.findViewById(TestActivity.VERSION_ID)).getText()),"Wrong UI version label"));
                // The log deliberately retains only 250 lines. Generate a fresh real TCP
                // batch before export instead of relying on an entry from earlier protocol tests.
                selectGroup(0,2);
                final String beforePing=TestDiagnostics.snapshot();
                runOnMainSync(()->{
                    android.view.View ping=ui.findViewById(TestActivity.PING_ID);
                    require(ping.isEnabled(),"TCP check unavailable before export");
                    ping.performClick();
                });
                final String outcome="PING_FINISHED measured=2 answered=2 no_answer=0 eligible=2 cancelled=0";
                waitFor(()->{
                    String current=TestDiagnostics.snapshot();
                    int start=current.lastIndexOf("PING_START method=TCP rows=2");
                    int finish=current.lastIndexOf(outcome);
                    if(start<0||finish<start||!importReady())return false;
                    int end=current.indexOf('\n',finish);
                    if(end<0)return false;
                    String line=current.substring(current.lastIndexOf('\n',finish-1)+1,end);
                    return !beforePing.contains(line);
                },"Fresh real TCP outcome before export");
                ContentResolver resolver=getTargetContext().getContentResolver();
                ContentValues values=new ContentValues();
                values.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME,"vento-ci-log-"+SystemClock.elapsedRealtime()+".txt");
                values.put(android.provider.MediaStore.MediaColumns.MIME_TYPE,"text/plain");
                values.put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH,Environment.DIRECTORY_DOWNLOADS);
                Uri uri=resolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI,values);
                require(uri!=null,"Synthetic log destination");
                try{
                    try(OutputStream out=resolver.openOutputStream(uri,"wt")){out.write("untouched".getBytes(StandardCharsets.UTF_8));}
                    String snapshot=TestDiagnostics.snapshot();
                    runOnMainSync(()->ui.logResultForTest(snapshot,uri,false));
                    try(InputStream in=resolver.openInputStream(uri)){require("untouched".equals(readFixtureText(in)),"Cancelled log export touched destination");}
                    runOnMainSync(()->ui.logResultForTest(snapshot,uri,true));
                    waitFor(()->TestDiagnostics.snapshot().contains("LOG_EXPORT_OK"),"Log export did not finish");
                    try(InputStream in=resolver.openInputStream(uri)){require(snapshot.equals(readFixtureText(in)),"Exported UTF-8 snapshot mismatch");}
                    String log=TestDiagnostics.snapshot();
                    require(!log.contains(uri.toString())&&!log.contains(UUID)&&!log.contains("fixture-password")&&!log.contains("https://"),"Secret in diagnostic log");
                    require(snapshot.contains(outcome)&&log.contains(outcome),"Missing fresh real TCP outcome counts");
                } finally {resolver.delete(uri,null,null);}
            });
            check("Bounded diagnostic log has stage timings and no secret values",()->{
                String log=TestDiagnostics.snapshot();
                // Historical FETCH/STORE labels are asserted at their actual stages above;
                // the 250-line rolling buffer is allowed to evict those older entries.
                require(log.split("\\n").length<=251,"Diagnostic buffer exceeded 250 events");
                require(log.contains("VPN_READY ms=")&&log.contains("VPN_TUN_OK ms=")&&log.contains("IMPORT_OK profiles=")&&log.contains("IMPORT_DETAIL format="),"Recent diagnostic labels missing");
                require(!log.contains(UUID)&&!log.contains("fixture-password")&&!log.contains("10.0.2.2")&&!log.contains("https://")&&!log.contains(key),"Private details in log");
                runOnMainSync(()->ui.findViewById(TestActivity.LOG_ID).performClick());
                waitForIdleSync();
                sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK);
            });
            check("Source ping method exact catalog, durable choice and real HTTPS",()->{
                Context context=getTargetContext();
                TestSubscriptions.Snapshot initial=TestSubscriptions.snapshot(context);
                int n=initial.groups.size();
                SharedPreferences prefs=context.getSharedPreferences("ping-settings",Context.MODE_PRIVATE);
                boolean hadMethod=prefs.contains("method");String oldMethod=prefs.getString("method","TCP");
                TestProfiles.Result rows=TestProfiles.parse(first().replace("#Test-TCP","#Source-ping"));
                require(rows.rows.size()==1,"Source ping fixture");
                TestSubscriptions.Group a=new TestSubscriptions.Group("Source A","https://10.0.2.2:18456/source-ping-a",rows,"BASE");
                TestSubscriptions.Group b=new TestSubscriptions.Group("Source B","https://10.0.2.2:18456/source-ping-b",TestProfiles.parse(first().replace("#Test-TCP","#Source-ping")),"BASE");
                require(a.sourcePingMethod.isEmpty()&&b.sourcePingMethod.isEmpty(),"Legacy inherit");
                require(a.withPingMethod("invalid").sourcePingMethod.isEmpty()&&
                    new TestSubscriptions.Group("Local","",rows,"BASE").withPingMethod("HEAD").sourcePingMethod.isEmpty(),"Invalid override accepted");
                require(a.withPingMethod("HEAD").withSort("name").withRefreshSettings(false,0).withResult(rows).sourcePingMethod.equals("HEAD"),"Local setting lost");
                require(TestRefreshPolicy.scheduledReplacement(rows,"BASE",a.provider,a.withPingMethod("HEAD")).sourcePingMethod.equals("HEAD"),"Scheduled setting lost");
                ArrayList<TestSubscriptions.Group> seeded=new ArrayList<>(initial.groups);seeded.add(a);seeded.add(b);
                try{
                    TestSubscriptions.saveIfCurrent(context,seeded,initial.revision);
                    require(prefs.edit().putString("method","GET").commit(),"Set fixture global GET");
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Close source ping setup");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==n+2&&importReady(),"Open source ping fixture");
                    selectGroup(n,1);
                    Step open=()->{
                        runOnMainSync(()->ui.findViewById(TestActivity.PING_MODE_ID).performClick());
                        waitFor(()->{
                            AtomicBoolean ok=new AtomicBoolean();runOnMainSync(()->{AlertDialog d=ui.pingModeDialogForFixture();ok.set(d!=null&&d.isShowing()&&d.getButton(AlertDialog.BUTTON_POSITIVE)!=null);});return ok.get();
                        },"Source ping entry missing");
                        runOnMainSync(()->ui.pingModeDialogForFixture().getButton(AlertDialog.BUTTON_POSITIVE).performClick());
                        waitFor(()->{
                            AtomicBoolean ok=new AtomicBoolean();runOnMainSync(()->{AlertDialog d=ui.sourcePingDialogForFixture();ok.set(d!=null&&d.isShowing()&&d.getListView().getChildCount()>=4);});return ok.get();
                        },"Source ping choice missing");
                    };
                    open.run();
                    long beforeCancel=TestSubscriptions.currentRevision();
                    runOnMainSync(()->{
                        AlertDialog d=ui.sourcePingDialogForFixture();ListView list=d.getListView();
                        list.performItemClick(list.getChildAt(3),3,list.getItemIdAtPosition(3));
                        d.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
                    });
                    require(TestSubscriptions.currentRevision()==beforeCancel&&TestSubscriptions.load(context).get(n).sourcePingMethod.isEmpty(),"Cancel edited catalog");
                    open.run();
                    runOnMainSync(()->{
                        AlertDialog d=ui.sourcePingDialogForFixture();ListView list=d.getListView();
                        list.performItemClick(list.getChildAt(3),3,list.getItemIdAtPosition(3));
                        d.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady(),"Save source HEAD");
                    TestSubscriptions.Snapshot chosen=TestSubscriptions.snapshot(context);
                    require(chosen.groups.get(n).sourcePingMethod.equals("HEAD")&&chosen.groups.get(n+1).sourcePingMethod.isEmpty()&&
                        chosen.groups.get(n).snapshotId.equals(a.snapshotId)&&chosen.groups.get(n+1).snapshotId.equals(b.snapshotId),"Wrong source changed");
                    require("GET".equals(prefs.getString("method","")),"Global method changed");
                    runOnMainSync(()->{ui.httpsFixtureCertForTest=certDer;ui.findViewById(TestActivity.PING_ID).performClick();});
                    waitFor(()->importReady(),"Source HEAD check");
                    TestHttpsBatch.Batch head=TestHttpsBatch.cached(a.snapshotId,TestHttpsProbe.Method.HEAD);
                    require(head!=null&&head.lookup(0)!=null&&head.lookup(0).result.ok&&TestHttpsBatch.cached(b.snapshotId,TestHttpsProbe.Method.HEAD)==null,"HEAD source witness");
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*HTTPS HEAD [0-9]+ мс$"),"HEAD label missing"));
                    selectGroup(n+1,1);
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                    waitFor(()->importReady(),"Inherited source GET check");
                    TestHttpsBatch.Batch get=TestHttpsBatch.cached(b.snapshotId,TestHttpsProbe.Method.GET);
                    require(get!=null&&get.lookup(0)!=null&&get.lookup(0).result.ok&&TestHttpsBatch.cached(a.snapshotId,TestHttpsProbe.Method.GET)==null,"GET source witness");
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*HTTPS GET [0-9]+ мс$"),"GET label missing"));
                    selectGroup(n,1);
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Close source ping Activity");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==n+2&&importReady(),"Reopen source ping Activity");
                    selectGroup(n,1);
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*HTTPS HEAD [0-9]+ мс$"),"Persisted source HEAD not rendered"));
                    // Select the appended actual ICMP row in the real source menu.
                    open.run();
                    runOnMainSync(()->{
                        ListView list=ui.sourcePingDialogForFixture().getListView();
                        require(list.getCount()==5,"ICMP missing from source menu");list.setSelection(4);
                    });
                    waitForIdleSync();
                    runOnMainSync(()->{
                        AlertDialog d=ui.sourcePingDialogForFixture();ListView list=d.getListView();
                        View item=list.getChildAt(4-list.getFirstVisiblePosition());
                        require(item!=null&&list.performItemClick(item,4,list.getItemIdAtPosition(4)),"Source ICMP row inaccessible");
                        d.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady(),"Save source ICMP");
                    require(TestSubscriptions.load(context).get(n).sourcePingMethod.equals("ICMP")&&
                        TestSubscriptions.load(context).get(n+1).sourcePingMethod.isEmpty()&&"GET".equals(prefs.getString("method","")),"ICMP changed wrong scope");
                    require(TestPing.cached(a.snapshotId,TestPing.Method.ICMP)==null,"ICMP choice itself probed");
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                    waitFor(()->importReady(),"Source ICMP check");
                    TestPing.Batch icmpA=TestPing.cached(a.snapshotId,TestPing.Method.ICMP);
                    require(icmpA!=null&&icmpA.values.size()==1&&icmpA.lookup(rows.rows.get(0))!=null&&icmpA.lookup(rows.rows.get(0)).ms>0,
                        "Source ICMP actual echo absent");
                    require(TestPing.cached(b.snapshotId,TestPing.Method.ICMP)==null&&TestPing.cached(a.snapshotId)==null&&
                        TestHttpsBatch.cached(a.snapshotId,TestHttpsProbe.Method.HEAD)==head&&TestHttpsBatch.cached(b.snapshotId,TestHttpsProbe.Method.GET)==get,
                        "ICMP altered another source or method cache");
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*ICMP [0-9]+ мс$"),"Source ICMP label missing"));
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Close source ICMP Activity");
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==n+2&&importReady(),"Reopen source ICMP Activity");
                    selectGroup(n,1);
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*ICMP [0-9]+ мс$"),"Persisted source ICMP not rendered"));
                    selectGroup(n+1,1);
                    // The other source inherits the global method; choose ICMP
                    // without changing A and verify a separately cached real echo.
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_MODE_ID).performClick());
                    waitFor(()->{AtomicBoolean ok=new AtomicBoolean();runOnMainSync(()->{
                        AlertDialog d=ui.pingModeDialogForFixture();ok.set(d!=null&&d.isShowing()&&d.getListView().getCount()==4);
                    });return ok.get();},"Global ICMP choice missing");
                    runOnMainSync(()->ui.pingModeDialogForFixture().getListView().setSelection(3));
                    waitForIdleSync();
                    runOnMainSync(()->{
                        ListView list=ui.pingModeDialogForFixture().getListView();View item=list.getChildAt(3-list.getFirstVisiblePosition());
                        require(item!=null&&list.performItemClick(item,3,list.getItemIdAtPosition(3)),"Global ICMP row inaccessible");
                    });
                    require("ICMP".equals(prefs.getString("method",""))&&TestSubscriptions.load(context).get(n+1).sourcePingMethod.isEmpty(),"Global ICMP not inherited");
                    require(TestPing.cached(b.snapshotId,TestPing.Method.ICMP)==null,"Global preference itself probed");
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_ID).performClick());
                    waitFor(()->importReady(),"Inherited source ICMP check");
                    TestPing.Batch icmpB=TestPing.cached(b.snapshotId,TestPing.Method.ICMP);
                    require(icmpB!=null&&icmpB.values.size()==1&&icmpB.lookup(rows.rows.get(0))!=null&&icmpB.lookup(rows.rows.get(0)).ms>0&&
                        icmpB!=icmpA&&TestPing.cached(a.snapshotId,TestPing.Method.ICMP)==icmpA&&TestPing.cached(b.snapshotId)==null,"Inherited ICMP isolation");
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*ICMP [0-9]+ мс$"),"Inherited ICMP label missing"));
                    runOnMainSync(()->ui.findViewById(TestActivity.PING_MODE_ID).performClick());
                    waitFor(()->{AtomicBoolean ok=new AtomicBoolean();runOnMainSync(()->{
                        AlertDialog d=ui.pingModeDialogForFixture();ok.set(d!=null&&d.isShowing()&&d.getListView().getChildCount()>=2);
                    });return ok.get();},"Restore GET menu");
                    runOnMainSync(()->{
                        ListView list=ui.pingModeDialogForFixture().getListView();list.setSelection(1);
                    });
                    waitForIdleSync();
                    runOnMainSync(()->{
                        ListView list=ui.pingModeDialogForFixture().getListView();View item=list.getChildAt(1-list.getFirstVisiblePosition());
                        require(item!=null&&list.performItemClick(item,1,list.getItemIdAtPosition(1)),"Global GET row inaccessible");
                    });
                    require("GET".equals(prefs.getString("method",""))&&TestSubscriptions.load(context).get(n).sourcePingMethod.equals("ICMP"),
                        "Restored global GET changed source override");
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*HTTPS GET [0-9]+ мс$"),"GET cache lost after ICMP"));
                    selectGroup(n,1);
                    runOnMainSync(()->require(ui.pingDisplay(0).matches(".*ICMP [0-9]+ мс$"),"Source ICMP lost after global change"));
                    report.append("XRAY_SOURCE_ICMP_UI_PASS source=1 global=1 persisted=1 method_isolation=1 exact=2\n");
                    open.run();
                    TestSubscriptions.Snapshot newer=TestSubscriptions.snapshot(context);
                    ArrayList<TestSubscriptions.Group> changed=new ArrayList<>(newer.groups);changed.set(n,changed.get(n).withPingMethod("TCP"));
                    TestSubscriptions.saveIfCurrent(context,changed,newer.revision);
                    runOnMainSync(()->{
                        AlertDialog d=ui.sourcePingDialogForFixture();ListView list=d.getListView();
                        list.performItemClick(list.getChildAt(2),2,list.getItemIdAtPosition(2));
                        d.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    waitFor(()->importReady(),"Retire stale source choice");
                    require(TestSubscriptions.load(context).get(n).sourcePingMethod.equals("TCP"),"Stale choice overwrote newer catalog");
                    require(TestHttpsBatch.cached(a.snapshotId,TestHttpsProbe.Method.HEAD)==head&&TestHttpsBatch.cached(b.snapshotId,TestHttpsProbe.Method.GET)==get,"Settings performed a probe");
                    report.append("SOURCE_PING_OVERRIDE_PASS inherited=1 head=1 get=1 cancel=1 persisted=1 stale=1 policy=1 exact=2\n");
                }finally{
                    runOnMainSync(()->ui.finish());waitFor(()->ui.isDestroyed(),"Close source ping fixture");
                    TestSubscriptions.saveIfCurrent(context,initial.groups,TestSubscriptions.currentRevision());
                    SharedPreferences.Editor restore=prefs.edit();if(hadMethod)restore.putString("method",oldMethod);else restore.remove("method");require(restore.commit(),"Restore global ping");
                    TestHttpsBatch.forget(a.snapshotId);TestHttpsBatch.forget(b.snapshotId);TestPing.forget(a.snapshotId);TestPing.forget(b.snapshotId);
                    ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    waitFor(()->groups()==n&&importReady(),"Restore previous catalog");
                }
            });
        } finally {
            if(ui!=null)runOnMainSync(()->ui.finish());
            Bundle b=new Bundle();b.putString("stream","\n"+report+"APP_FAILURES="+failures+"\n");
            finish(failures==0?Activity.RESULT_OK:Activity.RESULT_CANCELED,b);
        }
    }
}


