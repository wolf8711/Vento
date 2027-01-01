package org.vento.xraylab;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.*;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;

/** Disposable emulator only. Real service entry point, two independent UIDs and host peers. */
public final class SplitRoutingInstrumentation extends Instrumentation {
    private static final String PEER="com.vento.leakprobe";
    private static final String ACK="org.vento.leakprobe.SPLIT_ACK";
    private String profile;
    private final StringBuilder report=new StringBuilder();
    private final ConcurrentHashMap<String,ArrayBlockingQueue<Intent>> waiting=new ConcurrentHashMap<>();
    private Context context;
    private TestActivity ui;
    private Network icmpPhysical;
    private final BroadcastReceiver receiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){
            String token=i.getStringExtra("token");
            ArrayBlockingQueue<Intent> queue=token==null?null:waiting.get(token);
            if(queue!=null)queue.offer(i);
        }
    };
    @Override public void onCreate(Bundle args){
        super.onCreate(args);
        String raw=args==null?null:args.getString("split_core_port");
        require(raw!=null&&raw.matches("[0-9]{4,5}"),"Missing isolated Xray port");
        int port=Integer.parseInt(raw);
        require(port>=1024&&port<=65535&&port!=39130&&port!=39131,"Invalid isolated Xray port");
        profile="vless://b020a110-e78c-4c64-a819-dfcd29b82ea8@10.0.2.2:"+port+"?encryption=none&type=tcp&security=none#SplitFixture";
        report.append("SPLIT_CORE_PORT port=").append(port).append("\n");
        start();
    }
    private static void require(boolean value,String message){if(!value)throw new AssertionError(message);}
    private static void waitFor(BooleanSupplier condition,String message)throws Exception{
        long deadline=SystemClock.elapsedRealtime()+18000;
        while(SystemClock.elapsedRealtime()<deadline){
            if(condition.getAsBoolean())return;
            Thread.sleep(50);
        }
        throw new AssertionError(message);
    }
    private static String token(){return UUID.randomUUID().toString().replace("-","");}
    private boolean ownVpnDefault(){
        ConnectivityManager manager=context.getSystemService(ConnectivityManager.class);
        Network active=manager.getActiveNetwork();
        NetworkCapabilities caps=active==null?null:manager.getNetworkCapabilities(active);
        return caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
    private void startService(){
        Intent intent=new Intent(context,TestVpnService.class).setAction(TestVpnService.START)
            .putExtra(TestVpnService.EXTRA_OUTBOUND,profile).putExtra(TestVpnService.EXTRA_LABEL,"Split fixture");
        context.startForegroundService(intent);
    }
    private void stopService()throws Exception{
        if(TestVpnService.hasTunnelingPolicy()||TestVpnService.tileServiceLive())
            context.startService(new Intent(context,TestVpnService.class).setAction(TestVpnService.STOP));
        waitFor(()->!TestVpnService.hasTunnelingPolicy()&&!TestVpnService.tileServiceLive(),"Previous native session not released");
        waitFor(()->!ownVpnDefault(),"Own VPN still published");
    }
    private void verifyIcmpEchoCapability()throws Exception{
        ConnectivityManager manager=context.getSystemService(ConnectivityManager.class);
        icmpPhysical=TestPing.physical(manager);
        require(icmpPhysical!=null,"ICMP physical fixture absent");
        // Test the same packet parser used by the real ping socket; Linux may
        // change identifier/checksum, not sequence or nonce.
        for(boolean ipv6:new boolean[]{false,true}){
            byte[] nonce=new byte[TestIcmpEcho.NONCE_BYTES];
            new java.security.SecureRandom().nextBytes(nonce);
            byte[] sent=TestIcmpEcho.request(ipv6,nonce,54321);
            byte[] echo=sent.clone();
            echo[0]=(byte)(ipv6?129:0);echo[4]=42;echo[2]=17;
            require(TestIcmpEcho.exactReply(ipv6,sent,echo,echo.length),"Valid ICMP echo rejected");
            byte[] wrong=echo.clone();wrong[23]^=1;
            require(!TestIcmpEcho.exactReply(ipv6,sent,wrong,wrong.length),"Wrong ICMP nonce accepted");
            wrong=echo.clone();wrong[7]^=1;
            require(!TestIcmpEcho.exactReply(ipv6,sent,wrong,wrong.length),"Wrong ICMP sequence accepted");
            wrong=echo.clone();wrong[0]=(byte)(ipv6?128:8);
            require(!TestIcmpEcho.exactReply(ipv6,sent,wrong,wrong.length),"ICMP request masquerades as reply");
            wrong=echo.clone();wrong[1]=1;
            require(!TestIcmpEcho.exactReply(ipv6,sent,wrong,wrong.length),"ICMP nonzero code accepted");
            require(!TestIcmpEcho.exactReply(ipv6,sent,echo,echo.length-1),"Truncated ICMP accepted");
        }
        InetAddress local=InetAddress.getByAddress(new byte[]{10,0,2,2});
        TestIcmpEcho.Result cancelled=TestIcmpEcho.measure(manager,icmpPhysical,local,1000,()->false);
        require(cancelled.status==TestIcmpEcho.Status.CANCELLED&&"admission".equals(cancelled.stage),"Cancelled ICMP opened a socket");
        for(int i=0;i<2;i++){
            TestIcmpEcho.Result probe=TestIcmpEcho.measure(manager,icmpPhysical,local,3000,()->true);
            report.append("ICMP_BOUND_RESULT family=4 index=").append(i).append(" status=").append(probe.status)
                .append(" stage=").append(probe.stage).append(" ms=").append(probe.ms).append("\n");
            require(probe.status==TestIcmpEcho.Status.REPLY&&probe.ms>0,"Network-bound actual ICMP capability absent: "+probe.status+" "+probe.stage);
            require(icmpPhysical.equals(TestPing.physical(manager)),"ICMP physical network changed");
        }
        report.append("ICMP_PACKET_PARSER_PASS ipv4=6 ipv6=6\n");
    }
    private void verifyIcmpBatchDispatch()throws Exception{
        ConnectivityManager manager=context.getSystemService(ConnectivityManager.class);
        Network network=TestPing.physical(manager);
        require(network!=null&&network.equals(icmpPhysical),"ICMP batch physical fixture absent");
        String prefix="vless://b020a110-e78c-4c64-a819-dfcd29b82ea8@10.0.2.2:";
        String suffix="?encryption=none&type=tcp&security=none#";
        TestProfiles.Result rows=TestProfiles.parse(prefix+"1"+suffix+"ICMP-A\n"+prefix+"2"+suffix+"ICMP-B");
        require(rows.rows.size()==2&&TestPing.endpoint(rows.rows.get(0))!=null&&TestPing.endpoint(rows.rows.get(1))!=null,
            "ICMP two-port fixture import failed");
        require(!TestPing.endpoint(rows.rows.get(0)).equals(TestPing.endpoint(rows.rows.get(1)))
            &&TestPing.endpoint(rows.rows.get(0),TestPing.Method.ICMP).equals(TestPing.endpoint(rows.rows.get(1),TestPing.Method.ICMP)),
            "Incorrect host-only dedup scope");
        String snapshot=UUID.randomUUID().toString();
        try{
            Map<TestPing.Endpoint,TestPing.Measurement> tcpValues=new LinkedHashMap<>();
            tcpValues.put(TestPing.endpoint(rows.rows.get(0)),new TestPing.Measurement(777));
            TestPing.Batch tcp=new TestPing.Batch(network,tcpValues,false,2,0);
            TestPing.remember(snapshot,tcp);
            TestPing.Check check=new TestPing.Check(manager,network,TestPingSettings.DEFAULT,TestPing.Method.ICMP);
            // Wrong-mode previous observations must not satisfy this real echo.
            TestPing.Batch icmp=check.run(rows.rows,tcp);
            require(!icmp.cancelled&&icmp.method==TestPing.Method.ICMP&&icmp.values.size()==1&&icmp.eligible==1&&icmp.unsupported==0,
                "Exact ICMP host batch absent");
            TestPing.Measurement a=icmp.lookup(rows.rows.get(0)),b=icmp.lookup(rows.rows.get(1));
            require(a!=null&&a==b&&a.ms>0,"ICMP didn't share exact host echo");
            TestPing.remember(snapshot,icmp);
            require(TestPing.cached(snapshot)==tcp&&TestPing.cached(snapshot,TestPing.Method.ICMP)==icmp,
                "ICMP overwrote TCP/AUTO display sample");
            TestPing.Check stopped=new TestPing.Check(manager,network,TestPingSettings.DEFAULT,TestPing.Method.ICMP);
            stopped.cancel();
            TestPing.Batch retired=stopped.run(rows.rows,null);
            require(retired.cancelled&&retired.values.isEmpty(),"Cancelled ICMP batch published");
            TestPing.remember(snapshot,retired);
            require(TestPing.cached(snapshot,TestPing.Method.ICMP)==icmp,"Cancelled ICMP overwrote sample");
            TestSubscriptions.Group g=new TestSubscriptions.Group("Fixture","https://fixture.invalid/sub",rows,"BASE");
            require(g.withPingMethod("ICMP").withSort("name").withResult(rows).sourcePingMethod.equals("ICMP"),
                "ICMP source setting lost");
        }finally{
            TestPing.forget(snapshot);
            require(TestPing.cached(snapshot)==null&&TestPing.cached(snapshot,TestPing.Method.ICMP)==null,"ICMP cache retirement");
        }
        report.append("XRAY_ICMP_BATCH_PASS real_echo=1 host_dedup=1 tcp_isolated=1 cancelled=1 retired=1 source_policy=1\n");
    }
    private void verifyIcmpBlockedWhileVpn()throws Exception{
        ConnectivityManager manager=context.getSystemService(ConnectivityManager.class);
        require(TestVpnService.hasTunnelingPolicy()&&TestPing.physical(manager)==null,"ICMP VPN precondition absent");
        TestIcmpEcho.Result cancelled=TestIcmpEcho.measure(manager,icmpPhysical,InetAddress.getByAddress(new byte[]{10,0,2,2}),1000,()->true);
        require(cancelled.status==TestIcmpEcho.Status.CANCELLED&&"admission".equals(cancelled.stage),"ICMP admitted while VPN active");
        report.append("XRAY_ICMP_CAPABILITY_PASS ipv4_echo=2 ipv6_parser=1 cancel_before=1 vpn_denied=1 no_tcp_fallback=1\n");
    }
    private String ownPayload(String nonce)throws Exception{
        try(Socket socket=new Socket()){
            socket.connect(new InetSocketAddress("10.0.2.2",39130),4000);
            socket.setSoTimeout(4000);
            socket.getOutputStream().write((nonce+"\n").getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            return new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII)).readLine();
        }
    }
    private Intent peerPayload(String nonce,boolean expectedVpn)throws Exception{
        ArrayBlockingQueue<Intent> queue=new ArrayBlockingQueue<>(1);
        waiting.put(nonce,queue);
        try{
            context.sendBroadcast(new Intent().setComponent(new ComponentName(PEER,PEER+".SplitProbeReceiver"))
                .addFlags(Intent.FLAG_RECEIVER_FOREGROUND).putExtra("token",nonce)
                .putExtra("ackPackage",context.getPackageName()).putExtra("expectedVpn",expectedVpn));
            Intent response=queue.poll(12,TimeUnit.SECONDS);
            require(response!=null,"Independent UID response absent");
            require(response.getIntExtra("uid",-1)==context.getPackageManager().getPackageUid(PEER,0),"Wrong peer UID");
            require(response.getIntExtra("uid",-1)!=android.os.Process.myUid(),"Peer shares app UID");
            return response;
        }finally{waiting.remove(nonce);}
    }
    private void payloads(String phase,boolean own,boolean peer)throws Exception{
        String a=token(),b=token();
        String expectedOwn=own?"proxy":"direct",expectedPeer=peer?"proxy":"direct";
        android.util.Log.i("VentoSplitFixture","SPLIT_PHASE_START phase="+phase+" elapsed="+SystemClock.elapsedRealtime()+" own="+a+" peer="+b);
        require((expectedOwn+":"+a).equals(ownPayload(a)),"Own payload route mismatch "+phase);
        Intent response=peerPayload(b,peer);
        String actual=response.getStringExtra("response");
        boolean peerVpn=response.getBooleanExtra("vpn",!peer);
        long peerNetwork=response.getLongExtra("network",0),afterNetwork=response.getLongExtra("afterNetwork",0);
        if(!(expectedPeer+":"+b).equals(actual)||peerVpn!=peer||peerNetwork==0||peerNetwork!=afterNetwork){
            // Fixed disposable peer only: retain a bounded classification before
            // finally tears down the TUN. Never treat missing data as a pass.
            String result=actual==null?"eof":actual.equals("proxy:"+b)?"proxy":actual.equals("direct:"+b)?"direct":actual.matches("error:[A-Za-z0-9_]{1,60}")?actual:"unexpected";
            report.append("SPLIT_PEER_FAILURE phase=").append(phase).append(" token=").append(b)
                .append(" result=").append(result).append(" peer_vpn=").append(peerVpn)
                .append(" expected_vpn=").append(peer).append(" own_vpn=").append(ownVpnDefault())
                .append(" active=").append(TestVpnService.active).append(" busy=").append(TestVpnService.busy)
                .append(" start=").append(response.getLongExtra("started",-1)).append(" connected=").append(response.getLongExtra("connected",-1)).append(" end=").append(response.getLongExtra("ended",-1))
                .append(" network=").append(response.getLongExtra("network",0)).append(" after_network=").append(response.getLongExtra("afterNetwork",0))
                .append("\n");
        }
        require((expectedPeer+":"+b).equals(actual),"Peer payload route mismatch "+phase);
        require(peerVpn==peer,"Peer active VPN mismatch "+phase);
        require(peerNetwork!=0&&peerNetwork==afterNetwork,"Peer default changed during payload "+phase);
        require(ownVpnDefault()==own,"Own active VPN mismatch "+phase);
        report.append("SPLIT_PAYLOAD phase=").append(phase).append(" own=").append(a).append(":").append(expectedOwn)
            .append(" peer=").append(b).append(":").append(expectedPeer).append("\n");
    }
    // Use the ordinary settings entry point for every valid policy, rather
    // than obtaining proof only for directly written preferences.
    private void editThroughUI(TestAppRouting.Mode mode,String name,boolean save)throws Exception{
        TestAppRouting.Policy before=TestAppRouting.read(context);
        runOnMainSync(()->{
            android.view.View v=ui.findViewById(TestActivity.NETWORK_SETTINGS_ID);
            require(v!=null&&v.performClick(),"Network settings not accessible");
        });
        waitForIdleSync();
        runOnMainSync(()->{
            android.app.AlertDialog settings=ui.networkSettingsForFixture();
            require(settings!=null&&settings.findViewById(TestActivity.APP_ROUTING_ID).performClick(),"Routing editor not accessible");
        });
        java.util.concurrent.atomic.AtomicReference<android.app.AlertDialog> ref=new java.util.concurrent.atomic.AtomicReference<>();
        waitFor(()->{
            runOnMainSync(()->ref.set(ui.appRoutingForFixture()));
            return ref.get()!=null;
        },"App routing editor did not open");
        android.app.AlertDialog dialog=ref.get();
        runOnMainSync(()->{
            android.widget.Spinner spinner=dialog.findViewById(TestActivity.APP_ROUTING_MODE_ID);
            require(spinner!=null,"Missing routing mode");
            spinner.setSelection(mode.ordinal());
        });
        waitForIdleSync();
        runOnMainSync(()->{
            android.widget.ListView list=dialog.findViewById(TestActivity.APP_ROUTING_LIST_ID);
            require(list!=null,"Missing app list");
            boolean found=name==null;
            for(int i=0;i<list.getCount();i++){
                boolean pick=name!=null&&String.valueOf(list.getItemAtPosition(i)).endsWith("\n"+name);
                list.setItemChecked(i,pick);found|=pick;
            }
            require(found,"Selected package not visible in editor");
            dialog.getButton(save?android.app.AlertDialog.BUTTON_POSITIVE:android.app.AlertDialog.BUTTON_NEGATIVE).performClick();
        });
        waitFor(()->{
            runOnMainSync(()->ref.set(ui.appRoutingForFixture()));
            return ref.get()==null;
        },"App routing editor refused explicit valid selection");
        runOnMainSync(()->ui.networkSettingsForFixture().getButton(android.app.AlertDialog.BUTTON_NEGATIVE).performClick());
        TestAppRouting.Policy read=TestAppRouting.read(context);
        if(save)require(read.mode==mode&&read.packages.equals(name==null?Collections.emptySet():Collections.singleton(name)),"UI policy retention mismatch");
        else require(read.mode==before.mode&&read.packages.equals(before.packages),"Cancelled editor changed policy");
    }
    private android.app.AlertDialog openRoutingDialog()throws Exception{
        runOnMainSync(()->{
            android.view.View v=ui.findViewById(TestActivity.NETWORK_SETTINGS_ID);
            require(v!=null&&v.performClick(),"Network settings not accessible");
        });
        waitForIdleSync();
        runOnMainSync(()->{
            android.app.AlertDialog settings=ui.networkSettingsForFixture();
            require(settings!=null&&settings.findViewById(TestActivity.APP_ROUTING_ID).performClick(),"Routing editor not accessible");
        });
        java.util.concurrent.atomic.AtomicReference<android.app.AlertDialog> ref=new java.util.concurrent.atomic.AtomicReference<>();
        waitFor(()->{
            runOnMainSync(()->ref.set(ui.appRoutingForFixture()));
            return ref.get()!=null;
        },"Recovery editor did not open");
        return ref.get();
    }
    private void finishRecoveryDialog(android.app.AlertDialog dialog, int button)throws Exception{
        runOnMainSync(()->dialog.getButton(button).performClick());
        java.util.concurrent.atomic.AtomicReference<android.app.AlertDialog> ref=new java.util.concurrent.atomic.AtomicReference<>();
        waitFor(()->{
            runOnMainSync(()->ref.set(ui.appRoutingForFixture()));
            return ref.get()==null;
        },"Recovery dialog did not close");
        runOnMainSync(()->ui.networkSettingsForFixture().getButton(android.app.AlertDialog.BUTTON_NEGATIVE).performClick());
    }
    private void corruptRoutingUI()throws Exception{
        SharedPreferences prefs=context.getSharedPreferences("network-options",Context.MODE_PRIVATE);
        final String key="fixture-route-unrelated";
        require(!prefs.contains(key),"Unexpected fixture key");
        require(prefs.edit().putString("app-route-mode","broken").putStringSet("app-route-packages",Collections.singleton(PEER))
            .putString(key,"unchanged").commit(),"Corrupt fixture write failed");
        try{
            try{TestAppRouting.read(context);throw new AssertionError("Corrupt policy accepted");}
            catch(IllegalArgumentException expected){}
            Map<String,?> raw=prefs.getAll();
            android.app.AlertDialog cancel=openRoutingDialog();
            require(prefs.getAll().equals(raw),"Opening invalid policy changed settings");
            finishRecoveryDialog(cancel,android.app.AlertDialog.BUTTON_NEGATIVE);
            require(prefs.getAll().equals(raw),"Cancel changed invalid policy");
            // Invalid store must not start a tunnel or authorize own HTTPS.
            try{
                startService();
                waitFor(()->!TestVpnService.hasTunnelingPolicy()&&TestVpnService.status.contains("настройки выбора приложений"),"Corrupt policy not rejected");
                require(!TestVpnService.active&&!ownVpnDefault(),"Corrupt policy established VPN");
                require(!TestVpnService.protectedReady(context.getSystemService(ConnectivityManager.class)),"Corrupt policy authorized protected traffic");
                require(prefs.getAll().equals(raw),"Failed start rewrote invalid policy");
            }finally{stopService();}
            android.app.AlertDialog stale=openRoutingDialog();
            TestAppRouting.Policy restored=new TestAppRouting.Policy(TestAppRouting.Mode.EXCLUDE,Collections.singleton(PEER));
            require(TestAppRouting.save(context,restored),"Restore valid policy");
            Map<String,?> valid=prefs.getAll();
            finishRecoveryDialog(stale,android.app.AlertDialog.BUTTON_POSITIVE);
            require(prefs.getAll().equals(valid),"Stale reset overwrote restored policy");
            require(!TestAppRouting.replaceIfCurrent(context,TestAppRouting.Policy.all(),TestAppRouting.Policy.all()),"Stale normal write accepted");
            require(prefs.getAll().equals(valid),"Stale normal write modified store");
            // A wrong preference type must take the same explicit reset path.
            require(prefs.edit().putInt("app-route-mode",7).commit(),"Wrong type fixture write failed");
            android.app.AlertDialog reset=openRoutingDialog();
            finishRecoveryDialog(reset,android.app.AlertDialog.BUTTON_POSITIVE);
            TestAppRouting.Policy read=TestAppRouting.read(context);
            require(read.mode==TestAppRouting.Mode.ALL&&read.packages.isEmpty(),"Explicit reset not saved");
            require("unchanged".equals(prefs.getString(key,null)),"Unrelated setting removed");
            require(!TestVpnService.active&&!ownVpnDefault(),"Reset started VPN");
            report.append("XRAY_ROUTING_CORRUPT_UI_PASS cancel=1 service_rejected=1 stale_reset=1 stale_save=1 reset=1 unrelated=1 vpn_started=0\n");
        }finally{
            require(prefs.edit().remove(key).commit(),"Fixture key cleanup failed");
            require(TestAppRouting.save(context,TestAppRouting.Policy.all()),"Fixture route restore failed");
        }
    }
    private void scenario(String phase,TestAppRouting.Mode mode,String name,boolean own,boolean peer,boolean editWhileActive)throws Exception{
        TestAppRouting.Policy selected=new TestAppRouting.Policy(mode,name==null?Collections.emptySet():Collections.singleton(name));
        editThroughUI(mode,name,true);
        TestAppRouting.Policy read=TestAppRouting.read(context);
        require(read.mode==mode&&read.packages.equals(selected.packages),"Policy retention changed");
        require(read.resolve(context).includesOwn==own,"Own policy resolution mismatch");
        try{
            startService();
            waitFor(()->TestVpnService.active&&!TestVpnService.busy,"Scoped core never became active "+phase+" "+TestVpnService.status);
            ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
            require((TestVpnService.ownVpn(cm)!=null)==own,"Own TUN proof visibility changed");
            if(!own){
                require(!TestVpnService.status.endsWith("HTTPS доступен"),"False verified HTTPS on excluded UID");
                require(!TestVpnService.protectedReady(cm),"Protected request authorized outside VPN");
                try{TestVpnService.requireProof(null);throw new AssertionError("Unexpected own VPN proof");}
                catch(IOException expected){}
            }
            long session=TestVpnService.connectedAtElapsed;
            if("all".equals(phase))verifyIcmpBlockedWhileVpn();
            payloads(phase,own,peer);
            if(editWhileActive){
                editThroughUI(TestAppRouting.Mode.ALL,null,false);
                require(TestAppRouting.read(context).mode==mode,"Cancelled edit changed policy");
                editThroughUI(TestAppRouting.Mode.ALL,null,true);
                payloads("live-edit",own,peer);
                require(session==TestVpnService.connectedAtElapsed&&TestVpnService.active,"Live edit restarted VPN");
            }
            require(session==TestVpnService.connectedAtElapsed&&TestVpnService.active,"Scoped session changed");
        }catch(Exception|AssertionError failure){
            // Preserve a bounded runtime snapshot before teardown. Fixture only;
            // keep the original first-packet assertion and the same timing.
            report.append("SPLIT_RUNTIME_FAILURE phase=").append(phase)
                .append(" elapsed=").append(SystemClock.elapsedRealtime())
                .append(" session=").append(TestVpnService.connectedAtElapsed)
                .append(" revision=").append(TestVpnService.tileRevision())
                .append(" lease=").append(TestNativeLease.heldInProcess())
                .append(" active=").append(TestVpnService.active)
                .append(" busy=").append(TestVpnService.busy)
                .append(" own_vpn=").append(ownVpnDefault())
                .append("\n").append(TestDiagnostics.snapshot());
            throw failure;
        }finally{stopService();}
    }
    @Override public void onStart(){
        super.onStart();
        Bundle result=new Bundle();
        try{
            require(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish"),"Emulator only");
            context=getTargetContext();
            ui=(TestActivity)startActivitySync(new Intent(context,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            require(context.getPackageManager().getPackageUid(PEER,0)!=android.os.Process.myUid(),"Independent UID required");
            IntentFilter filter=new IntentFilter(ACK);
            if(Build.VERSION.SDK_INT>=33)context.registerReceiver(receiver,filter,Context.RECEIVER_EXPORTED);
            else context.registerReceiver(receiver,filter);
            try{
                require(android.net.VpnService.prepare(context)==null,"VPN permission fixture absent");
                stopService();
                verifyIcmpEchoCapability();
                verifyIcmpBatchDispatch();
                payloads("baseline",false,false);
                scenario("all",TestAppRouting.Mode.ALL,null,true,true,false);
                scenario("include-self",TestAppRouting.Mode.INCLUDE,context.getPackageName(),true,false,true);
                scenario("include-peer",TestAppRouting.Mode.INCLUDE,PEER,false,true,false);
                scenario("exclude-self",TestAppRouting.Mode.EXCLUDE,context.getPackageName(),false,true,false);
                scenario("exclude-peer",TestAppRouting.Mode.EXCLUDE,PEER,true,false,false);
                // Alternate UID routing repeatedly. No packet retry, no extra delay: every first payload must pass.
                for(String suffix:new String[]{"one","two","three"}){
                    scenario("include-peer-repeat-"+suffix,TestAppRouting.Mode.INCLUDE,PEER,false,true,false);
                    scenario("exclude-self-repeat-"+suffix,TestAppRouting.Mode.EXCLUDE,context.getPackageName(),false,true,false);
                }
                try{new TestAppRouting.Policy(TestAppRouting.Mode.INCLUDE,Collections.emptySet());throw new AssertionError("Empty INCLUDE accepted");}
                catch(IllegalArgumentException expected){}
                TestAppRouting.Policy missing=new TestAppRouting.Policy(TestAppRouting.Mode.INCLUDE,Collections.singleton("org.vento.fixture.missing"));
                require(TestAppRouting.save(context,missing),"Missing policy store failed");
                try{
                    startService();
                    waitFor(()->!TestVpnService.hasTunnelingPolicy()&&TestVpnService.status.contains("выбранные приложения"),"Missing package was not rejected");
                    require(!TestVpnService.active&&!ownVpnDefault(),"Invalid policy established VPN");
                    require(TestAppRouting.read(context).packages.equals(missing.packages),"Missing selected package silently discarded");
                }finally{stopService();}
                payloads("after-reject",false,false);
                require(TestAppRouting.save(context,TestAppRouting.Policy.all()),"Restore fixture policy");
                corruptRoutingUI();
                report.append("XRAY_SPLIT_ROUTING_PASS all=1 include=5 exclude=5 live_edit=1 missing_rejected=1 no_false_https=8\n");
                report.append("XRAY_APP_ROUTING_UI_PASS saved=12 canceled=1 live_restart=0\n");
            }finally{context.unregisterReceiver(receiver);}
            result.putString("stream",report.toString()+"APP_FAILURES=0\n");
            finish(Activity.RESULT_OK,result);
        }catch(Throwable failure){
            report.append("SPLIT_FAILURE ").append(failure.getClass().getName()).append(" ").append(failure.getMessage()).append("\n");
            android.util.Log.e("VentoSplitFixture","Split routing fixture failure",failure);
            try{if(context!=null){stopService();TestAppRouting.save(context,TestAppRouting.Policy.all());}}catch(Throwable ignored){}
            result.putString("stream",report.toString()+"APP_FAILURES=1\n");
            finish(Activity.RESULT_CANCELED,result);
        }
    }
}

