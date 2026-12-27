package com.vento.leakprobe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Separate, ordinary app UID. No VpnService, protect(), bindProcessToNetwork or privileged permission. */
public final class ProbeReceiver extends BroadcastReceiver {
    static final String TAG = "VentoLeakClient";
    // Visible to Vento's normal MAIN/LAUNCHER package queries, so the real
    // per-app routing selector can include or exclude this independent UID.
    public static final class ProbeHome extends android.app.Activity {
        private boolean started;
        @Override public void onCreate(android.os.Bundle state) {
            super.onCreate(state);android.widget.TextView label=new android.widget.TextView(this);
            label.setText("Disposable local leak QA client");setContentView(label);
        }
        @Override protected void onResume(){
            super.onResume();if(started)return;
            android.content.Intent source=getIntent();String phase=source.getStringExtra("longPhase");
            if(phase!=null&&phase.matches("[a-z0-9-]{1,28}")){
                started=true;
                android.content.Intent run=new android.content.Intent(this,LongProbeService.class)
                    .putExtra("phase",phase).putExtra("port",source.getIntExtra("port",39120)).putExtra("duration",source.getIntExtra("duration",30000));
                startForegroundService(run);
                new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(this::finish,500);
            }
        }
    }
    static boolean vpn(Context context) {
        try {
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            Network n = cm.getActiveNetwork();
            NetworkCapabilities c = n == null ? null : cm.getNetworkCapabilities(n);
            return c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (Exception e) { return false; }
    }
    static void event(Context c, String phase, String kind, int sequence, String outcome) {
        Log.i(TAG, "phase="+phase+" kind="+kind+" seq="+sequence+" vpn="+vpn(c)+" ms="+SystemClock.elapsedRealtime()+" "+outcome);
    }
    static byte[] query(String label, int id) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bytes);
        d.writeShort(id & 0xffff); d.writeShort(0x0100); d.writeShort(1);
        d.writeShort(0); d.writeShort(0); d.writeShort(0);
        for (String part : (label+".qa.test").split("\\.")) {
            byte[] p = part.getBytes(StandardCharsets.US_ASCII); d.writeByte(p.length); d.write(p);
        }
        d.writeByte(0); d.writeShort(1); d.writeShort(1); d.flush(); return bytes.toByteArray();
    }
    static void tcp(Context c, String phase, String host, int port, int seq, String kind) {
        byte[] data=("VLEAK|"+phase+"|"+kind+"|"+seq+"\n").getBytes(StandardCharsets.US_ASCII);
        event(c, phase, kind, seq, "send");
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getByName(host),port),400);
            s.setSoTimeout(400); s.getOutputStream().write(data); s.getOutputStream().flush();
            byte[] b=new byte[128]; int n=s.getInputStream().read(b);
            event(c,phase,kind,seq,n>0?"reply="+new String(b,0,n,StandardCharsets.US_ASCII).trim():"eof");
        } catch(Exception e) { event(c,phase,kind,seq,"blocked="+e.getClass().getSimpleName()); }
    }
    static void udp(Context c,String phase,String host,int port,int seq,String kind,boolean dns) {
        event(c,phase,kind,seq,"send");
        try (DatagramSocket s = new DatagramSocket()) {
            byte[] b=dns?query("vlk-"+phase+"-"+kind+"-"+seq,seq+1000):
                ("VLEAK|"+phase+"|"+kind+"|"+seq+"\n").getBytes(StandardCharsets.US_ASCII);
            s.setSoTimeout(400);
            s.send(new DatagramPacket(b,b.length,InetAddress.getByName(host),port));
            byte[] response=new byte[512]; DatagramPacket packet=new DatagramPacket(response,response.length);
            s.receive(packet);
            event(c,phase,kind,seq,dns?"dns-reply":"reply="+new String(response,0,packet.getLength(),StandardCharsets.US_ASCII).trim());
        } catch(Exception e) { event(c,phase,kind,seq,"blocked="+e.getClass().getSimpleName()); }
    }
    static void stickyTcp(Context c,String phase,String host,int port,long deadline,String kind){
        try(Socket s=new Socket()){
            s.connect(new InetSocketAddress(InetAddress.getByName(host),port),400);
            s.setSoTimeout(400);event(c,phase,kind,0,"old-connected");
            for(int seq=1;SystemClock.elapsedRealtime()<deadline;seq++){
                byte[] data=("VLEAK|"+phase+"|"+kind+"|"+seq+"\n").getBytes(StandardCharsets.US_ASCII);
                event(c,phase,kind,seq,"send");s.getOutputStream().write(data);s.getOutputStream().flush();
                byte[] b=new byte[128];int n=s.getInputStream().read(b);
                if(n<=0)break;
                event(c,phase,kind,seq,"reply="+new String(b,0,n,StandardCharsets.US_ASCII).trim());
                SystemClock.sleep(50);
            }
        }catch(Exception e){event(c,phase,kind,0,"old-closed="+e.getClass().getSimpleName());}
    }
    static void stickyUdp(Context c,String phase,String host,int port,long deadline,String kind){
        try(DatagramSocket s=new DatagramSocket()){
            s.connect(InetAddress.getByName(host),port);s.setSoTimeout(400);event(c,phase,kind,0,"old-connected");
            for(int seq=1;SystemClock.elapsedRealtime()<deadline;seq++){
                byte[] data=("VLEAK|"+phase+"|"+kind+"|"+seq+"\n").getBytes(StandardCharsets.US_ASCII);
                event(c,phase,kind,seq,"send");
                try{
                    s.send(new DatagramPacket(data,data.length));
                    byte[] response=new byte[128];DatagramPacket packet=new DatagramPacket(response,response.length);
                    s.receive(packet);event(c,phase,kind,seq,"reply="+new String(response,0,packet.getLength(),StandardCharsets.US_ASCII).trim());
                }catch(Exception e){event(c,phase,kind,seq,"blocked="+e.getClass().getSimpleName());}
                SystemClock.sleep(50);
            }
        }catch(Exception e){event(c,phase,kind,0,"old-closed="+e.getClass().getSimpleName());}
    }
    static void systemDns(Context c,String phase) {
        String label="vlk-"+phase+"-systemdns-"+SystemClock.elapsedRealtime()+".qa.test";
        event(c,phase,"systemdns",0,"send label="+label);
        try { InetAddress[] addresses=InetAddress.getAllByName(label); event(c,phase,"systemdns",0,"resolved="+addresses.length); }
        catch(Exception e){ event(c,phase,"systemdns",0,"blocked="+e.getClass().getSimpleName()); }
    }
    static void runPhase(Context app,String phase,int port,int duration,boolean sticky){
        Log.i(TAG,"BEGIN phase="+phase+" uid="+android.os.Process.myUid()+" ms="+SystemClock.elapsedRealtime()+" vpn="+vpn(app));
        ExecutorService threads=Executors.newFixedThreadPool(sticky?15:11);
        long deadline=SystemClock.elapsedRealtime()+duration;
        String[] kinds={"tcp4","udp4","dns4","tcp6","udp6","dns6","wantcp4","wanudp4","wantcp6","wanudp6"};
        for(String kind:kinds) threads.submit(()->{
            int seq=0; String host=kind.startsWith("wan")?(kind.endsWith("4")?"198.51.100.77":"2001:db8::77"):(kind.endsWith("4")?"10.0.2.2":"fec0::2");
            while(SystemClock.elapsedRealtime()<deadline){
                seq++;
                if(kind.contains("tcp"))tcp(app,phase,host,port,seq,kind);
                else udp(app,phase,host,port,seq,kind,kind.startsWith("dns"));
                SystemClock.sleep(50);
            }
        });
        if(sticky){
            threads.submit(()->stickyTcp(app,phase,"10.0.2.2",port,deadline,"stickytcp4"));
            threads.submit(()->stickyUdp(app,phase,"10.0.2.2",port,deadline,"stickyudp4"));
            threads.submit(()->stickyTcp(app,phase,"fec0::2",port,deadline,"stickytcp6"));
            threads.submit(()->stickyUdp(app,phase,"fec0::2",port,deadline,"stickyudp6"));
        }
        threads.submit(()->systemDns(app,phase));
        threads.shutdown();
        try { threads.awaitTermination(duration+1800L,TimeUnit.MILLISECONDS); } catch(InterruptedException ignored) {}
        threads.shutdownNow();
        Log.i(TAG,"END phase="+phase+" uid="+android.os.Process.myUid()+" ms="+SystemClock.elapsedRealtime()+" vpn="+vpn(app));
    }
    private static void ack(Context app,String pkg,String token,String phase,String stage){
        if(!"org.vento.xraylab.safety".equals(pkg)||token==null||!token.matches("[a-zA-Z0-9-]{20,60}"))return;
        app.sendBroadcast(new Intent("org.vento.leakprobe.PROBE_ACK").setPackage(pkg).putExtra("token",token).putExtra("phase",phase).putExtra("stage",stage));
    }
    @Override public void onReceive(Context context, Intent intent) {
        final Context app=context.getApplicationContext();
        final String phase=intent.getStringExtra("phase");
        final int port=intent.getIntExtra("port",39100);
        final int duration=Math.max(500,Math.min(6500,intent.getIntExtra("duration",1800)));
        final boolean sticky=intent.getBooleanExtra("sticky",false);
        final String ackPackage=intent.getStringExtra("ackPackage"),token=intent.getStringExtra("token");
        if (phase==null || !phase.matches("[a-z0-9-]{1,28}") || port<39100 || port>39130) return;
        final PendingResult pending=goAsync();
        new Thread(()->{
            try{ack(app,ackPackage,token,phase,"begin");runPhase(app,phase,port,duration,sticky);}finally{ack(app,ackPackage,token,phase,"end");pending.finish();}
        },"VentoLeakQA").start();
    }
}
