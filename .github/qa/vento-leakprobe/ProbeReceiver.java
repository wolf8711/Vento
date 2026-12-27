package com.vento.leakprobe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;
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
        @Override public void onCreate(android.os.Bundle state) {
            super.onCreate(state); android.widget.TextView label=new android.widget.TextView(this);
            label.setText("Disposable local leak QA client"); setContentView(label);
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
    static void transport(Context context, String phase) {
        try {
            ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
            Network active=cm.getActiveNetwork();
            for(Network n:cm.getAllNetworks()) {
                NetworkCapabilities c=cm.getNetworkCapabilities(n);
                if(c==null) continue;
                LinkProperties p=cm.getLinkProperties(n);
                Log.i(TAG,"TRANSPORT phase="+phase+" handle="+n+" active="+n.equals(active)+
                    " vpn="+c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)+
                    " wifi="+c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)+
                    " cell="+c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)+
                    " internet="+c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)+
                    " validated="+c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)+
                    " interface="+(p==null?"null":p.getInterfaceName()));
            }
        } catch(Exception e) { Log.e(TAG,"TRANSPORT_ERROR phase="+phase+" "+e.getClass().getName()); }
    }
    static void publicHttps(Context c,String phase) {
        long start=SystemClock.elapsedRealtime();
        event(c,phase,"publicdns",0,"send host=example.com");
        try {
            InetAddress[] addresses=InetAddress.getAllByName("example.com");
            event(c,phase,"publicdns",0,"resolved="+addresses.length);
        } catch(Exception e) {
            event(c,phase,"publicdns",0,"blocked="+e.getClass().getSimpleName());
        }
        HttpsURLConnection conn=null;
        event(c,phase,"publichttps",0,"send host=example.com");
        try {
            conn=(HttpsURLConnection)new URL("https://example.com/").openConnection();
            conn.setInstanceFollowRedirects(false); conn.setConnectTimeout(2500); conn.setReadTimeout(2500);
            conn.setRequestProperty("User-Agent","Vento-Independent-QA/1.0");
            int status=conn.getResponseCode();
            byte[] data=new byte[512]; int n;
            try(java.io.InputStream in=conn.getInputStream()){n=in.read(data);}
            event(c,phase,"publichttps",0,"http="+status+" bytes="+n+" total_ms="+(SystemClock.elapsedRealtime()-start));
        } catch(Exception e) { event(c,phase,"publichttps",0,"blocked="+e.getClass().getSimpleName()+" total_ms="+(SystemClock.elapsedRealtime()-start)); }
        finally { if(conn!=null)conn.disconnect(); }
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
    static void systemDns(Context c,String phase) {
        String label="vlk-"+phase+"-systemdns-"+SystemClock.elapsedRealtime()+".qa.test";
        event(c,phase,"systemdns",0,"send label="+label);
        try { InetAddress[] addresses=InetAddress.getAllByName(label); event(c,phase,"systemdns",0,"resolved="+addresses.length); }
        catch(Exception e){ event(c,phase,"systemdns",0,"blocked="+e.getClass().getSimpleName()); }
    }
    @Override public void onReceive(Context context, Intent intent) {
        final Context app=context.getApplicationContext();
        final String phase=intent.getStringExtra("phase");
        final int port=intent.getIntExtra("port",39100);
        final int duration=Math.max(500,Math.min(6500,intent.getIntExtra("duration",1800)));
        if (phase==null || !phase.matches("[a-z0-9-]{1,28}") || port<39100 || port>39130) return;
        if(intent.getBooleanExtra("networkOnly",false)) { transport(app,phase); return; }
        final boolean realHttps=intent.getBooleanExtra("publicHttps",false);
        final PendingResult pending=goAsync();
        new Thread(()->{
            Log.i(TAG,"BEGIN phase="+phase+" uid="+android.os.Process.myUid()+" ms="+SystemClock.elapsedRealtime()+" vpn="+vpn(app));
            transport(app,phase);
            ExecutorService threads=Executors.newFixedThreadPool(12);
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
            threads.submit(()->systemDns(app,phase));
            if(realHttps)threads.submit(()->publicHttps(app,phase));
            threads.shutdown();
            try { threads.awaitTermination(duration+(realHttps?5500L:1100L),TimeUnit.MILLISECONDS); } catch(InterruptedException ignored) {}
            threads.shutdownNow();
            transport(app,phase+"-end");
            Log.i(TAG,"END phase="+phase+" uid="+android.os.Process.myUid()+" ms="+SystemClock.elapsedRealtime()+" vpn="+vpn(app));
            pending.finish();
        },"VentoLeakQA").start();
    }
}
