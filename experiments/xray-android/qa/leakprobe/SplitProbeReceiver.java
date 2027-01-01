package com.vento.leakprobe;

import android.content.*;
import android.net.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

/** Separate UID test process; only the fixed disposable peer and nonce grammar. */
public final class SplitProbeReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context,Intent request){
        String token=request.getStringExtra("token"),ack=request.getStringExtra("ackPackage");
        if(token==null||!token.matches("[0-9a-f]{32}")||!"org.vento.xraylab.safety".equals(ack))return;
        if(!android.os.Build.HARDWARE.contains("ranchu")&&!android.os.Build.HARDWARE.contains("goldfish"))return;
        PendingResult pending=goAsync();
        new Thread(()->{
            String response="";
            boolean vpn=false;
            long started=android.os.SystemClock.elapsedRealtime(),connected=-1,handle=0,afterHandle=0;
            String socketError="";
            try{
                if(!request.hasExtra("expectedVpn"))throw new IllegalArgumentException("Expected route absent");
                boolean expected=request.getBooleanExtra("expectedVpn",false);
                ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                long admittedAt=android.os.SystemClock.elapsedRealtime();
                long deadline=admittedAt+2000;
                long last=0;
                int stable=0;
                // The independent UID receives its default-network change asynchronously.
                // This is a read-only admission wait, not a payload retry or route override.
                while(android.os.SystemClock.elapsedRealtime()<deadline){
                    Network candidate=cm.getActiveNetwork();
                    NetworkCapabilities caps=candidate==null?null:cm.getNetworkCapabilities(candidate);
                    vpn=caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                    handle=candidate==null?0:candidate.getNetworkHandle();
                    if(caps!=null&&handle!=0&&vpn==expected){
                        stable=handle==last?stable+1:1;
                        last=handle;
                        if(stable>=3)break;
                    }else{stable=0;last=0;}
                    Thread.sleep(50);
                }
                if(stable<3)throw new IOException("Expected independent UID default not published");
                Network current=cm.getActiveNetwork();
                NetworkCapabilities currentCaps=current==null?null:cm.getNetworkCapabilities(current);
                if(current==null||current.getNetworkHandle()!=handle||currentCaps==null||
                    currentCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)!=expected)
                    throw new IOException("Independent default changed before payload");
                started=android.os.SystemClock.elapsedRealtime();
                android.util.Log.i("VentoSplitPeer","SPLIT_PEER_READY token="+token+" handle="+handle+" vpn="+vpn+" observations="+stable+" wait_ms="+(started-admittedAt));
                try(Socket socket=new Socket()){
                android.util.Log.i("VentoSplitPeer","SPLIT_PEER_START token="+token+" elapsed="+started+" handle="+handle+" vpn="+vpn);
                socket.connect(new InetSocketAddress("10.0.2.2",39130),4000);
                connected=android.os.SystemClock.elapsedRealtime();
                socket.setSoTimeout(4000);
                socket.getOutputStream().write((token+"\n").getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                response=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII)).readLine();
                }
            }catch(Exception e){response="error:"+e.getClass().getSimpleName();socketError=String.valueOf(e.getMessage());}
            finally{
                Network after=context.getSystemService(ConnectivityManager.class).getActiveNetwork();
                afterHandle=after==null?0:after.getNetworkHandle();
                android.util.Log.i("VentoSplitPeer","SPLIT_PEER_END token="+token+" started="+started+" connected="+connected+" ended="+android.os.SystemClock.elapsedRealtime()+" handle="+handle+" after="+afterHandle+" error="+socketError);
                context.sendBroadcast(new Intent("org.vento.leakprobe.SPLIT_ACK").setPackage(ack)
                    .putExtra("token",token).putExtra("uid",android.os.Process.myUid()).putExtra("vpn",vpn).putExtra("response",response).putExtra("started",started).putExtra("connected",connected).putExtra("ended",android.os.SystemClock.elapsedRealtime()).putExtra("network",handle).putExtra("afterNetwork",afterHandle));
                pending.finish();
            }
        },"Vento-QA-Split").start();
    }
}

