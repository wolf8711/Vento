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
            try(Socket socket=new Socket()){
                ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                Network net=cm.getActiveNetwork();
                NetworkCapabilities caps=net==null?null:cm.getNetworkCapabilities(net);
                vpn=caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                handle=net==null?0:net.getNetworkHandle();
                android.util.Log.i("VentoSplitPeer","SPLIT_PEER_START token="+token+" elapsed="+started+" handle="+handle+" vpn="+vpn);
                socket.connect(new InetSocketAddress("10.0.2.2",39130),4000);
                connected=android.os.SystemClock.elapsedRealtime();
                socket.setSoTimeout(4000);
                socket.getOutputStream().write((token+"\n").getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                response=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII)).readLine();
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
