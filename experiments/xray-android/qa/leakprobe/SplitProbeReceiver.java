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
            try(Socket socket=new Socket()){
                ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
                Network net=cm.getActiveNetwork();
                NetworkCapabilities caps=net==null?null:cm.getNetworkCapabilities(net);
                vpn=caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                socket.connect(new InetSocketAddress("10.0.2.2",39130),4000);
                socket.setSoTimeout(4000);
                socket.getOutputStream().write((token+"\n").getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                response=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII)).readLine();
            }catch(Exception e){response="error:"+e.getClass().getSimpleName();}
            finally{
                context.sendBroadcast(new Intent("org.vento.leakprobe.SPLIT_ACK").setPackage(ack)
                    .putExtra("token",token).putExtra("uid",android.os.Process.myUid()).putExtra("vpn",vpn).putExtra("response",response));
                pending.finish();
            }
        },"Vento-QA-Split").start();
    }
}
