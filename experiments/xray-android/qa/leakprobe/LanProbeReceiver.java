package com.vento.leakprobe;

import android.content.*;
import android.net.*;
import android.util.Base64;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

/** Independent ordinary app UID: real local proxy ingress, no product secrets in logs. */
public final class LanProbeReceiver extends BroadcastReceiver {
    private static final String PRODUCT="org.vento.xraylab.safety",HOST="lan-vpn.test";
    private static final int TARGET_PORT=18456;
    private static volatile boolean wifiDenied;
    private static final ThreadLocal<String> STEP=new ThreadLocal<>();
    private static void stage(String step){STEP.set(step);android.util.Log.i("VentoLanQA","step="+step);}
    private static void require(boolean ok)throws IOException{if(!ok)throw new IOException("fixture");}
    private static int u8(InputStream in)throws IOException{int b=in.read();if(b<0)throw new EOFException();return b;}
    private static void send(OutputStream out,int... bytes)throws IOException{for(int b:bytes)out.write(b);out.flush();}
    private static void ack(Context c,String token,String stage){
        android.util.Log.i("VentoLanQA","ack token="+token+" stage="+stage+" uid="+android.os.Process.myUid());
        c.sendBroadcast(new Intent("org.vento.leakprobe.LAN_ACK").setPackage(PRODUCT)
            .putExtra("token",token).putExtra("stage",stage).putExtra("uid",android.os.Process.myUid()));
    }
    private static Socket local(Context c,String host,int port)throws Exception{
        // This is a same-device ordinary UID, not another physical phone.
        // Android can deny explicit physical Network binding under allowBypass=false.
        // Bind the actual private interface source address and connect to the
        // actual local listener address using the normal kernel local route;
        // never use loopback, adb forward/reverse, or a bypass permission.
        InetAddress local=InetAddresses.parseNumericAddress(host);
        require(local instanceof Inet4Address&&local.isSiteLocalAddress());
        // QA-only first try available WiFi network directly to private peer;
        // never use it for the target HTTPS or DNS. If Android forbids it,
        // ordinary independent source-bound private local hairpin follows.
        ConnectivityManager manager=c.getSystemService(ConnectivityManager.class);
        if(manager!=null&&!wifiDenied)for(Network n:manager.getAllNetworks()){
            NetworkCapabilities caps=manager.getNetworkCapabilities(n);
            if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            Socket wifi=null;
            try{
                wifi=n.getSocketFactory().createSocket();
                wifi.connect(new InetSocketAddress(local,port),2000);
                require(local.equals(wifi.getLocalAddress())&&local.equals(wifi.getInetAddress()));
                wifi.setSoTimeout(3500);
                android.util.Log.i("VentoLanQA","wifi-private-connection uid="+android.os.Process.myUid()+" src="+local.getHostAddress());
                return wifi;
            }catch(Exception e){
                if(wifi!=null)try{wifi.close();}catch(IOException ignored){}
                android.util.Log.i("VentoLanQA","wifi-private-failed "+e.getClass().getSimpleName());wifiDenied=true;
            }
        }
        Socket s=new Socket();
        try{
            android.util.Log.i("VentoLanQA","step="+STEP.get()+" local-source-bind addr="+local.getHostAddress()+" port="+port);
            s.bind(new InetSocketAddress(local,0));
            s.connect(new InetSocketAddress(local,port),2500);
            require(local.equals(s.getLocalAddress())&&local.equals(s.getInetAddress()));
            android.util.Log.i("VentoLanQA","step="+STEP.get()+" local-connected");
            s.setSoTimeout(3500);return s;
        }catch(Exception e){try{s.close();}catch(IOException ignored){}throw e;}
    }
    private static void auth(Socket s,String user,String pass,boolean correct)throws Exception{
        InputStream in=s.getInputStream();OutputStream out=s.getOutputStream();
        send(out,5,1,2);require(u8(in)==5&&u8(in)==2);
        byte[] u=user.getBytes(StandardCharsets.US_ASCII),p=pass.getBytes(StandardCharsets.US_ASCII);
        out.write(1);out.write(u.length);out.write(u);out.write(p.length);out.write(p);out.flush();
        require(u8(in)==1);require(u8(in)==(correct?0:1));
    }
    private static int socksRequest(Socket s,String host,int cmd)throws Exception{
        OutputStream out=s.getOutputStream();InputStream in=s.getInputStream();
        byte[] b=host.getBytes(StandardCharsets.US_ASCII);
        out.write(new byte[]{5,(byte)cmd,0,3,(byte)b.length});out.write(b);out.write(TARGET_PORT>>8);out.write(TARGET_PORT&255);out.flush();
        require(u8(in)==5);int reply=u8(in);require(u8(in)==0);int type=u8(in);
        int n=type==1?4:type==4?16:type==3?u8(in):-1;require(n>=0);
        new DataInputStream(in).readFully(new byte[n+2]);return reply;
    }
    private static String line(InputStream in)throws IOException{
        StringBuilder b=new StringBuilder();int x=u8(in);
        while(x!=13){if(b.length()>2048)throw new IOException("line");b.append((char)x);x=u8(in);}
        require(u8(in)==10);return b.toString();
    }
    private static String basic(String user,String pass){return Base64.encodeToString((user+":"+pass).getBytes(StandardCharsets.US_ASCII),Base64.NO_WRAP);}
    private static int httpConnect(Socket s,String user,String pass,boolean duplicate)throws Exception{
        String a=basic(user,pass);
        String h="CONNECT "+HOST+":"+TARGET_PORT+" HTTP/1.1\r\nHost: "+HOST+":"+TARGET_PORT+"\r\nProxy-Authorization: Basic "+a+"\r\n"+(duplicate?"Proxy-Authorization: Basic "+a+"\r\n":"")+"\r\n";
        s.getOutputStream().write(h.getBytes(StandardCharsets.US_ASCII));s.getOutputStream().flush();
        String status=line(s.getInputStream());String[] fields=status.split(" ");
        for(int i=0;i<32;i++)if(line(s.getInputStream()).isEmpty())return Integer.parseInt(fields[1]);
        throw new IOException("headers");
    }
    private static SSLSocket tlsSocket(Socket raw,String certDer)throws Exception{
        java.security.cert.Certificate cert=CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(Base64.decode(certDer,Base64.DEFAULT)));
        KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null,null);trust.setCertificateEntry("fixture",cert);
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
        SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(null,tm.getTrustManagers(),null);
        SSLSocket s=(SSLSocket)ssl.getSocketFactory().createSocket(raw,HOST,TARGET_PORT,true);
        SSLParameters p=s.getSSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");s.setSSLParameters(p);
        s.startHandshake();return s;
    }
    private static void request(SSLSocket s,String path,int expected)throws Exception{
        s.getOutputStream().write(("GET "+path+" HTTP/1.1\r\nHost: "+HOST+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));s.getOutputStream().flush();
        require(line(s.getInputStream()).contains(" "+expected+" "));
        boolean marker=false;
        for(int i=0;i<32;i++){String h=line(s.getInputStream());if(h.isEmpty())break;if(h.equalsIgnoreCase("X-Vento-Lan-Fixture: yes"))marker=true;}
        require(marker);
    }
    private static void tls(Socket raw,String certDer)throws Exception{
        try(SSLSocket s=tlsSocket(raw,certDer)){request(s,"/lan-share-ok",204);}
    }
    private static void heldTls(Context c,Socket raw,String certDer,String token)throws Exception{
        try(SSLSocket s=tlsSocket(raw,certDer)){
            request(s,"/lan-hold",200);
            require(s.getInputStream().read()=='A'); // proves TLS through actual controlled peer
            ack(c,token,"ready");
            s.setSoTimeout(8000);boolean ended;
            try{ended=s.getInputStream().read()<0;}
            catch(SocketException|SSLException expected){ended=true;}
            require(ended); // timeout or eventual B is failure
        }
    }
    private static void negatives(Context c,String address,int port,String user,String pass)throws Exception{
        stage("no-auth");
        try(Socket s=local(c,address,port)){send(s.getOutputStream(),5,1,0);require(u8(s.getInputStream())==5&&u8(s.getInputStream())==255);}
        stage("wrong-password");try(Socket s=local(c,address,port)){auth(s,user,"wrong-password",false);}
        stage("udp-reject");try(Socket s=local(c,address,port)){auth(s,user,pass,true);require(socksRequest(s,HOST,3)==7);}
        stage("private-ip");try(Socket s=local(c,address,port)){auth(s,user,pass,true);require(socksRequest(s,"127.0.0.1",1)==2);}
        stage("private-dns");try(Socket s=local(c,address,port)){auth(s,user,pass,true);require(socksRequest(s,"lan-private.test",1)==2);}
        stage("http-wrong");try(Socket s=local(c,address,port)){require(httpConnect(s,user,"wrong-password",false)==407);}
        stage("http-duplicate");
        try(Socket s=local(c,address,port)){
            boolean closed=false;
            try{httpConnect(s,user,pass,true);}catch(EOFException|SocketException expected){closed=true;}
            require(closed);
        }
    }
    private static void good(Context c,String address,int port,String user,String pass,String cert)throws Exception{
        stage("socks-tls");try(Socket s=local(c,address,port)){auth(s,user,pass,true);require(socksRequest(s,HOST,1)==0);tls(s,cert);}
        stage("http-tls");try(Socket s=local(c,address,port)){require(httpConnect(s,user,pass,false)==200);tls(s,cert);}
    }
    private static void closed(Context c,String address,int port)throws Exception{
        boolean failed=false;
        try(Socket s=local(c,address,port)){}
        catch(Exception expected){failed=true;}
        require(failed);
    }
    @Override public void onReceive(Context context,Intent i){
        final Context c=context.getApplicationContext();
        String token=i.getStringExtra("token"),mode=i.getStringExtra("mode"),address=i.getStringExtra("address"),
            user=i.getStringExtra("user"),pass=i.getStringExtra("password"),cert=i.getStringExtra("certDer");
        int port=i.getIntExtra("port",-1);
        if(token==null||!token.matches("[a-zA-Z0-9-]{20,60}")||mode==null||address==null||port<1||port>65535)return;
        PendingResult result=goAsync();
        new Thread(()->{
            try{
                stage(mode);
                if("closed".equals(mode))closed(c,address,port);
                else{
                    require(user!=null&&pass!=null);
                    if("negative".equals(mode))negatives(c,address,port,user,pass);
                    else if("good".equals(mode))good(c,address,port,user,pass,cert);
                    else if("hold".equals(mode)||"hold-core".equals(mode)){
                        try(Socket s=local(c,address,port)){
                            auth(s,user,pass,true);require(socksRequest(s,HOST,1)==0);
                            heldTls(c,s,cert,token);
                        }
                        if(!"hold-core".equals(mode))closed(c,address,port);
                    }else throw new IOException("mode");
                }
                ack(c,token,"pass");
            }catch(Throwable e){
                android.util.Log.i("VentoLanQA","fail step="+STEP.get()+" class="+e.getClass().getSimpleName());
                ack(c,token,"fail");
            }
            finally{result.finish();}
        },"LanIndependentQA").start();
    }
}
