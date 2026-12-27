package com.vento.lanprobe;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.util.Log;
import android.os.SystemClock;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.*;
import java.util.Base64;

/** Disposable second UID using the actual selected physical Wi-Fi Network
 * ONLY to reach the LAN listener. Public TLS runs over that established proxy stream. */
public final class LanProbe extends BroadcastReceiver {
 static final String TAG="VentoLanProbe";
 static volatile boolean preferLocalSource=false;
 static void check(boolean b,String label)throws IOException {if(!b)throw new IOException(label);}
 static Socket local(Context c,String address,int port)throws Exception{
   Network chosen=null;
   ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
   for(Network n:cm.getAllNetworks()){
     NetworkCapabilities cap=cm.getNetworkCapabilities(n);
     if(cap!=null && cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)){
       chosen=n;break;
     }
   }
   InetAddress ip=InetAddress.getByName(address);
   check(ip.isSiteLocalAddress(),"Only local QA address");
   if(chosen!=null&&!preferLocalSource){
      Socket s=null;
      try{
        s=chosen.getSocketFactory().createSocket();
        s.connect(new InetSocketAddress(ip,port),2000);s.setSoTimeout(3000);
        Log.i(TAG,"LOCAL_CLIENT mode=wifi-network uid="+android.os.Process.myUid()+" interface="+cm.getLinkProperties(chosen).getInterfaceName()+" src="+s.getLocalAddress().getHostAddress());return s;
      }catch(Exception e){
        if(s!=null)try{s.close();}catch(IOException ignored){}
        Log.w(TAG,"LOCAL_WIFI_FAILED "+e.getClass().getSimpleName()+" "+e.getMessage());preferLocalSource=true;
      }
   }
   // Independent local-address hairpin control only. Never used for remote
   // destinations; public TLS still traverses authenticated proxy bytes.
   Socket s=new Socket();
   try{
     s.bind(new InetSocketAddress(ip,0));s.connect(new InetSocketAddress(ip,port),2000);s.setSoTimeout(3000);
     Log.i(TAG,"LOCAL_CLIENT mode=source-bound-hairpin uid="+android.os.Process.myUid()+" src="+s.getLocalAddress().getHostAddress());return s;
   }catch(Exception e){s.close();throw e;}
 }
 static int read(InputStream in)throws Exception{int b=in.read();if(b<0)throw new EOFException();return b;}
 static byte[] exactly(InputStream in,int n)throws Exception{byte[] b=new byte[n];new DataInputStream(in).readFully(b);return b;}
 static void send(OutputStream out,byte[] b)throws Exception{out.write(b);out.flush();}
 static void expect(InputStream in,int... b)throws Exception{for(int v:b)check(read(in)==v,"Unexpected proxy response");}
 static void auth(Socket s,String password,boolean yes)throws Exception{
  InputStream in=s.getInputStream();OutputStream out=s.getOutputStream();
  send(out,new byte[]{5,1,2});expect(in,5,2);
  byte[] u="vento".getBytes(StandardCharsets.US_ASCII),p=password.getBytes(StandardCharsets.US_ASCII);
  ByteArrayOutputStream data=new ByteArrayOutputStream();data.write(1);data.write(u.length);data.write(u);data.write(p.length);data.write(p);
  send(out,data.toByteArray());expect(in,1,yes?0:1);
 }
 static void command(Socket s,int cmd,String host,int port,int result)throws Exception {
  byte[] h=host.getBytes(StandardCharsets.US_ASCII);
  ByteArrayOutputStream b=new ByteArrayOutputStream();b.write(new byte[]{5,(byte)cmd,0,3,(byte)h.length});b.write(h);b.write(port>>8);b.write(port);
  byte[] request=b.toByteArray();
  if(cmd==2||cmd==3){send(s.getOutputStream(),java.util.Arrays.copyOfRange(request,0,3));Thread.sleep(60);send(s.getOutputStream(),java.util.Arrays.copyOfRange(request,3,request.length));}
  else send(s.getOutputStream(),request);
  InputStream in=s.getInputStream();
  expect(in,5,result,0);int type=read(in);
  if(type==1)exactly(in,4);else if(type==4)exactly(in,16);else if(type==3)exactly(in,read(in));else throw new IOException("ATYP");
  exactly(in,2);
 }
 static String headers(InputStream in)throws Exception{
  ByteArrayOutputStream out=new ByteArrayOutputStream();int matched=0;byte[] end={13,10,13,10};
  while(out.size()<8192 && matched<4){int b=read(in);out.write(b);matched=b==end[matched]?matched+1:b==13?1:0;}
  check(matched==4,"Headers too long");return out.toString("US-ASCII");
 }
 static void http(Socket s,String p,String authority,int expected)throws Exception{
  String basic=Base64.getEncoder().encodeToString(("vento:"+p).getBytes(StandardCharsets.US_ASCII));
  send(s.getOutputStream(),("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: Basic "+basic+"\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
  check(headers(s.getInputStream()).startsWith("HTTP/1.1 "+expected+" "),"HTTP CONNECT response");
 }
 static SSLSocket tls(Socket plain)throws Exception{
   SSLSocket ssl=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(plain,"example.com",443,true);
   SSLParameters params=ssl.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");ssl.setSSLParameters(params);
   ssl.setSoTimeout(4000);ssl.startHandshake();return ssl;
 }
 static void https(Socket plain,String kind)throws Exception{
  try(SSLSocket ssl=tls(plain)){
   send(ssl.getOutputStream(),("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nUser-Agent: Vento-LAN-QA/1.0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
   check(headers(ssl.getInputStream()).startsWith("HTTP/1.1 200"),"HTTPS HTTP200");
   byte[] b=new byte[512];int n=ssl.getInputStream().read(b);check(n>0,"HTTPS response bytes");
   Log.i(TAG,"HTTPS_PASS kind="+kind+" http=200 bytes="+n);
  }
 }
 static void run(Context c,String ip,int port,String pw,String mode)throws Exception{
  if("bind-check".equals(mode)||"bind-check-exclusive".equals(mode)){
    InetAddress local=InetAddress.getByName(ip);check(local.isSiteLocalAddress(),"Only local QA address");
    boolean reuse="bind-check-exclusive".equals(mode);
    try(ServerSocket server=new ServerSocket()){
      server.setReuseAddress(reuse);server.bind(new InetSocketAddress(local,port));
      Log.i(TAG,"BIND_CONTROL_OK reuse="+reuse);
    }catch(BindException e){
      Log.i(TAG,"BIND_CONTROL_FAIL reuse="+reuse+" detail="+e.getMessage());
    }return;
  }
  if("closed".equals(mode)){
    try(Socket s=local(c,ip,port)){throw new IOException("Unexpected listener");}
    catch(ConnectException|SocketTimeoutException expected){Log.i(TAG,"LISTENER_CLOSED_PASS");return;}
  }
  if("hold".equals(mode)){
    try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,1,"example.com",443,0);
      try(SSLSocket ssl=tls(s)){ssl.setSoTimeout(7500);Log.i(TAG,"HOLD_READY ms="+SystemClock.elapsedRealtime());
        try{int n=ssl.getInputStream().read();check(n<0,"Unexpected bytes");}
        catch(SocketTimeoutException e){throw new IOException("Held socket not closed",e);}
        catch(SocketException|SSLException expected){}
        Log.i(TAG,"HOLD_CLOSED_PASS ms="+SystemClock.elapsedRealtime());
      }
    }return;
  }
  Log.i(TAG,"CHECK NOAUTH");
  try(Socket s=local(c,ip,port)){send(s.getOutputStream(),new byte[]{5,1,0});expect(s.getInputStream(),5,255);}
  Log.i(TAG,"CHECK BAD_PASSWORD");
  try(Socket s=local(c,ip,port)){auth(s,"wrong-password",false);}
  Log.i(TAG,"CHECK UDP_DENY_FRAGMENTED");
  try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,3,"example.com",443,7);}
  Log.i(TAG,"CHECK BIND_DENY_FRAGMENTED");
  try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,2,"example.com",443,7);}
  Log.i(TAG,"CHECK METADATA_DENY");
  try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,1,"169.254.169.254",80,2);}
  Log.i(TAG,"CHECK LOCALHOST_DENY");
  try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,1,"localhost",443,2);}
  Log.i(TAG,"CHECK HTTP_BAD_PASSWORD");
  try(Socket s=local(c,ip,port)){http(s,"wrong-password","example.com:443",407);}
  Log.i(TAG,"CHECK HTTP_PRIVATE_DENY");
  try(Socket s=local(c,ip,port)){http(s,pw,"127.0.0.1:80",403);}
  Log.i(TAG,"CHECK HTTP_GET_DENY");
  try(Socket s=local(c,ip,port)){send(s.getOutputStream(),"GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII));check(headers(s.getInputStream()).startsWith("HTTP/1.1 405"),"non CONNECT accepted");}
  Log.i(TAG,"AUTH_DENY_PRIVATE_UDP_BIND_GET_PASS checks=9");
  Log.i(TAG,"CHECK SOCKS_PUBLIC_TLS");
  try(Socket s=local(c,ip,port)){auth(s,pw,true);command(s,1,"example.com",443,0);https(s,"SOCKS5");}
  Log.i(TAG,"CHECK HTTP_PUBLIC_TLS");
  try(Socket s=local(c,ip,port)){http(s,pw,"example.com:443",200);https(s,"HTTP_CONNECT");}
 }
 @Override public void onReceive(Context context,Intent intent) {
   final Context c=context.getApplicationContext();final String ip=intent.getStringExtra("ip"),pw=intent.getStringExtra("pw"),mode=intent.getStringExtra("mode");
   final int port=intent.getIntExtra("port",10809);
   if(ip==null||mode==null||port!=10809)return;
   final PendingResult pending=goAsync();
   new Thread(()->{
     try{run(c,ip,port,pw==null?"":pw,mode);Log.i(TAG,"LAN_QA_PASS mode="+mode);}
     catch(Throwable e){Log.e(TAG,"LAN_QA_FAIL mode="+mode+" error="+e.getClass().getSimpleName()+" detail="+(e.getMessage()==null?"none":e.getMessage().replace(pw==null||pw.isEmpty()?"[no-credential]":pw,"[redacted]")));}
     finally{pending.finish();}
   },"LAN-independent-QA").start();
 }
}
