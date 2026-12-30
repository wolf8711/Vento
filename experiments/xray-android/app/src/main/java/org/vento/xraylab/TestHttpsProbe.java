package org.vento.xraylab;

import android.os.SystemClock;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.*;
import org.json.*;

/** A bounded HTTPS measurement through an authenticated, loopback-only Xray
 * worker. The caller must exclusively own that worker, check the physical
 * network before/after, and close it before starting a VPN. This class never
 * establishes a TUN, calls protect(), changes routing or falls back to direct. */
final class TestHttpsProbe {
    enum Method { GET, HEAD }
    private static final InetAddress LOOPBACK;
    static {try{LOOPBACK=InetAddress.getByAddress(new byte[]{127,0,0,1});}catch(UnknownHostException e){throw new AssertionError(e);}}
    private static final ScheduledExecutorService deadlines=Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"vento-https-probe-deadline");t.setDaemon(true);return t;});
    private static final SecureRandom random=new SecureRandom();
    static final class Credentials {
        final String username,password;
        private Credentials(String username,String password){this.username=username;this.password=password;}
        static Credentials create(){byte[] a=new byte[18],b=new byte[24];random.nextBytes(a);random.nextBytes(b);return new Credentials(hex(a),hex(b));}
        private static String hex(byte[] data){StringBuilder s=new StringBuilder();for(byte b:data)s.append(Character.forDigit((b&255)>>>4,16)).append(Character.forDigit(b&15,16));return s.toString();}
    }
    private static boolean onlyKeys(JSONObject o,String... allowed){
        if(o==null)return false;
        List<String> keys=Arrays.asList(allowed);
        for(Iterator<String> it=o.keys();it.hasNext();)if(!keys.contains(it.next()))return false;
        return true;
    }
    /** Exact single canonical leaf, using only TCP socket transports with
     * explicitly supported settings. XHTTP stream-one requires a single
     * explicit TCP ALPN; all other XHTTP modes, UDP, nested/alternate
     * destinations and untested combinations stay unmeasured. */
    static boolean eligible(TestProfiles.Row row){
        if(row==null||!TestNetworkRows.connectable(row))return false;
        TestProfiles.Profile p=row.profile;
        if(p.group!=null||p.dependencies.length()!=0)return false;
        JSONObject out=p.outbound,stream=out.optJSONObject("streamSettings"),settings=out.optJSONObject("settings");
        if(stream==null||settings==null)return false;
        String network=stream.optString("network"),protocol=out.optString("protocol");
        if(!Arrays.asList("vless","vmess","trojan","shadowsocks","socks","http").contains(protocol))return false;
        if(!"tcp".equals(network)){
            if(!"vless".equals(protocol)||!"tls".equals(stream.optString("security")))return false;
            if(!onlyKeys(settings,"address","port","id","encryption"))return false;
            if(!onlyKeys(stream,"network","security","tlsSettings",network+"Settings"))return false;
            JSONObject tls=stream.optJSONObject("tlsSettings");
            if(!onlyKeys(tls,"serverName","fingerprint","alpn","pinnedPeerCertSha256","verifyPeerCertByName","allowInsecure")||
                (tls.has("allowInsecure")&&!Boolean.FALSE.equals(tls.opt("allowInsecure"))))return false;
            JSONObject transport=stream.optJSONObject(network+"Settings");
            switch(network){
                case "ws":case "httpupgrade":
                    if(!onlyKeys(transport,"path","host"))return false;
                    break;
                case "grpc":
                    if(!onlyKeys(transport,"serviceName","multiMode")||transport.optBoolean("multiMode",false))return false;
                    break;
                case "xhttp":
                    // No split upload/download, extra settings, HTTP/3, or
                    // implicit negotiation. Keep a single endpoint witness.
                    if(!onlyKeys(transport,"path","host","mode")||!"stream-one".equals(transport.optString("mode")))return false;
                    JSONArray alpn=tls.optJSONArray("alpn");
                    if(alpn==null||alpn.length()!=1||!Arrays.asList("h2","http/1.1").contains(alpn.optString(0)))return false;
                    break;
                default:return false;
            }
        }
        if(out.has("proxySettings")||stream.has("sockopt"))return false;
        for(Iterator<String> keys=out.keys();keys.hasNext();)if(!Arrays.asList("protocol","tag","settings","streamSettings").contains(keys.next()))return false;
        return !settings.optString("address","").isEmpty()&&settings.optInt("port",0)>0&&settings.optInt("port",0)<=65535;
    }
    static JSONObject configuration(TestProfiles.Row row,InetAddress resolved,int localPort,Credentials auth)throws Exception{
        if(!eligible(row)||resolved==null||localPort<1024||localPort>65535||auth==null)throw new IllegalArgumentException("Ineligible probe profile");
        JSONObject out=new JSONObject(row.profile.outbound.toString());
        out.put("tag","probe-proxy");
        JSONObject settings=out.getJSONObject("settings"),stream=out.getJSONObject("streamSettings");
        String original=settings.getString("address");
        // Preserve the original TLS name before replacing a hostname with its
        // single authorized numeric endpoint. Never invent a REALITY SNI.
        String security=stream.optString("security","none");
        if("tls".equals(security)){
            JSONObject tls=stream.optJSONObject("tlsSettings");
            if(tls==null)throw new IllegalArgumentException("Unspecified TLS settings");
            if(tls.optString("serverName").isEmpty()&&!android.net.InetAddresses.isNumericAddress(original)){
                tls.put("serverName",original);
            }
        }else if("reality".equals(security)){
            JSONObject reality=stream.optJSONObject("realitySettings");
            if(reality==null||reality.optString("serverName").isEmpty())throw new IllegalArgumentException("Unspecified REALITY identity");
        }
        settings.put("address",resolved.getHostAddress());
        JSONObject inbound=new JSONObject().put("listen","127.0.0.1").put("port",localPort).put("protocol","socks").put("tag","probe-in")
            .put("settings",new JSONObject().put("auth","password").put("udp",false).put("accounts",new JSONArray().put(new JSONObject().put("user",auth.username).put("pass",auth.password))));
        JSONObject block=new JSONObject().put("protocol","blackhole").put("tag","probe-block");
        JSONObject rule=new JSONObject().put("type","field").put("inboundTag",new JSONArray().put("probe-in")).put("network","tcp").put("outboundTag","probe-proxy");
        return new JSONObject().put("log",new JSONObject().put("loglevel","none")).put("inbounds",new JSONArray().put(inbound))
            .put("outbounds",new JSONArray().put(block).put(out)).put("routing",new JSONObject().put("rules",new JSONArray().put(rule)));
    }
    static final class Target {
        final String host,path;final int port;final byte[] ipv4;
        Target(String host,int port,String path){
            if(host==null||host.length()>253||!host.matches("[A-Za-z0-9.-]+")||host.startsWith(".")||host.endsWith(".")||port<1||port>65535||path==null||!path.matches("/[A-Za-z0-9/_-]{0,127}"))throw new IllegalArgumentException("Invalid probe target");
            byte[] address=null;
            if(host.matches("[0-9.]+")){
                String[] parts=host.split("\\.",-1);if(parts.length!=4)throw new IllegalArgumentException("Invalid IPv4");
                address=new byte[4];for(int i=0;i<4;i++){int n=Integer.parseInt(parts[i]);if(n<0||n>255||!Integer.toString(n).equals(parts[i]))throw new IllegalArgumentException("Invalid IPv4");address[i]=(byte)n;}
            }
            this.host=host;this.port=port;this.path=path;this.ipv4=address;
        }
        static Target production(){return new Target("www.gstatic.com",443,"/generate_204");}
    }
    static final class Result {
        final boolean ok;final int ms;final String stage;final boolean cancelled;
        Result(boolean ok,int ms,String stage,boolean cancelled){this.ok=ok;this.ms=ms;this.stage=stage;this.cancelled=cancelled;}
    }
    /** Single-use control; cancellation closes only the owned loopback socket. */
    static final class Control {
        private final AtomicBoolean cancelled=new AtomicBoolean(),used=new AtomicBoolean();
        final AtomicBoolean requestSent=new AtomicBoolean();
        private final AtomicReference<Socket> socket=new AtomicReference<>();
        void cancel(){cancelled.set(true);close(socket.getAndSet(null));}
        private void bind(Socket s)throws IOException{
            socket.set(s);if(cancelled.get()){close(socket.getAndSet(null));throw new IOException("Cancelled");}
        }
        private void closeOwned(){close(socket.getAndSet(null));}
    }
    private static void close(Socket s){if(s!=null)try{s.close();}catch(IOException ignored){}}
    private static int remaining(long end)throws SocketTimeoutException{long left=end-SystemClock.elapsedRealtime();if(left<=0)throw new SocketTimeoutException("Probe deadline");return (int)Math.min(left,Integer.MAX_VALUE);}
    private static int u8(InputStream in)throws IOException{int b=in.read();if(b<0)throw new EOFException();return b;}
    private static void exact(InputStream in,int count)throws IOException{while(count-->0)u8(in);}
    private static void socks(Socket socket,Credentials auth,Target target,long end)throws IOException{
        InputStream in=socket.getInputStream();OutputStream out=socket.getOutputStream();socket.setSoTimeout(remaining(end));
        out.write(new byte[]{5,1,2});out.flush();if(u8(in)!=5||u8(in)!=2)throw new IOException("SOCKS authentication required");
        byte[] user=auth.username.getBytes(StandardCharsets.US_ASCII),pass=auth.password.getBytes(StandardCharsets.US_ASCII);
        out.write(1);out.write(user.length);out.write(user);out.write(pass.length);out.write(pass);out.flush();
        socket.setSoTimeout(remaining(end));if(u8(in)!=1||u8(in)!=0)throw new IOException("SOCKS authentication rejected");
        out.write(new byte[]{5,1,0});
        if(target.ipv4!=null){out.write(1);out.write(target.ipv4);}else{byte[] host=target.host.getBytes(StandardCharsets.US_ASCII);out.write(3);out.write(host.length);out.write(host);}
        out.write(target.port>>>8);out.write(target.port&255);out.flush();
        socket.setSoTimeout(remaining(end));if(u8(in)!=5||u8(in)!=0||u8(in)!=0)throw new IOException("SOCKS CONNECT failed");
        int atyp=u8(in);if(atyp==1)exact(in,4);else if(atyp==4)exact(in,16);else if(atyp==3)exact(in,u8(in));else throw new IOException("Bad SOCKS reply");exact(in,2);
    }
    static Result measure(int localPort,Credentials auth,Target target,Method method,Control control,int timeoutMs){
        return measure(localPort,auth,target,method,control,timeoutMs,(SSLSocketFactory)SSLSocketFactory.getDefault());
    }
    /** Fixture trust can be injected only by same-package code; production uses
     * the default system trust store and endpoint identity remains mandatory. */
    static Result measure(int localPort,Credentials auth,Target target,Method method,Control control,int timeoutMs,SSLSocketFactory factory){
        long start=SystemClock.elapsedRealtime(),end=start+timeoutMs;String stage="LOCAL";
        if(localPort<1024||localPort>65535||auth==null||target==null||method==null||control==null||factory==null||timeoutMs<100||timeoutMs>15000)return new Result(false,-1,"INVALID",false);
        if(!control.used.compareAndSet(false,true))return new Result(false,-1,"ALREADY_USED",control.cancelled.get());
        ScheduledFuture<?> timer=null;
        try(Socket raw=new Socket(Proxy.NO_PROXY)){
            control.bind(raw);timer=deadlines.schedule(control::closeOwned,timeoutMs,TimeUnit.MILLISECONDS);
            raw.connect(new InetSocketAddress(LOOPBACK,localPort),remaining(end));stage="SOCKS";socks(raw,auth,target,end);
            stage="TLS";
            try(SSLSocket tls=(SSLSocket)factory.createSocket(raw,target.host,target.port,true)){
                SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);
                tls.setSoTimeout(remaining(end));tls.startHandshake();
                if(!HttpsURLConnection.getDefaultHostnameVerifier().verify(target.host,tls.getSession()))throw new SSLPeerUnverifiedException("Endpoint identity");
                stage="HTTP";String host=target.host+(target.port==443?"":":"+target.port);
                tls.getOutputStream().write((method.name()+" "+target.path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nAccept: */*\r\n\r\n").getBytes(StandardCharsets.US_ASCII));tls.getOutputStream().flush();
                control.requestSent.set(true);
                InputStream in=tls.getInputStream();ByteArrayOutputStream header=new ByteArrayOutputStream();int last=0;
                while(header.size()<16384){tls.setSoTimeout(remaining(end));int b=u8(in);header.write(b);last=(last<<8)|b;if(last==0x0d0a0d0a)break;}
                if(last!=0x0d0a0d0a)throw new IOException("Oversize response");
                String[] lines=header.toString("US-ASCII").split("\r\n",-1);
                if(lines.length<3||!lines[0].matches("HTTP/1\\.[01] 204(?: .*)?"))return new Result(false,-1,"STATUS",control.cancelled.get());
                boolean length=false;
                for(int i=1;i<lines.length-2;i++){
                    int colon=lines[i].indexOf(':');if(colon<=0)throw new IOException("Invalid HTTP header");
                    String key=lines[i].substring(0,colon).trim(),value=lines[i].substring(colon+1).trim();
                    if(key.equalsIgnoreCase("Transfer-Encoding"))throw new IOException("Invalid 204 transfer encoding");
                    if(key.equalsIgnoreCase("Content-Length")){if(length||!value.equals("0"))throw new IOException("Invalid 204 length");length=true;}
                }
                if(control.cancelled.get()||SystemClock.elapsedRealtime()>=end)return new Result(false,-1,"CANCELLED_OR_TIMEOUT",control.cancelled.get());
                return new Result(true,(int)(SystemClock.elapsedRealtime()-start),"OK",false);
            }
        }catch(Exception e){return new Result(false,-1,stage,control.cancelled.get());}
        finally{if(timer!=null)timer.cancel(false);control.closeOwned();}
    }
}
