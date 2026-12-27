package org.vento.xraylab;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.LinkAddress;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.system.ErrnoException;
import android.system.StructPollfd;
import android.system.StructTimeval;
import android.util.Base64;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Consumer;

/** Opt-in local TCP proxy. Only the authenticated ingress is local; every
 * destination lookup/connection is bound to the exact verified VPN Network. */
final class TestLanShare implements Closeable {
    static final String USER="vento";
    private static final int CLIENTS=4, HANDSHAKE_MS=6000, CONNECT_MS=6000, IDLE_MS=60000;
    interface Lease {
        Network network();
        boolean current();
        boolean coreRunning();
        /** Only listener and accepted same-LAN ingress FDs; never upstream. */
        boolean protectIngress(FileDescriptor fd);
        InetAddress[] resolve(String host)throws IOException;
        Socket newSocket()throws IOException;
    }
    static final class Endpoint {
        final String iface;
        final Inet4Address address;
        final int prefix,index;
        final ConnectivityManager manager;
        final Network wifi;
        Endpoint(String iface,Inet4Address address,int prefix,int index,ConnectivityManager manager,Network wifi){
            this.iface=iface;this.address=address;this.prefix=prefix;this.index=index;this.manager=manager;this.wifi=wifi;
        }
        String label(){return iface+" · "+address.getHostAddress()+"/"+prefix;}
        boolean sameIdentity(Endpoint other){
            return other!=null&&iface.equals(other.iface)&&address.equals(other.address)&&prefix==other.prefix
                &&index==other.index&&Objects.equals(wifi,other.wifi);
        }
        boolean present(){
            try{
                NetworkInterface n=NetworkInterface.getByName(iface);
                if(n==null||!n.isUp()||n.isLoopback()||n.getIndex()!=index)return false;
                if(wifi!=null){
                    NetworkCapabilities caps=manager.getNetworkCapabilities(wifi);
                    LinkProperties links=manager.getLinkProperties(wifi);
                    if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            ||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||links==null
                            ||!iface.equals(links.getInterfaceName()))return false;
                    boolean match=false;
                    for(LinkAddress a:links.getLinkAddresses())if(address.equals(a.getAddress())&&prefix==a.getPrefixLength()){match=true;break;}
                    if(!match)return false;
                }
                for(InterfaceAddress a:n.getInterfaceAddresses())
                    if(address.equals(a.getAddress())&&a.getNetworkPrefixLength()==prefix)return true;
            }catch(Exception ignored){}
            return false;
        }
        boolean contains(InetAddress remote){
            return remote instanceof Inet4Address&&private4(remote)&&samePrefix(address,remote,prefix);
        }
    }
    static final class Info {
        final Endpoint endpoint;
        final int port;
        final String user,password;
        Info(Endpoint endpoint,int port,String password){this.endpoint=endpoint;this.port=port;this.user=USER;this.password=password;}
    }
    static List<Endpoint> endpoints(Context c){
        ArrayList<Endpoint> found=new ArrayList<>();
        HashMap<String,Network> wifi=new HashMap<>();
        try{
            ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
            if(cm!=null)for(Network n:cm.getAllNetworks()){
                NetworkCapabilities caps=cm.getNetworkCapabilities(n);
                LinkProperties links=cm.getLinkProperties(n);
                if(caps!=null&&caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&links!=null&&links.getInterfaceName()!=null)
                    wifi.put(links.getInterfaceName(),n);
            }
            Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();
            if(all==null)return found;
            while(all.hasMoreElements()){
                NetworkInterface n=all.nextElement();
                String name=n.getName();
                // Hotspot SoftAP names can be absent from ConnectivityManager's
                // default network list. Never select modem, VPN or arbitrary interfaces.
                if(!wifi.containsKey(name)&&!name.matches("(?i)(wlan|swlan|ap|softap|wifi)[0-9]+"))continue;
                if(!n.isUp()||n.isLoopback())continue;
                for(InterfaceAddress a:n.getInterfaceAddresses()){
                    InetAddress ip=a.getAddress();int p=a.getNetworkPrefixLength();
                    if(ip instanceof Inet4Address&&private4(ip)&&p>=8&&p<=30
                            &&!ip.getHostAddress().equals("10.78.0.2"))
                        found.add(new Endpoint(name,(Inet4Address)ip,p,n.getIndex(),cm,wifi.get(name)));
                }
            }
        }catch(Exception ignored){}
        found.sort(Comparator.comparing(Endpoint::label));
        return found;
    }
    private static boolean private4(InetAddress ip){
        if(!(ip instanceof Inet4Address))return false;
        byte[] b=ip.getAddress();int a=b[0]&255,d=b[1]&255;
        return a==10||a==172&&d>=16&&d<=31||a==192&&d==168;
    }
    private static boolean samePrefix(InetAddress a,InetAddress b,int bits){
        byte[] x=a.getAddress(),y=b.getAddress();
        if(x.length!=y.length||bits<0||bits>x.length*8)return false;
        for(int i=0;i<bits/8;i++)if(x[i]!=y[i])return false;
        int remain=bits%8;
        return remain==0||((x[bits/8]^y[bits/8])&(0xff<<(8-remain)))==0;
    }
    // Reject special-use and local destinations even when DNS returns them.
    static boolean publicDestination(InetAddress ip){
        if(ip==null||ip.isAnyLocalAddress()||ip.isLoopbackAddress()||ip.isLinkLocalAddress()
                ||ip.isSiteLocalAddress()||ip.isMulticastAddress())return false;
        byte[] b=ip.getAddress();
        int a=b[0]&255,d=b[1]&255,e=b[2]&255,h=b[3]&255;
        if(ip instanceof Inet4Address){
            if(private4(ip)||a==0||a==127||a==169&&d==254||a==100&&d>=64&&d<=127
                    ||a==192&&d==0&&(e==0||e==2)||a==192&&d==88&&e==99
                    ||a==198&&(d==18||d==19)||a==198&&d==51&&e==100
                    ||a==203&&d==0&&e==113||a>=224)return false;
        }else if(ip instanceof Inet6Address){
            if((a&0xe0)!=0x20||((Inet6Address)ip).getScopeId()!=0
                    ||a==0x20&&d==1&&(e<=1||e==0x0d&&h==0xb8)
                    ||a==0x20&&d==2||a==0x3f&&(d&0xf0)==0xf0)return false;
        }else return false;
        // A globally addressed local LAN is still local. Reject every on-link
        // subnet, including Ethernet/IPv6, not only RFC1918 addresses.
        try{
            Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();
            if(all==null)return false;
            while(all.hasMoreElements()){
                NetworkInterface ni=all.nextElement();
                for(InterfaceAddress link:ni.getInterfaceAddresses()){
                    InetAddress local=link.getAddress();int p=link.getNetworkPrefixLength();
                    if(ip.equals(local)||p>0&&samePrefix(ip,local,p))return false;
                }
            }
        }catch(Exception e1){return false;}
        return true;
    }
    private final Lease lease;
    private final Endpoint endpoint;
    private final FileDescriptor server;
    private final Info info;
    private final byte[] password, basic;
    private final AtomicBoolean closed=new AtomicBoolean(false);
    private final Set<Socket> sockets=ConcurrentHashMap.newKeySet();
    private final Set<Ingress> clients=ConcurrentHashMap.newKeySet();
    private final Consumer<TestLanShare> onClosed;
    private final ThreadPoolExecutor handlers=pool(CLIENTS,"lan-client",0), relays=pool(CLIENTS,"lan-relay",0), dns=pool(2,"lan-dns",2);
    private Thread acceptThread, watchThread;
    private ConnectivityManager.NetworkCallback wifiCallback,defaultCallback;
    private final AtomicBoolean wifiRegistered=new AtomicBoolean(),defaultRegistered=new AtomicBoolean();
    private static ThreadPoolExecutor pool(int n,String name,int queued){
        BlockingQueue<Runnable> q=queued==0?new SynchronousQueue<>():new ArrayBlockingQueue<>(queued);
        return new ThreadPoolExecutor(n,n,30,TimeUnit.SECONDS,q,r->{Thread t=new Thread(r,name);t.setDaemon(true);return t;});
    }
    private TestLanShare(Lease lease,Endpoint endpoint,Consumer<TestLanShare> onClosed)throws IOException{
        this.lease=lease;this.endpoint=endpoint;this.onClosed=onClosed;
        if(!lease.current()||!endpoint.present()||!lease.coreRunning())throw new IOException("route");
        byte[] entropy=new byte[18];new SecureRandom().nextBytes(entropy);
        String secret=Base64.encodeToString(entropy,Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING);
        Arrays.fill(entropy,(byte)0);
        password=secret.getBytes(StandardCharsets.US_ASCII);
        basic=(USER+":"+secret).getBytes(StandardCharsets.US_ASCII);
        FileDescriptor bound=null;
        try{
            bound=Os.socket(OsConstants.AF_INET,OsConstants.SOCK_STREAM,OsConstants.IPPROTO_TCP);
            if(!lease.current()||!endpoint.present()||!lease.protectIngress(bound))throw new IOException("bind");
            // Exclusive TCP listener; SO_REUSEADDR only, never SO_REUSEPORT.
            Os.setsockoptInt(bound,OsConstants.SOL_SOCKET,OsConstants.SO_REUSEADDR,1);
            Os.bind(bound,endpoint.address,0);
            Os.listen(bound,CLIENTS*2);
            Os.setsockoptTimeval(bound,OsConstants.SOL_SOCKET,OsConstants.SO_RCVTIMEO,StructTimeval.fromMillis(250));
            InetSocketAddress local=(InetSocketAddress)Os.getsockname(bound);
            if(!endpoint.address.equals(local.getAddress())||local.getPort()==0||!lease.current()||!endpoint.present())
                throw new IOException("bind");
            server=bound;info=new Info(endpoint,local.getPort(),secret);
        }catch(Exception|LinkageError e){closeFd(bound);throw new IOException("bind",e);}
    }
    static TestLanShare create(Lease lease,Endpoint endpoint,Consumer<TestLanShare> onClosed)throws IOException{
        return new TestLanShare(lease,endpoint,onClosed);
    }
    Info info(){return closed.get()?null:info;}
    boolean current(){return !closed.get()&&lease.current();}
    private boolean valid(){return current()&&endpoint.present();}
    void start(){
        if(!valid()||endpoint.manager==null){close();return;}
        // Passive observers complement the interface-index/address poll. A
        // new Wi-Fi Network handle with the same address is not the same LAN.
        wifiCallback=new ConnectivityManager.NetworkCallback(){
            @Override public void onLost(Network n){
                if(endpoint.wifi==null||endpoint.wifi.equals(n))close();
            }
            @Override public void onLinkPropertiesChanged(Network n,LinkProperties links){
                if((endpoint.wifi==null||endpoint.wifi.equals(n))&&!valid())close();
            }
        };
        defaultCallback=new ConnectivityManager.NetworkCallback(){
            @Override public void onLost(Network n){if(lease.network().equals(n))close();}
            @Override public void onAvailable(Network n){if(!current())close();}
            @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities caps){if(!current())close();}
            @Override public void onLinkPropertiesChanged(Network n,LinkProperties links){if(!current())close();}
        };
        try{
            endpoint.manager.registerNetworkCallback(new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(),wifiCallback);
            wifiRegistered.set(true);
            if(closed.get()){unregister(wifiCallback,wifiRegistered);return;}
            endpoint.manager.registerDefaultNetworkCallback(defaultCallback);
            defaultRegistered.set(true);
            if(closed.get()){unregister(defaultCallback,defaultRegistered);return;}
        }catch(RuntimeException e){close();return;}
        acceptThread=new Thread(this::acceptLoop,"lan-accept");
        watchThread=new Thread(()->{
            long nextCore=SystemClock.elapsedRealtime()+2000;
            try{while(!closed.get()){
                if(!valid()){close();return;}
                long now=SystemClock.elapsedRealtime();
                if(now>=nextCore){
                    if(!lease.coreRunning()){close();return;}
                    nextCore=SystemClock.elapsedRealtime()+2000;
                }
                SystemClock.sleep(300);
            }}
            finally{if(!closed.get())close();}
        },"lan-watch");
        acceptThread.setDaemon(true);watchThread.setDaemon(true);
        acceptThread.start();watchThread.start();
    }
    private boolean track(Socket s){
        if(closed.get()){quiet(s);return false;}
        sockets.add(s);
        if(closed.get()){remove(s);return false;}
        return true;
    }
    private void remove(Socket s){sockets.remove(s);quiet(s);}
    private static void quiet(Closeable s){if(s!=null)try{s.close();}catch(IOException ignored){}}
    private static void closeFd(FileDescriptor fd){
        if(fd==null)return;
        try{Os.shutdown(fd,OsConstants.SHUT_RDWR);}catch(Exception ignored){}
        try{Os.close(fd);}catch(Exception ignored){}
    }
    private static IOException io(ErrnoException e){
        if(e.errno==OsConstants.EAGAIN||e.errno==OsConstants.ETIMEDOUT)return new SocketTimeoutException("LAN timeout");
        return new IOException("LAN socket",e);
    }
    // This descriptor has no connect method. It can only read/write from the
    // accepted private-subnet peer, which was checked before protectIngress.
    private static final class Ingress implements Closeable {
        private final FileDescriptor fd;
        private final AtomicBoolean ended=new AtomicBoolean();
        Ingress(FileDescriptor fd){this.fd=fd;}
        boolean isClosed(){return ended.get();}
        void setSoTimeout(int ms)throws IOException{
            try{
                Os.setsockoptTimeval(fd,OsConstants.SOL_SOCKET,OsConstants.SO_RCVTIMEO,StructTimeval.fromMillis(ms));
                Os.setsockoptTimeval(fd,OsConstants.SOL_SOCKET,OsConstants.SO_SNDTIMEO,StructTimeval.fromMillis(4000));
            }catch(ErrnoException e){throw io(e);}
        }
        final InputStream input=new InputStream(){
            @Override public int read()throws IOException{byte[] one=new byte[1];return read(one,0,1)<0?-1:one[0]&255;}
            @Override public int read(byte[] b,int off,int len)throws IOException{
                if(len==0)return 0;
                try{int n=Os.read(fd,b,off,len);return n==0?-1:n;}
                catch(ErrnoException e){throw io(e);}
                catch(java.io.InterruptedIOException e){throw e;}
            }
        };
        final OutputStream output=new OutputStream(){
            @Override public void write(int b)throws IOException{write(new byte[]{(byte)b});}
            @Override public void write(byte[] b,int off,int len)throws IOException{
                int written=0;
                while(written<len){
                    try{int n=Os.write(fd,b,off+written,len-written);if(n<=0)throw new IOException("LAN write");written+=n;}
                    catch(ErrnoException e){throw io(e);}
                    catch(java.io.InterruptedIOException e){throw e;}
                }
            }
        };
        @Override public void close(){if(ended.compareAndSet(false,true))closeFd(fd);}
    }
    private boolean track(Ingress c){
        if(closed.get()){quiet(c);return false;}
        clients.add(c);
        if(closed.get()){remove(c);return false;}
        return true;
    }
    private void remove(Ingress c){clients.remove(c);quiet(c);}
    private void acceptLoop(){
        try{
            while(valid()){
                StructPollfd poll=new StructPollfd();poll.fd=server;poll.events=(short)OsConstants.POLLIN;
                if(Os.poll(new StructPollfd[]{poll},250)<=0||(poll.revents&OsConstants.POLLIN)==0)continue;
                if(!valid())break;
                FileDescriptor fd;
                try{fd=Os.accept(server,null);}
                catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN||e.errno==OsConstants.EINTR||e.errno==OsConstants.ETIMEDOUT)continue;throw e;}
                Ingress client=null;
                try{
                    InetAddress local=((InetSocketAddress)Os.getsockname(fd)).getAddress();
                    InetAddress remote=((InetSocketAddress)Os.getpeername(fd)).getAddress();
                    // Protect only an accepted socket with exact selected local
                    // address and actual same-private-subnet remote. No outbound.
                    if(!endpoint.address.equals(local)||!endpoint.contains(remote)||!valid()
                        ||!lease.protectIngress(fd)){closeFd(fd);continue;}
                    client=new Ingress(fd);
                    if(!track(client))continue;
                    final Ingress accepted=client;
                    try{handlers.execute(()->handle(accepted));}catch(RejectedExecutionException e){remove(accepted);}
                }catch(Exception|LinkageError e){if(client!=null)remove(client);else closeFd(fd);}
            }
        }catch(Exception|LinkageError ignored){}finally{close();}
    }
    private static final class Target {
        final String host;final int port;
        Target(String host,int port)throws IOException{
            if(port<1||port>65535||host==null||host.length()>253||host.isEmpty())throw new IOException("target");
            if(!InetAddresses.isNumericAddress(host)){
                if(!host.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,62})(?:\\.[a-z0-9](?:[a-z0-9-]{0,62}))+")
                    ||host.matches("(?i).*(\\.local|\\.localhost|\\.internal|\\.lan|\\.home|\\.onion)$"))
                    throw new IOException("host");
            }
            this.host=host;this.port=port;
        }
    }
    private InetAddress[] resolve(Target target)throws Exception{
        if(!valid())throw new IOException("route");
        InetAddress[] addresses;
        if(InetAddresses.isNumericAddress(target.host))
            addresses=new InetAddress[]{InetAddresses.parseNumericAddress(target.host)};
        else{
            Future<InetAddress[]> task=dns.submit(()->{
                if(!valid())throw new IOException("route");
                // Never use InetAddress.getAllByName or default resolver.
                return lease.resolve(target.host);
            });
            try{addresses=task.get(HANDSHAKE_MS,TimeUnit.MILLISECONDS);}
            finally{task.cancel(true);}
        }
        if(!valid()||addresses.length==0||addresses.length>16)throw new IOException("route");
        // Mixed local/public answers are rejected rather than silently selecting
        // the public member. Connect to the checked numeric address, no second DNS.
        for(InetAddress ip:addresses)if(!publicDestination(ip))throw new IOException("destination");
        return addresses;
    }
    private Socket connect(Target target)throws Exception{
        InetAddress[] ips=resolve(target);
        long deadline=SystemClock.elapsedRealtime()+CONNECT_MS;
        for(InetAddress ip:ips){
            if(!valid()||!publicDestination(ip))throw new IOException("route");
            Socket upstream=lease.newSocket();
            if(!track(upstream))throw new IOException("closed");
            boolean success=false;
            try{
                // Explicit binding before connect. No protect(), no physical
                // network socket, no default socket fallback, even on route loss.
                // WitnessSocket binds the exact VPN source and requires native
                // TUN admission for this tuple before exposing streams.
                long remaining=deadline-SystemClock.elapsedRealtime();
                if(remaining<=0||!valid())throw new IOException("route");
                upstream.connect(new InetSocketAddress(ip,target.port),(int)Math.max(1,remaining));
                if(!valid())throw new IOException("route");
                success=true;return upstream;
            }catch(IOException|RuntimeException ignored){}
            finally{if(!success)remove(upstream);}
        }
        throw new IOException("connect");
    }
    /** A slow unauthenticated sender cannot hold a worker by trickling bytes. */
    private static final class HandshakeInput extends InputStream {
        final Ingress s;final InputStream in;final long deadline=SystemClock.elapsedRealtime()+HANDSHAKE_MS;
        HandshakeInput(Ingress s)throws IOException{this.s=s;in=s.input;}
        private void remaining()throws IOException{
            long left=deadline-SystemClock.elapsedRealtime();
            if(left<=0)throw new SocketTimeoutException("handshake");
            s.setSoTimeout((int)Math.max(1,left));
        }
        @Override public int read()throws IOException{remaining();return in.read();}
        @Override public int read(byte[] b,int off,int len)throws IOException{remaining();return in.read(b,off,len);}
    }
    private void handle(Ingress client){
        Socket upstream=null;
        try{
            client.setSoTimeout(HANDSHAKE_MS);
            InputStream in=new HandshakeInput(client);OutputStream out=client.output;
            int first=in.read();
            if(first==5)upstream=socks(in,out);
            else if(first=='C')upstream=http(in,out,first);
            if(upstream==null||!valid())return;
            relay(client,upstream);
        }catch(Exception ignored){}finally{if(upstream!=null)remove(upstream);remove(client);}
    }
    private static int u8(InputStream in)throws IOException{int b=in.read();if(b<0)throw new EOFException();return b;}
    private static byte[] read(InputStream in,int length)throws IOException{
        byte[] b=new byte[length];new DataInputStream(in).readFully(b);return b;
    }
    private static void send(OutputStream out,int... bytes)throws IOException{
        for(int b:bytes)out.write(b);out.flush();
    }
    private static void socksReply(OutputStream out,int reply)throws IOException{send(out,5,reply,0,1,0,0,0,0,0,0);}
    private Socket socks(InputStream in,OutputStream out)throws Exception{
        int count=u8(in);
        if(count<1||count>32){send(out,5,255);return null;}
        boolean auth=false;
        for(int i=0;i<count;i++)if(u8(in)==2)auth=true;
        if(!auth){send(out,5,255);return null;}
        send(out,5,2);
        if(u8(in)!=1){send(out,1,1);return null;}
        int ul=u8(in);if(ul<1||ul>64){send(out,1,1);return null;}
        byte[] user=read(in,ul);
        int pl=u8(in);if(pl<1||pl>128){send(out,1,1);return null;}
        byte[] pass=read(in,pl);
        boolean ok=MessageDigest.isEqual(USER.getBytes(StandardCharsets.US_ASCII),user)
            &MessageDigest.isEqual(password,pass);
        Arrays.fill(pass,(byte)0);
        if(!ok||!valid()){send(out,1,1);return null;}
        send(out,1,0);
        int version=u8(in),cmd=u8(in),reserved=u8(in),type=u8(in);
        if(version!=5||reserved!=0){socksReply(out,1);return null;}
        // Consume the bounded request before replying/closing; leaving unread
        // bytes causes a TCP reset and can hide the explicit unsupported reply.
        String host;
        if(type==1)host=InetAddress.getByAddress(read(in,4)).getHostAddress();
        else if(type==4)host=InetAddress.getByAddress(read(in,16)).getHostAddress();
        else if(type==3){int len=u8(in);if(len<1){socksReply(out,8);return null;}host=new String(read(in,len),StandardCharsets.US_ASCII);}
        else{socksReply(out,8);return null;}
        int port=(u8(in)<<8)|u8(in);
        if(cmd!=1){socksReply(out,7);return null;} // no BIND or UDP ASSOCIATE, never resolve/connect
        Socket s;
        try{s=connect(new Target(host,port));}
        catch(Exception e){socksReply(out,2);return null;}
        try{socksReply(out,0);return s;}catch(IOException e){remove(s);throw e;}
    }
    private static String line(InputStream in,int initial)throws IOException{
        StringBuilder b=new StringBuilder();int x=initial>=0?initial:u8(in);
        while(x!=13){
            if(x<32||x>126||b.length()>=2048)throw new IOException("line");
            b.append((char)x);x=u8(in);
        }
        if(u8(in)!=10)throw new IOException("line");return b.toString();
    }
    private static void response(OutputStream out,String status,String extra)throws IOException{
        out.write(("HTTP/1.1 "+status+"\r\n"+extra+"Content-Length: 0\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();
    }
    private static Target authority(String authority)throws IOException{
        String host,port;
        if(authority.startsWith("[")){
            int end=authority.indexOf(']');
            if(end<2||end+2>authority.length()||authority.charAt(end+1)!=':')throw new IOException("authority");
            host=authority.substring(1,end);port=authority.substring(end+2);
        }else{
            int split=authority.lastIndexOf(':');
            if(split<1||authority.indexOf(':')!=split)throw new IOException("authority");
            host=authority.substring(0,split);port=authority.substring(split+1);
        }
        if(!port.matches("[0-9]{1,5}"))throw new IOException("port");
        return new Target(host,Integer.parseInt(port));
    }
    private Socket http(InputStream in,OutputStream out,int first)throws Exception{
        String[] parts=line(in,first).split(" ",-1);
        if(parts.length!=3||!"CONNECT".equals(parts[0])||!parts[2].matches("HTTP/1\\.[01]")){
            response(out,"405 Method Not Allowed","");return null;
        }
        String authorization=null;int total=0,lines=0;
        while(true){
            String header=line(in,-1);
            total+=header.length();
            if(total>8192||++lines>32)throw new IOException("headers");
            if(header.isEmpty())break;
            int colon=header.indexOf(':');
            if(colon<1)throw new IOException("header");
            String name=header.substring(0,colon).toLowerCase(Locale.ROOT),value=header.substring(colon+1).trim();
            if(!name.matches("[a-z0-9-]+"))throw new IOException("header");
            if(name.equals("proxy-authorization")){
                if(authorization!=null)throw new IOException("auth");
                authorization=value;
            }else if(name.equals("transfer-encoding")||name.equals("content-length")&&!value.equals("0"))throw new IOException("body");
        }
        byte[] supplied=null;
        try{if(authorization!=null&&authorization.regionMatches(true,0,"Basic ",0,6)){
            String encoded=authorization.substring(6);
            if(encoded.matches("[A-Za-z0-9+/=]{1,256}"))supplied=Base64.decode(encoded,Base64.NO_WRAP);
        }}catch(IllegalArgumentException ignored){}
        boolean ok=supplied!=null&&MessageDigest.isEqual(basic,supplied);
        if(supplied!=null)Arrays.fill(supplied,(byte)0);
        if(!ok||!valid()){response(out,"407 Proxy Authentication Required","Proxy-Authenticate: Basic realm=\"Vento\"\r\n");return null;}
        Socket s;
        try{s=connect(authority(parts[1]));}
        catch(Exception e){response(out,"403 Forbidden","");return null;}
        try{out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));out.flush();return s;}
        catch(IOException e){remove(s);throw e;}
    }
    private void relay(Ingress client,Socket upstream)throws IOException{
        client.setSoTimeout(1000);upstream.setSoTimeout(1000);
        AtomicLong last=new AtomicLong(SystemClock.elapsedRealtime());
        InputStream upstreamIn=upstream.getInputStream();OutputStream upstreamOut=upstream.getOutputStream();
        java.util.function.BooleanSupplier alive=()->current()&&!client.isClosed()&&!upstream.isClosed();
        Runnable finish=()->{remove(client);remove(upstream);};
        try{relays.execute(()->pump(upstreamIn,client.output,alive,finish,last));}
        catch(RejectedExecutionException e){return;}
        pump(client.input,upstreamOut,alive,finish,last);
    }
    private void pump(InputStream in,OutputStream out,java.util.function.BooleanSupplier alive,Runnable finish,AtomicLong last){
        byte[] b=new byte[8192];
        try{
            while(alive.getAsBoolean()){
                int n;
                try{n=in.read(b);}catch(SocketTimeoutException e){
                    if(SystemClock.elapsedRealtime()-last.get()>IDLE_MS)break;continue;
                }
                if(n<0||!alive.getAsBoolean())break;
                if(n==0)continue;
                last.set(SystemClock.elapsedRealtime());
                if(!alive.getAsBoolean())break;
                out.write(b,0,n);out.flush();
            }
        }catch(IOException ignored){}finally{finish.run();}
    }
    private void unregister(ConnectivityManager.NetworkCallback callback,AtomicBoolean registered){
        if(callback!=null&&registered.compareAndSet(true,false))try{endpoint.manager.unregisterNetworkCallback(callback);}catch(RuntimeException ignored){}
    }
    @Override public void close(){
        if(!closed.compareAndSet(false,true))return;
        closeFd(server);
        for(Ingress c:clients)quiet(c);
        clients.clear();
        for(Socket s:sockets)quiet(s);
        sockets.clear();
        handlers.shutdownNow();relays.shutdownNow();dns.shutdownNow();
        unregister(wifiCallback,wifiRegistered);unregister(defaultCallback,defaultRegistered);
        Arrays.fill(password,(byte)0);Arrays.fill(basic,(byte)0);
        onClosed.accept(this);
    }
}
