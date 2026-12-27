package org.vento.xraylab;

import android.net.InetAddresses;
import android.net.Network;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.BooleanSupplier;
import javax.net.ssl.HttpsURLConnection;

/** Per-core-generation, source-pinned proof. Network identity alone is not
 * evidence of the kernel route. Native TUN admission must observe the exact
 * TCP 5-tuple before DNS, TLS ClientHello, HTTP headers or body can be sent.
 * No global resolver, protect() or default-socket retry in this transport. */
final class TestVpnProof implements Closeable {
    private static final InetAddress V4=InetAddresses.parseNumericAddress("10.78.0.2"),
        V6=InetAddresses.parseNumericAddress("fd78::2");
    private static final InetAddress[] DNS={InetAddresses.parseNumericAddress("1.1.1.1"),
        InetAddresses.parseNumericAddress("2606:4700:4700::1111")};
    private final BooleanSupplier lease;
    private final AtomicBoolean closed=new AtomicBoolean();
    private volatile Network network;
    private final Set<Socket> sockets=ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<Key,CountDownLatch> pending=new ConcurrentHashMap<>();
    private final SecureRandom rng=new SecureRandom();
    TestVpnProof(BooleanSupplier lease){this.lease=lease;}
    void activate(Network n){if(!closed.get())network=n;}
    boolean matches(Network n){return n!=null&&n.equals(network)&&current();}
    boolean current(){
        try{return !closed.get()&&network!=null&&lease.getAsBoolean();}
        catch(RuntimeException e){return false;}
    }
    void requireCurrent()throws IOException{
        if(!current()||Thread.currentThread().isInterrupted())throw new IOException("VPN proof lease changed");
    }
    private static InetAddress numeric(String text){
        try{
            if(text==null)return null;
            if(text.startsWith("[")&&text.endsWith("]"))text=text.substring(1,text.length()-1);
            if(text.indexOf('%')>=0||!InetAddresses.isNumericAddress(text))return null;
            return InetAddresses.parseNumericAddress(text);
        }catch(Exception e){return null;}
    }
    private static final class Key {
        final InetAddress from,to;final int a,b;
        Key(InetAddress from,int a,InetAddress to,int b){this.from=from;this.a=a;this.to=to;this.b=b;}
        @Override public int hashCode(){return Objects.hash(from,a,to,b);}
        @Override public boolean equals(Object other){
            if(!(other instanceof Key))return false;
            Key k=(Key)other;return a==k.a&&b==k.b&&from.equals(k.from)&&to.equals(k.to);
        }
    }
    /** Called by pinned libXray's current managed TUN handler BEFORE routing.
     * Do not block, query Android APIs, persist tuple data, or alter ordinary
     * unrelated traffic. Old callbacks can only see the old invalidated map. */
    boolean observe(String proto,String src,long srcPort,String dst,long dstPort){
        if(closed.get()||!"tcp".equals(proto)||srcPort<1||srcPort>65535||dstPort<1||dstPort>65535)return true;
        InetAddress from=numeric(src),to=numeric(dst);
        if(from!=null&&to!=null){
            CountDownLatch hit=pending.get(new Key(from,(int)srcPort,to,(int)dstPort));
            if(hit!=null)hit.countDown();
        }
        return true;
    }
    Socket socket()throws IOException{
        requireCurrent();WitnessSocket s=new WitnessSocket();
        sockets.add(s);if(!current()){s.close();throw new IOException("VPN proof lease changed");}
        return s;
    }
    private final class WitnessSocket extends Socket {
        private volatile boolean witnessed;
        private volatile Key key;
        private volatile CountDownLatch latch;
        @Override public void bind(SocketAddress a)throws IOException{throw new IOException("Arbitrary bind not allowed");}
        @Override public void connect(SocketAddress a)throws IOException{connect(a,5000);}
        @Override public void connect(SocketAddress a,int timeout)throws IOException{
            if(!(a instanceof InetSocketAddress)||((InetSocketAddress)a).isUnresolved()||timeout<=0)
                throw new IOException("Numeric destination required");
            InetSocketAddress target=(InetSocketAddress)a;
            InetAddress dst=target.getAddress(),source=dst instanceof Inet4Address?V4:V6;
            try{
                requireCurrent();
                // Explicit VPN Network plus exact TUN-local source. A published
                // Network alone can still be wrong on some Android releases.
                Network n=network;n.bindSocket(this);
                super.bind(new InetSocketAddress(source,0));
                if(!source.equals(getLocalAddress())||getLocalPort()<1)throw new IOException("TUN source mismatch");
                Key k=new Key(source,getLocalPort(),dst,target.getPort());
                CountDownLatch hit=new CountDownLatch(1);
                key=k;latch=hit;
                if(pending.putIfAbsent(k,hit)!=null)throw new IOException("Duplicate proof tuple");
                requireCurrent();
                super.connect(target,timeout);
                if(!source.equals(getLocalAddress())||getLocalPort()!=k.a||!dst.equals(getInetAddress())||getPort()!=k.b)
                    throw new IOException("TUN tuple mismatch");
                long end=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(1200);
                while(current()&&!Thread.currentThread().isInterrupted()){
                    long remaining=TimeUnit.NANOSECONDS.toMillis(end-System.nanoTime());
                    if(remaining<=0)break;
                    if(hit.await(Math.min(remaining,25),TimeUnit.MILLISECONDS)){
                        requireCurrent();witnessed=true;TestDiagnostics.event("VPN_NATIVE_FLOW_OK");return;
                    }
                }
                TestDiagnostics.event("VPN_NATIVE_FLOW_MISSING");throw new IOException("Native TUN did not observe TCP flow");
            }catch(InterruptedException e){Thread.currentThread().interrupt();close();throw new IOException("VPN proof cancelled");}
            catch(IOException|RuntimeException e){close();throw new IOException("VPN proof TCP failed",e);}
        }
        private void requireWitness()throws IOException{requireCurrent();if(!witnessed)throw new IOException("Native flow not witnessed");}
        @Override public InputStream getInputStream()throws IOException{
            requireWitness();return new FilterInputStream(super.getInputStream()){
                @Override public int read()throws IOException{requireWitness();int n=in.read();requireWitness();return n;}
                @Override public int read(byte[] b,int off,int len)throws IOException{requireWitness();int n=in.read(b,off,len);requireWitness();return n;}
            };
        }
        @Override public OutputStream getOutputStream()throws IOException{
            requireWitness();return new FilterOutputStream(super.getOutputStream()){
                @Override public void write(int v)throws IOException{requireWitness();out.write(v);}
                @Override public void write(byte[] b,int off,int len)throws IOException{requireWitness();out.write(b,off,len);}
                @Override public void flush()throws IOException{requireWitness();out.flush();}
            };
        }
        @Override public synchronized void close()throws IOException{
            witnessed=false;
            Key k=key;CountDownLatch h=latch;if(k!=null&&h!=null)pending.remove(k,h);
            sockets.remove(this);super.close();
        }
    }
    /** DNS with numeric, source-pinned TCP connection to the selected TUN's
     * configured resolvers. No platform DNS, no UDP or physical fallback. */
    InetAddress[] resolve(String host)throws IOException{
        requireCurrent();
        InetAddress literal=numeric(host);
        if(literal!=null)return new InetAddress[]{literal};
        String name=hostName(host);LinkedHashSet<InetAddress> result=new LinkedHashSet<>();
        long end=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(4800);
        for(int type:new int[]{1,28}){
            for(InetAddress dns:DNS){
                requireCurrent();
                long ms=TimeUnit.NANOSECONDS.toMillis(end-System.nanoTime());if(ms<=0)break;
                try(Socket s=socket()){
                    int timeout=(int)Math.max(1,Math.min(ms,1400));
                    s.connect(new InetSocketAddress(dns,53),timeout);
                    requireCurrent();s.setSoTimeout(timeout);
                    int id=rng.nextInt(65536);byte[] question=query(name,type,id);
                    DataOutputStream out=new DataOutputStream(s.getOutputStream());
                    out.writeShort(question.length);out.write(question);out.flush();
                    DataInputStream in=new DataInputStream(s.getInputStream());
                    int size=in.readUnsignedShort();if(size<12)throw new IOException("DNS response");
                    byte[] data=new byte[size];in.readFully(data);requireCurrent();
                    result.addAll(answers(data,name,type,id));break;
                }catch(Exception e){requireCurrent();}
            }
        }
        requireCurrent();
        if(result.isEmpty()||result.size()>32){TestDiagnostics.event("VPN_PROTECTED_DNS_FAILED");throw new UnknownHostException("Protected DNS unavailable");}
        TestDiagnostics.event("VPN_PROTECTED_DNS_OK");
        return result.toArray(new InetAddress[0]);
    }
    private static String hostName(String host)throws IOException{
        try{
            String name=IDN.toASCII(host.endsWith(".")?host.substring(0,host.length()-1):host,IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if(name.length()<1||name.length()>253)throw new IllegalArgumentException();
            for(String label:name.split("\\.",-1))if(label.isEmpty()||label.length()>63)throw new IllegalArgumentException();
            return name;
        }catch(Exception e){throw new IOException("DNS name");}
    }
    private static byte[] query(String name,int type,int id)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        out.writeShort(id);out.writeShort(0x100);out.writeShort(1);out.writeShort(0);out.writeShort(0);out.writeShort(0);
        for(String label:name.split("\\.")){byte[] b=label.getBytes(StandardCharsets.US_ASCII);out.writeByte(b.length);out.write(b);}
        out.writeByte(0);out.writeShort(type);out.writeShort(1);return bytes.toByteArray();
    }
    private static int u16(byte[] b,int at)throws IOException{
        if(at<0||at+2>b.length)throw new IOException("DNS field");return (b[at]&255)<<8|(b[at+1]&255);
    }
    private static final class Name {
        final String text;final int next;
        Name(String text,int next){this.text=text;this.next=next;}
    }
    private static Name dnsName(byte[] b,int from)throws IOException{
        int p=from,end=-1,length=0;Set<Integer> seen=new HashSet<>();StringBuilder s=new StringBuilder();
        for(int i=0;i<128;i++){
            if(p<0||p>=b.length||!seen.add(p))throw new IOException("DNS pointer");
            int n=b[p]&255;
            if(n==0)return new Name(s.toString().toLowerCase(Locale.ROOT),end<0?p+1:end);
            if((n&0xc0)==0xc0){if(p+1>=b.length)throw new IOException("DNS pointer");if(end<0)end=p+2;p=(n&0x3f)<<8|b[p+1]&255;continue;}
            if(n>63||p+1+n>b.length||length+n+1>254)throw new IOException("DNS name");
            if(s.length()>0)s.append('.');s.append(new String(b,p+1,n,StandardCharsets.US_ASCII));length+=n+1;p+=n+1;
        }
        throw new IOException("DNS pointer");
    }
    private static List<InetAddress> answers(byte[] b,String host,int type,int id)throws IOException{
        int flags=u16(b,2),count=u16(b,6);
        if(u16(b,0)!=id||(flags&0x8000)==0||(flags&0x0200)!=0||u16(b,4)!=1||count>256)throw new IOException("DNS response");
        Name q=dnsName(b,12);
        if(!host.equals(q.text)||u16(b,q.next)!=type||u16(b,q.next+2)!=1)throw new IOException("DNS question");
        if((flags&15)!=0)return Collections.emptyList();
        Map<String,String> aliases=new HashMap<>();Map<String,List<InetAddress>> addresses=new HashMap<>();
        int at=q.next+4;
        for(int i=0;i<count;i++){
            Name owner=dnsName(b,at);at=owner.next;
            int rt=u16(b,at),klass=u16(b,at+2),size=u16(b,at+8),rd=at+10;
            if(rd+size>b.length)throw new IOException("DNS record");
            if(klass==1){
                if(rt==5){Name alias=dnsName(b,rd);if(alias.next!=rd+size)throw new IOException("DNS CNAME");
                    String old=aliases.put(owner.text,alias.text);if(old!=null&&!old.equals(alias.text))throw new IOException("DNS alias");}
                else if(rt==type&&(type==1&&size==4||type==28&&size==16))
                    addresses.computeIfAbsent(owner.text,k->new ArrayList<>()).add(InetAddress.getByAddress(Arrays.copyOfRange(b,rd,rd+size)));
            }
            at=rd+size;
        }
        Set<String> visited=new HashSet<>();List<InetAddress> result=new ArrayList<>();
        String name=host;
        for(int i=0;i<32&&name!=null&&visited.add(name);i++){
            List<InetAddress> list=addresses.get(name);if(list!=null)result.addAll(list);name=aliases.get(name);
        }
        return result;
    }
    HttpsURLConnection https(URL url)throws IOException{requireCurrent();return new TestProofHttps(this,url);}
    @Override public void close(){
        if(!closed.compareAndSet(false,true))return;
        network=null;for(CountDownLatch h:pending.values())h.countDown();pending.clear();
        for(Socket s:sockets)try{s.close();}catch(IOException ignored){}
        sockets.clear();
    }
}
