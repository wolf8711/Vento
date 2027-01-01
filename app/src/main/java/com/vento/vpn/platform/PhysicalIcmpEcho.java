package com.vento.vpn.platform;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.FileDescriptor;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/** One actual Linux ping datagram on the explicitly bound physical Android
 * network. No shell, raw-socket privilege, DNS, TCP fallback, or TUN change.
 * Direct diagnostic only. This never certifies proxy connectivity. */
public final class PhysicalIcmpEcho {
    static final int NONCE_BYTES=16,HEADER_BYTES=8,PACKET_BYTES=HEADER_BYTES+NONCE_BYTES;
    private static final SecureRandom random=new SecureRandom();
    public enum Status { REPLY, NO_REPLY, UNAVAILABLE, CANCELLED }
    public static final class Result {
        public final Status status;
        public final int ms;
        public final String stage;
        Result(Status status,int ms,String stage){this.status=status;this.ms=ms;this.stage=stage;}
    }
    private static Result result(Status status,String stage){return new Result(status,0,stage);}
    private static boolean admitted(ConnectivityManager cm,Network network,BooleanSupplier stillWanted){
        if(network==null||Thread.currentThread().isInterrupted()||!stillWanted.getAsBoolean())return false;
        try {
            NetworkCapabilities caps=cm.getNetworkCapabilities(network);
            return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                &&cm.getLinkProperties(network)!=null;
        } catch(Exception ignored) { return false; }
    }
    // The kernel assigns the echo identifier and checksum on SOCK_DGRAM ping
    // sockets. Verify the complete exact sequence and unpredictable payload;
    // a connected socket additionally limits reception to the chosen address.
    static byte[] request(boolean v6,byte[] nonce,int sequence){
        if(nonce==null||nonce.length!=NONCE_BYTES||sequence<0||sequence>65535)throw new IllegalArgumentException();
        byte[] packet=new byte[PACKET_BYTES];
        packet[0]=(byte)(v6?128:8);
        packet[6]=(byte)(sequence>>>8);
        packet[7]=(byte)sequence;
        System.arraycopy(nonce,0,packet,HEADER_BYTES,NONCE_BYTES);
        return packet;
    }
    static boolean exactReply(boolean v6,byte[] sent,byte[] received,int length){
        if(sent==null||sent.length!=PACKET_BYTES||received==null||length!=PACKET_BYTES||received.length<length
            ||(received[0]&255)!=(v6?129:0)||received[1]!=0)return false;
        int difference=0;
        for(int i=6;i<PACKET_BYTES;i++)difference|=sent[i]^received[i];
        return difference==0;
    }
    public static Result measure(ConnectivityManager cm,Network network,InetAddress address,int timeoutMs,BooleanSupplier stillWanted){
        Objects.requireNonNull(stillWanted);
        if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,"admission");
        if(address==null||(! (address instanceof Inet4Address) && ! (address instanceof Inet6Address))
            ||address.isAnyLocalAddress()||address.isMulticastAddress()||"255.255.255.255".equals(address.getHostAddress())||timeoutMs<100||timeoutMs>5000)
            return result(Status.UNAVAILABLE,"input");
        boolean v6=address instanceof Inet6Address;
        byte[] nonce=new byte[NONCE_BYTES];random.nextBytes(nonce);
        byte[] sent=request(v6,nonce,random.nextInt(65536));
        long deadline=SystemClock.elapsedRealtime()+timeoutMs;
        FileDescriptor fd=null;
        String stage="socket";
        try{
            fd=Os.socket(v6?OsConstants.AF_INET6:OsConstants.AF_INET,
                OsConstants.SOCK_DGRAM|OsConstants.SOCK_NONBLOCK|OsConstants.SOCK_CLOEXEC,
                v6?OsConstants.IPPROTO_ICMPV6:OsConstants.IPPROTO_ICMP);
            stage="bind";
            if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
            network.bindSocket(fd);
            stage="connect";
            Os.connect(fd,address,0);
            stage="send";
            if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
            if(SystemClock.elapsedRealtime()>=deadline)return result(Status.NO_REPLY,"deadline");
            long started=SystemClock.elapsedRealtimeNanos();
            if(Os.write(fd,sent,0,sent.length)!=sent.length)return result(Status.UNAVAILABLE,"short-send");
            stage="reply";
            StructPollfd event=new StructPollfd();event.fd=fd;event.events=(short)OsConstants.POLLIN;
            byte[] received=new byte[256];
            while(admitted(cm,network,stillWanted)){
                long left=deadline-SystemClock.elapsedRealtime();
                if(left<=0)return result(Status.NO_REPLY,"deadline");
                event.revents=0;
                if(Os.poll(new StructPollfd[]{event},(int)Math.min(left,50))==0)continue;
                if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
                if((event.revents&OsConstants.POLLIN)==0)
                    return result(Status.NO_REPLY,"socket-event");
                int length;
                try{length=Os.read(fd,received,0,received.length);}
                catch(ErrnoException e){if(e.errno==OsConstants.EAGAIN||e.errno==OsConstants.EINTR)continue;throw e;}
                if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
                if(exactReply(v6,sent,received,length))
                    return new Result(Status.REPLY,(int)Math.max(1,(SystemClock.elapsedRealtimeNanos()-started)/1_000_000L),"exact");
                // Ignore unrelated or malformed data only until the original
                // deadline; never treat it as a ping observation.
            }
            return result(Status.CANCELLED,stage);
        }catch(ErrnoException e){
            if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
            return result("reply".equals(stage)?Status.NO_REPLY:Status.UNAVAILABLE,stage+"-errno-"+e.errno);
        }catch(Exception e){
            if(!admitted(cm,network,stillWanted))return result(Status.CANCELLED,stage);
            return result(Status.UNAVAILABLE,stage+"-"+e.getClass().getSimpleName());
        }finally{
            if(fd!=null)try{Os.close(fd);}catch(Exception ignored){}
        }
    }
}
