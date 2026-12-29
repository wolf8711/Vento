package com.vento.fixture.consumer;

import android.app.Instrumentation;
import android.os.Bundle;
import android.os.Process;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * An ordinary independent application UID. Never binds to an Android Network,
 * uses VPN APIs, requests exemption, or accesses the test control channel.
 * All network destinations are restricted to the isolated emulator fixture.
 */
public final class CanaryInstrumentation extends Instrumentation {
    private static final int TIMEOUT = 1500;
    private Bundle args;
    @Override public void onCreate(Bundle b) { super.onCreate(b); args=b; start(); }

    private static byte[] readExact(InputStream in,int n) throws IOException {
        byte[] bytes=new byte[n];
        new DataInputStream(in).readFully(bytes);
        return bytes;
    }
    private static String ascii(byte[] bytes) {
        return new String(bytes,StandardCharsets.US_ASCII);
    }
    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.US_ASCII); }
    private static byte[] query(String nonce) throws IOException {
        ByteArrayOutputStream buf=new ByteArrayOutputStream();
        try(DataOutputStream d=new DataOutputStream(buf)) {
            d.writeShort(Integer.parseInt(nonce.substring(0,4),16));
            d.writeShort(0x0100); d.writeShort(1); d.writeShort(0); d.writeShort(0); d.writeShort(0);
            for(String label:new String[]{nonce,"canary","invalid"}) {
                d.writeByte(label.length()); d.write(bytes(label));
            }
            d.writeByte(0); d.writeShort(1); d.writeShort(1);
        }
        return buf.toByteArray();
    }
    private static String dnsResponse(byte[] q,byte[] rsp) throws IOException {
        // Exact answer: echo the entire original question unchanged and add
        // a single A answer. Each origin has a different TEST-NET address.
        if(rsp.length!=q.length+16 || rsp[0]!=q[0] || rsp[1]!=q[1]
            || (rsp[2]&0xff)!=0x81 || (rsp[3]&0xff)!=0x80
            || rsp[4]!=0 || rsp[5]!=1 || rsp[6]!=0 || rsp[7]!=1
            || rsp[8]!=0 || rsp[9]!=0 || rsp[10]!=0 || rsp[11]!=0
            || !Arrays.equals(Arrays.copyOfRange(q,12,q.length),Arrays.copyOfRange(rsp,12,q.length))
            || !Arrays.equals(Arrays.copyOfRange(rsp,q.length,q.length+12),
                new byte[]{(byte)0xc0,12,0,1,0,1,0,0,0,0,0,4})
            || (rsp[q.length+12]&0xff)!=192 || (rsp[q.length+13]&0xff)!=0
            || (rsp[q.length+14]&0xff)!=2) throw new IOException("invalid DNS response");
        switch(rsp[q.length+15]) { case 10:return "DIRECT"; case 11:return "A"; case 12:return "B"; default:throw new IOException("unknown DNS origin"); }
    }
    private static String dataResponse(byte[] payload,String nonce) throws IOException {
        for(String leaf:new String[]{"DIRECT","A","B"})
            if(ascii(payload).equals(leaf+":"+nonce+"\n"))return leaf;
        throw new IOException("invalid echo response");
    }
    private static String probe(InetAddress addr,String type,String nonce,Bundle result) throws IOException {
        result.putString("stage","socket");
        if(type.equals("TCP")) {
            try(Socket s=new Socket()) {
                result.putString("stage","tcp-connect");
                s.connect(new InetSocketAddress(addr,38101),TIMEOUT);
                s.setSoTimeout(TIMEOUT);
                result.putString("localAddress",s.getLocalAddress().getHostAddress());
                result.putInt("localPort",s.getLocalPort());
                result.putString("stage","tcp-send");
                s.getOutputStream().write(bytes(nonce+"\n"));
                result.putString("stage","tcp-receive");
                // Bounded response; only these exact leaf forms are accepted.
                ByteArrayOutputStream r=new ByteArrayOutputStream();
                for(int i=0;i<40;i++) {
                    int c=s.getInputStream().read(); if(c<0)break;
                    r.write(c); if(c==10)break;
                }
                return dataResponse(r.toByteArray(),nonce);
            }
        }
        boolean dns=type.equals("DNS");
        byte[] q=dns?query(nonce):bytes(nonce+"\n");
        try(DatagramSocket s=new DatagramSocket()) {
            result.putString("stage","udp-connect");
            s.connect(addr,dns?38103:38102);
            result.putString("localAddress",s.getLocalAddress().getHostAddress());
            result.putInt("localPort",s.getLocalPort());
            s.setSoTimeout(TIMEOUT);
            result.putString("stage","udp-send");
            s.send(new DatagramPacket(q,q.length));
            result.putString("stage","udp-receive");
            byte[] buf=new byte[512];
            DatagramPacket p=new DatagramPacket(buf,buf.length);
            s.receive(p);
            byte[] r=Arrays.copyOf(buf,p.getLength());
            result.putString("stage","udp-verify");
            return dns?dnsResponse(q,r):dataResponse(r,nonce);
        }
    }
    private Bundle single(String type,String nonce,String host) {
        Bundle result=new Bundle();
        result.putInt("uid",Process.myUid());
        result.putString("nonce",nonce);
        result.putString("type",type);
        result.putString("host",host);
        try {
            // Fixed virtual test addresses, no DNS lookup or arbitrary external destination.
            if(!(host.equals("10.0.2.2")||host.equals("fec0::2"))
                ||!nonce.matches("[0-9a-f]{32}")||!type.matches("TCP|UDP|DNS"))
                throw new IllegalArgumentException("invalid isolated probe");
            result.putString("origin",probe(InetAddress.getByName(host),type,nonce,result));
            result.putString("status","OK");
        } catch(IOException e) {
            result.putString("status","IO_FAILED");
            result.putString("error",e.getClass().getSimpleName());
            result.putString("message",String.valueOf(e.getMessage()));
        } catch(RuntimeException e) {
            result.putString("status","FIXTURE_ERROR");
            result.putString("error",e.getClass().getSimpleName());
            result.putString("message",String.valueOf(e.getMessage()));
        }
        return result;
    }
    @Override public void onStart() {
        String type=args==null?"":args.getString("type","");
        String nonce=args==null?"":args.getString("nonce","");
        String host=args==null?"":args.getString("host","");
        if(type.equals("BATCH")) {
            // One ordinary independent process, no per-probe UID restart.
            // Every positive control is still independently validated on host.
            Bundle batch=new Bundle();
            batch.putInt("pid",Process.myPid());
            batch.putInt("uid",Process.myUid());
            for(String kind:new String[]{"TCP","UDP","DNS"}) {
                Bundle row=single(kind,args.getString("nonce"+kind,""),host);
                for(String k:row.keySet())batch.putString(kind+"_"+k,String.valueOf(row.get(k)));
            }
            finish(-1,batch);
        } else {
            Bundle result=single(type,nonce,host);
            finish("FIXTURE_ERROR".equals(result.getString("status"))?0:-1,result);
        }
    }
}
