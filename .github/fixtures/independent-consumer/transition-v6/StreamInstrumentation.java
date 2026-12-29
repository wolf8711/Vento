package com.vento.fixture.consumer;

import android.app.Instrumentation;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Test-only ordinary UID. Local broadcast orchestrates attempts, never grants
 * a network exemption. No Network binding, protect, automatic reconnect or replay. */
public final class StreamInstrumentation extends Instrumentation {
    private static final String TAG="EstablishedStream",ACTION="com.vento.fixture.consumer.STREAM_COMMAND";
    private static final int TIMEOUT=1600, PORT=38104;
    private Bundle args;
    private final Map<String,Socket> sockets=new HashMap<>();
    private final Map<String,String> hosts=new HashMap<>();
    private final ArrayBlockingQueue<Intent> queue=new ArrayBlockingQueue<>(8);
    @Override public void onCreate(Bundle b) { super.onCreate(b);args=b;start(); }
    private static byte[] ascii(String s) { return s.getBytes(StandardCharsets.US_ASCII); }
    private static String response(Socket s,String nonce) throws IOException {
        ByteArrayOutputStream data=new ByteArrayOutputStream();
        for(int i=0;i<42;i++) { int b=s.getInputStream().read();if(b<0)break;data.write(b);if(b==10)break; }
        String answer=new String(data.toByteArray(),StandardCharsets.US_ASCII);
        for(String leaf:new String[]{"DIRECT","A","B"})if(answer.equals(leaf+":"+nonce+"\n"))return leaf;
        throw new IOException("invalid or missing stream response");
    }
    private void attempt(String token,Intent command) {
        final String op=command.getStringExtra("op"),session=command.getStringExtra("session"),nonce=command.getStringExtra("nonce"),host=command.getStringExtra("host");
        if(op==null || session==null || nonce==null || host==null || !session.matches("[a-z0-9-]{1,24}") || !nonce.matches("[0-9a-f]{32}") || !(host.equals("10.0.2.2")||host.equals("fec0::2"))) throw new IllegalArgumentException("invalid stream command");
        int family=host.contains(":")?6:4;
        Socket s=null;String status="IO_FAILED",origin="NONE",stage="connect",source="NONE";int sourcePort=0;
        if(op.equals("open")) {
            if(sockets.containsKey(session))throw new IllegalStateException("duplicate open");
            s=new Socket();sockets.put(session,s);hosts.put(session,host);
        } else if(op.equals("pulse")) {
            s=sockets.get(session);
            if(s==null||!host.equals(hosts.get(session)))throw new IllegalStateException("missing prior exact socket");
        } else throw new IllegalArgumentException("invalid operation");
        try {
            if(op.equals("open")) {s.connect(new InetSocketAddress(InetAddress.getByName(host),PORT),TIMEOUT);s.setSoTimeout(TIMEOUT);}
            if(s.getLocalAddress()!=null)source=s.getLocalAddress().getHostAddress();
            sourcePort=s.getLocalPort();stage="write";
            s.getOutputStream().write(ascii(nonce+"\n"));stage="read";
            origin=response(s,nonce);status="OK";stage="complete";
        }catch(IOException e){/* keep same socket object even after failure; no reconnect */}
        Log.i(TAG,"STREAM_RESULT token="+token+" session="+session+" nonce="+nonce+" family="+family+" uid="+Process.myUid()+" pid="+Process.myPid()+" op="+op+" attempted=true status="+status+" origin="+origin+" stage="+stage+" source="+source+" port="+sourcePort);
    }
    @Override public void onStart() {
        final String token=args==null?null:args.getString("token");Bundle result=new Bundle();
        if(token==null || !token.matches("[0-9a-f]{32}")){finish(0,result);return;}
        Context c=getTargetContext();BroadcastReceiver receiver=new BroadcastReceiver(){
            @Override public void onReceive(Context context,Intent intent) {
                if(!ACTION.equals(intent.getAction())||!token.equals(intent.getStringExtra("token")))return;
                Log.i(TAG,"STREAM_COMMAND_RECEIVED token="+token+" op="+intent.getStringExtra("op")+
                    " session="+intent.getStringExtra("session")+" nonce="+intent.getStringExtra("nonce")+
                    " uid="+Process.myUid()+" pid="+Process.myPid());
                if(!queue.offer(new Intent(intent)))Log.e(TAG,"STREAM_QUEUE_OVERFLOW token="+token);
            }
        };
        HandlerThread control=new HandlerThread("stream-fixture-control");
        control.start();
        Handler handler=new Handler(control.getLooper());
        boolean registered=false;int count=0;
        try {
            if(Build.VERSION.SDK_INT>=33)c.registerReceiver(receiver,new IntentFilter(ACTION),null,handler,Context.RECEIVER_EXPORTED);
            else c.registerReceiver(receiver,new IntentFilter(ACTION),null,handler);
            registered=true;
            Log.i(TAG,"STREAM_READY token="+token+" uid="+Process.myUid()+" pid="+Process.myPid());
            long deadline=android.os.SystemClock.elapsedRealtime()+150000;
            boolean done=false;
            while(count<24&&android.os.SystemClock.elapsedRealtime()<deadline){
                Intent command=queue.poll(30,TimeUnit.SECONDS);
                if(command==null)throw new IOException("stream control timeout");
                if("finish".equals(command.getStringExtra("op"))){done=true;break;}
                attempt(token,command);count++;
            }
            if(!done)throw new IOException("stream command limit");
            result.putString("token",token);result.putInt("count",count);result.putInt("uid",Process.myUid());result.putInt("pid",Process.myPid());
        }catch(Exception e){result.putString("error",e.toString());}
        finally {
            for(Map.Entry<String,Socket> entry:sockets.entrySet()) {
                Socket s=entry.getValue();
                try{s.close();}catch(IOException e){result.putString("error","local socket close failed: "+entry.getKey());}
                Log.i(TAG,"STREAM_LOCAL_CLOSE token="+token+" session="+entry.getKey()+" uid="+Process.myUid()+" pid="+Process.myPid()+" closed="+s.isClosed());
                if(!s.isClosed())result.putString("error","local socket remains open: "+entry.getKey());
            }
            if(registered)c.unregisterReceiver(receiver);
            control.quitSafely();
        }
        Log.i(TAG,"STREAM_FINISHED token="+token+" count="+count+" ok="+!result.containsKey("error"));
        finish(result.containsKey("error")?0:-1,result);
    }
}
