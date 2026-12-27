package com.vento.vpn.platform

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal interface LanClient:Closeable {
    val local:InetAddress
    val remote:InetAddress
    val input:InputStream
    val output:OutputStream
    fun timeout(ms:Int)
    fun shutdownOutput()
}
internal interface LanListener:Closeable {
    val port:Int
    fun accept():LanClient? // bounded polling; no unbounded accept wait
}
internal interface LanOutboundRoute {
    fun isCurrent():Boolean
    fun resolve(host:String):List<InetAddress>
    fun newSocket():Socket // unconnected, already created from exact VPN Network
}

/** No background fallback path exists: every byte goes to an accepted local
 * client or a socket created by the exact verified VPN lease. */
internal class LanProxyServer(
    private val listener:LanListener, private val binding:LanBinding,
    private val route:LanOutboundRoute, private val credentials:LanCredentials,
    private val onClosed:()->Unit,
    private val now:()->Long=System::nanoTime
):Closeable {
    private val closed=AtomicBoolean(false)
    private val workers=ThreadPoolExecutor(8,8,0L,TimeUnit.MILLISECONDS,SynchronousQueue(),
        {r->Thread(r,"Vento-LAN-client").apply{isDaemon=true}})
    private val reverse=Executors.newFixedThreadPool(8){r->Thread(r,"Vento-LAN-reverse").apply{isDaemon=true}}
    private val clients=ConcurrentHashMap.newKeySet<ClientSession>()
    private fun valid()=!closed.get() && runCatching { route.isCurrent() }.getOrDefault(false)
    val port:Int get()=listener.port
    private inner class ClientSession(val client:LanClient):Closeable {
        private val ended=AtomicBoolean(false)
        @Volatile private var upstream:Socket?=null
        val last=AtomicLong(now())
        fun attach(socket:Socket):Boolean {
            if(ended.get()) { runCatching{socket.close()};return false }
            upstream=socket
            if(ended.get()) { runCatching{socket.close()};return false }
            return true
        }
        fun alive()=!ended.get() && valid()
        override fun close(){
            if(!ended.compareAndSet(false,true))return
            runCatching{client.close()};runCatching{upstream?.close()}
            clients.remove(this)
        }
    }

    /** Caller starts only after exclusive ownership; all work off UI thread. */
    fun start() {
        check(valid())
        Thread({
            try {
                while(valid()){
                    val client=listener.accept()
                    if(client!=null){
                        if(!valid() || !binding.accepts(client.local,client.remote)){
                            runCatching{client.close()}
                        } else {
                            val session=ClientSession(client);clients.add(session)
                            try{workers.execute{serve(session)}}catch(_:java.util.concurrent.RejectedExecutionException){session.close()}
                        }
                    }
                    val t=now()
                    clients.forEach { if(t-it.last.get()>TimeUnit.SECONDS.toNanos(90))it.close() }
                }
            }catch(_:Exception) {
                // Optional LAN service must fail closed; never stop or alter VPN here.
            }finally{close()}
        },"Vento-LAN-listener").apply{isDaemon=true;start()}
        // Separate watcher closes a listener and active clients even while all
        // workers are blocked in DNS, socket connect/read/write, or idle.
        Thread({
            try{
                while(valid()) {
                    val t=now()
                    clients.forEach{if(t-it.last.get()>TimeUnit.SECONDS.toNanos(90))it.close()}
                    Thread.sleep(200)
                }
            }catch(_:InterruptedException){}finally{close()}
        },"Vento-LAN-watch").apply{isDaemon=true;start()}
    }
    private fun serve(session:ClientSession) {
        try {
            if(!session.alive())return
            val client=session.client
            val input=BufferedInputStream(client.input,8192)
            val request=LanProxyProtocol.negotiate(LanDeadline(input,client::timeout,6000),client.output,credentials) ?: return
            if(!session.alive())return
            val targets=runCatching { lanPublicTargets(request.target,route::resolve) }.getOrDefault(emptyList())
            if(!session.alive())return
            if(targets.isEmpty()){LanProxyProtocol.reply(client.output,request.kind,LanReply.DENIED);return}
            var socket:Socket?=null
            val deadline=now()+TimeUnit.SECONDS.toNanos(8)
            for(ip in targets.take(4)) {
                if(!session.alive())return
                val left=TimeUnit.NANOSECONDS.toMillis(deadline-now())
                if(left<=0)break
                val attempt=try{route.newSocket()}catch(_:Exception){break}
                if(!session.attach(attempt))return
                try{
                    check(session.alive())
                    attempt.connect(InetSocketAddress(ip,request.target.port),left.coerceAtMost(3000).toInt().coerceAtLeast(1))
                    if(!session.alive()){attempt.close();return}
                    socket=attempt;break
                }catch(_:Exception){runCatching{attempt.close()}}
            }
            if(!session.alive())return
            val upstream=socket ?: run { LanProxyProtocol.reply(client.output,request.kind,LanReply.UNREACHABLE);return }
            client.timeout(1000);upstream.soTimeout=1000
            LanProxyProtocol.reply(client.output,request.kind,LanReply.SUCCESS)
            val reverseDone=reverse.submit {
                try{
                    pump(session,upstream.getInputStream(),client.output)
                    runCatching{client.shutdownOutput()}
                }catch(_:Exception){session.close()}
            }
            try{
                pump(session,input,upstream.getOutputStream())
                runCatching{upstream.shutdownOutput()}
                // Preserve TCP half-close while the other direction finishes.
                while(session.alive() && !reverseDone.isDone){
                    try{reverseDone.get(1,TimeUnit.SECONDS)}catch(_:java.util.concurrent.TimeoutException){}
                }
            }finally{reverseDone.cancel(true)}
        }catch(_:Exception) {
            // No destination, credential or request bytes are ever logged.
        }finally{session.close()}
    }

    private fun pump(session:ClientSession,input:InputStream,output:OutputStream) {
        val buffer=ByteArray(16*1024)
        while(session.alive()){
            val size=try{input.read(buffer)}catch(_:SocketTimeoutException){continue}
            if(size<0)return
            if(size==0)continue
            if(!session.alive())return
            session.last.set(now())
            output.write(buffer,0,size);output.flush()
        }
    }

    override fun close(){
        if(!closed.compareAndSet(false,true))return
        runCatching{listener.close()}
        clients.toList().forEach{it.close()}
        workers.shutdownNow();reverse.shutdownNow()
        runCatching(onClosed)
    }
}
