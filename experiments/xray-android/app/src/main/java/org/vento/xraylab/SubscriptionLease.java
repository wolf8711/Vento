package org.vento.xraylab;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.net.*;
import java.io.IOException;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.HttpsURLConnection;

/** One explicitly chosen route per import/refresh. Physical requests never
 * cross into a VPN session, and active refreshes never leave the exact own TUN.
 * A different network, session or protection failure permanently invalidates
 * the lease; callers must not retry on physical/default routing. */
final class SubscriptionLease implements AutoCloseable {
    private static final ExecutorService closers=Executors.newFixedThreadPool(2,r->{
        Thread t=new Thread(r,"vento-subscription-close");t.setDaemon(true);return t;
    });
    private final ConnectivityManager manager;
    private final Network network;
    private final long session;
    private final TestVpnProof protectedRoute;
    private final java.util.function.BooleanSupplier continuation;
    private final AtomicBoolean invalid=new AtomicBoolean();
    private final AtomicReference<HttpsURLConnection> connection=new AtomicReference<>();
    private boolean registered;
    private final ConnectivityManager.NetworkCallback monitor=new ConnectivityManager.NetworkCallback(){
        @Override public void onAvailable(Network n){if(!network.equals(n))invalidate();}
        @Override public void onLost(Network n){if(network.equals(n))invalidate();}
        @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities caps){
            if(!network.equals(n)||!current())invalidate();
        }
    };
    SubscriptionLease(ConnectivityManager manager,Network network)throws IOException{
        this(manager,network,0);
    }
    SubscriptionLease(ConnectivityManager manager,Network network,long session)throws IOException{
        this(manager,network,session,()->true);
    }
    SubscriptionLease(ConnectivityManager manager,Network network,long session,java.util.function.BooleanSupplier continuation)throws IOException{
        this.manager=manager;this.network=network;this.session=session;this.continuation=continuation;
        protectedRoute=session>0?TestVpnService.requireProof(network):null;
        requireCurrent();
        try{manager.registerDefaultNetworkCallback(monitor);registered=true;requireCurrent();}
        catch(Exception e){close();throw new IOException("Network lease unavailable",e);}
    }
    private boolean current(){
        if(network==null||!continuation.getAsBoolean())return false;
        if(session==0)return network.equals(TestPing.physical(manager));
        return session>0&&TestVpnService.active&&!TestVpnService.busy
            &&session==TestVpnService.connectedAtElapsed
            &&network.equals(TestVpnService.ownVpn(manager))&&protectedRoute!=null&&protectedRoute.matches(network);
    }
    void requireCurrent()throws IOException{
        if(invalid.get()||Thread.currentThread().isInterrupted()||!current()){
            invalidate();throw new IOException("Network changed");
        }
    }
    HttpsURLConnection open(URL url)throws IOException{
        requireCurrent();
        if(!"https".equals(url.getProtocol()))throw new IOException("HTTPS required");
        HttpsURLConnection c=session==0?(HttpsURLConnection)network.openConnection(url,Proxy.NO_PROXY):protectedRoute.https(url);
        // Keep standard process trust (the instrumentation fixture installs a temporary
        // trust store for its synthetic TLS endpoint), never a trust-all verifier.
        c.setSSLSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory());
        c.setUseCaches(false);
        if(!connection.compareAndSet(null,c)){c.disconnect();throw new IOException("Lease already in use");}
        try{requireCurrent();return c;}catch(IOException e){release(c);throw e;}
    }
    void release(HttpsURLConnection c){if(connection.compareAndSet(c,null))c.disconnect();}
    // Nonblocking retirement used by the process-local catalog coordinator.
    void retire(){invalidate();}
    private void invalidate(){
        invalid.set(true);
        HttpsURLConnection c=connection.getAndSet(null);
        if(c!=null)closers.execute(c::disconnect);
    }
    @Override public void close(){
        invalidate();
        if(registered){registered=false;try{manager.unregisterNetworkCallback(monitor);}catch(RuntimeException ignored){}}
    }
}
