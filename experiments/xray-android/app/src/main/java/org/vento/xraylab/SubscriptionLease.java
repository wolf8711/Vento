package org.vento.xraylab;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.net.*;
import java.io.IOException;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.HttpsURLConnection;

/** One disconnected-only import or refresh keeps one original network, never
 * falls back to default routing or crosses into a newly active VPN session. */
final class SubscriptionLease implements AutoCloseable {
    private static final ExecutorService closers=Executors.newFixedThreadPool(2,r->{
        Thread t=new Thread(r,"vento-subscription-close");t.setDaemon(true);return t;
    });
    private final ConnectivityManager manager;
    private final Network network;
    private final AtomicBoolean invalid=new AtomicBoolean();
    private final AtomicReference<HttpsURLConnection> connection=new AtomicReference<>();
    private boolean registered;
    private final ConnectivityManager.NetworkCallback monitor=new ConnectivityManager.NetworkCallback(){
        @Override public void onAvailable(Network n){if(!network.equals(n))invalidate();}
        @Override public void onLost(Network n){if(network.equals(n))invalidate();}
        @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities caps){
            if(!network.equals(n)||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ||!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))invalidate();
        }
    };
    SubscriptionLease(ConnectivityManager manager,Network network)throws IOException{
        this.manager=manager;this.network=network;
        requireCurrent();
        try{manager.registerDefaultNetworkCallback(monitor);registered=true;requireCurrent();}
        catch(Exception e){close();throw new IOException("Network lease unavailable",e);}
    }
    void requireCurrent()throws IOException{
        if(invalid.get()||Thread.currentThread().isInterrupted()||network==null||!network.equals(TestPing.physical(manager))){
            invalidate();throw new IOException("Network changed");
        }
    }
    HttpsURLConnection open(URL url)throws IOException{
        requireCurrent();
        if(!"https".equals(url.getProtocol()))throw new IOException("HTTPS required");
        HttpsURLConnection c=(HttpsURLConnection)network.openConnection(url,Proxy.NO_PROXY);
        // Keep standard process trust (the instrumentation fixture installs a temporary
        // trust store for its synthetic TLS endpoint), never a trust-all verifier.
        c.setSSLSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory());
        if(!connection.compareAndSet(null,c)){c.disconnect();throw new IOException("Lease already in use");}
        try{requireCurrent();return c;}catch(IOException e){release(c);throw e;}
    }
    void release(HttpsURLConnection c){if(connection.compareAndSet(c,null))c.disconnect();}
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
