package org.vento.xraylab;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.net.Proxy;
import java.net.URL;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

/** One explicit HTTPS request belongs to exactly one established VPN session. */
final class TestManualProbe {
    interface Task { int run(Check check)throws Exception; }
    static Task defaultTask(){return defaultTask("GET");}
    static Task defaultTask(String method){return check->check.https(new URL("https://connectivitycheck.gstatic.com/generate_204"),null,method);}
    private static final ExecutorService closers=Executors.newFixedThreadPool(2,r->{
        Thread t=new Thread(r,"vento-manual-https-close");t.setDaemon(true);return t;
    });
    static final class Check {
        final long session;
        final Network network;
        final TestVpnProof route;
        final AtomicBoolean cancelled=new AtomicBoolean();
        final AtomicReference<HttpsURLConnection> connection=new AtomicReference<>();
        volatile Future<?> future;
        Check(long session,Network network){this.session=session;this.network=network;TestVpnProof r;try{r=TestVpnService.requireProof(network);}catch(Exception e){r=null;}this.route=r;}
        boolean current(ConnectivityManager manager){
            return !cancelled.get()&&TestVpnService.active&&session>0&&session==TestVpnService.connectedAtElapsed
                &&network.equals(TestVpnService.ownVpn(manager))&&route!=null&&route.matches(network);
        }
        void cancel(){
            cancelled.set(true);
            Future<?> work=future;if(work!=null)work.cancel(true);
            // Do not wait on a network close from the main/UI thread.
            HttpsURLConnection conn=connection.getAndSet(null);
            if(conn!=null)closers.execute(()->conn.disconnect());
        }
        int https(URL url,SSLSocketFactory trust)throws Exception{return https(url,trust,"GET");}
        int https(URL url,SSLSocketFactory trust,String method)throws Exception{
            if(cancelled.get()||route==null||!route.matches(network)||!"https".equals(url.getProtocol())||!("GET".equals(method)||"HEAD".equals(method)))throw new IllegalStateException();
            HttpsURLConnection conn=route.https(url);
            if(trust!=null)conn.setSSLSocketFactory(trust); // synthetic local instrumented test only
            conn.setConnectTimeout(8000);conn.setReadTimeout(8000);conn.setUseCaches(false);
            conn.setInstanceFollowRedirects(false);conn.setRequestMethod(method);
            connection.set(conn);
            try{
                if(cancelled.get()||Thread.currentThread().isInterrupted())throw new IllegalStateException();
                return conn.getResponseCode();
            }finally{if(connection.compareAndSet(conn,null))conn.disconnect();}
        }
    }
    static Check begin(ConnectivityManager manager){
        if(!TestVpnService.active||TestVpnService.connectedAtElapsed<=0)return null;
        long session=TestVpnService.connectedAtElapsed;
        Network network=TestVpnService.ownVpn(manager);
        NetworkCapabilities caps=network==null?null:manager.getNetworkCapabilities(network);
        if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return null;
        Check check=new Check(session,network);
        return check.current(manager)?check:null;
    }
}
