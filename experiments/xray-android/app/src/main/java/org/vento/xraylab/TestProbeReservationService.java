package org.vento.xraylab;

import android.app.Service;
import android.app.Application;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.DnsResolver;
import android.net.InetAddresses;
import android.net.NetworkCapabilities;
import android.os.*;
import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.net.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.*;
import org.json.*;
import libXray.LibXray;
import java.util.concurrent.*;

/**
 * Private-process single-use HTTPS worker. The exact main-issued permit owns
 * the shared native lease from reservation through confirmed core shutdown.
 * The private worker can only bind its exact numeric upstream; no fallback.
 */
public final class TestProbeReservationService extends Service {
    private static final String DESCRIPTOR="org.vento.xraylab.ProbeReservation";
    static final int ACQUIRE=IBinder.FIRST_CALL_TRANSACTION, RELEASE=ACQUIRE+1, ACQUIRE_AUTHORIZED=ACQUIRE+2, MEASURE=ACQUIRE+3, FIXTURE_MEASURE=ACQUIRE+4, FIXTURE_SENT=ACQUIRE+5, FIXTURE_DNS_SENT=ACQUIRE+6;
    static final int OK=1, BUSY=0, ERROR=-1;
    private TestNativeLease lease;
    private IBinder owner;
    private Network ownerNetwork;
    private IBinder.DeathRecipient death;
    private boolean poisoned,destroyed;
    private final ScheduledExecutorService checks=Executors.newSingleThreadScheduledExecutor(r->{
        Thread t=new Thread(r,"vento-probe-authority");t.setDaemon(true);return t;
    });
    private ScheduledFuture<?> checkTask;
    private static final AtomicReference<Worker> ACTIVE=new AtomicReference<>();
    private static boolean controllerInstalled;
    private static final ScheduledExecutorService deadlines=Executors.newSingleThreadScheduledExecutor(r->{
        Thread t=new Thread(r,"vento-probe-worker-deadline");t.setDaemon(true);return t;
    });
    private static boolean fixtureAllowed(){
        return BuildConfig.DEBUG&&("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE));
    }
    private static boolean privateProcess(){return (BuildConfig.APPLICATION_ID+":https_probe").equals(Application.getProcessName());}
    private static void killPrivate(){
        if(privateProcess())android.os.Process.killProcess(android.os.Process.myPid());
    }
    private static final class Worker {
        final TestProbeReservationService service;final IBinder token;final Network physical;
        final AtomicReference<String> ip=new AtomicReference<>();final int port;
        final CancellationSignal dnsSignal=new CancellationSignal();
        final CompletableFuture<InetAddress> dnsAnswer=new CompletableFuture<>();
        final AtomicBoolean dnsDispatched=new AtomicBoolean();
        final AtomicBoolean retired=new AtomicBoolean();
        final AtomicInteger allowed=new AtomicInteger();
        final TestHttpsProbe.Control control=new TestHttpsProbe.Control();
        Worker(TestProbeReservationService service,IBinder token,Network physical,int port){
            this.service=service;this.token=token;this.physical=physical;this.port=port;
        }
        boolean valid(){
            return !retired.get()&&ACTIVE.get()==this&&service.validNetwork(token,physical)&&!retired.get()&&ACTIVE.get()==this;
        }
        void retire(){
            if(retired.compareAndSet(false,true)){
                // Arm the watchdog before cancellation, which may call the OS.
                // Do not release the OS lease while native calls may still be alive.
                deadlines.schedule(()->{if(ACTIVE.get()==this)killPrivate();},1500,TimeUnit.MILLISECONDS);
                control.cancel();
                dnsAnswer.cancel(false);
                dnsSignal.cancel();
            }
        }
    }
    private static synchronized void installController()throws Exception{
        if(controllerInstalled)return;
        if(!privateProcess())throw new SecurityException("Not the private process");
        LibXray.registerProbeEndpointController((network,ip,port,fd)->{
            Worker w=ACTIVE.get();
            if(w==null||!("tcp".equals(network)||"tcp4".equals(network)||"tcp6".equals(network))||
                w.ip.get()==null||!w.ip.get().equals(ip)||w.port!=port||!w.valid())return false;
            try(ParcelFileDescriptor duplicate=ParcelFileDescriptor.fromFd((int)fd)){
                w.physical.bindSocket(duplicate.getFileDescriptor());
                if(!w.valid())return false;
                w.allowed.incrementAndGet();return true;
            }catch(Exception e){return false;}
        });
        controllerInstalled=true;
    }
    private static JSONObject invoke(String method,JSONObject payload)throws Exception{
        JSONObject request=new JSONObject().put("apiVersion",3).put("method",method);
        if(payload!=null)request.put("payload",payload);
        JSONObject result=new JSONObject(LibXray.invoke(request.toString()));
        if(!result.getBoolean("success"))throw new IOException("Native probe "+method+" failed");
        return result.optJSONObject("data");
    }
    private static boolean running()throws Exception{return invoke("getXrayState",null).getBoolean("running");}
    private static boolean stopConfirmed(){
        try{if(running())invoke("stopXray",null);return !running();}
        catch(Throwable e){return false;}
    }
    private static InetAddress numericIPv4(String ip)throws Exception{
        String[] parts=ip.split("\\.",-1);if(parts.length!=4)throw new IOException("Numeric IPv4 only");
        byte[] address=new byte[4];
        for(int i=0;i<4;i++){int n=Integer.parseInt(parts[i]);if(n<0||n>255||!Integer.toString(n).equals(parts[i]))throw new IOException("Numeric IPv4 only");address[i]=(byte)n;}
        return InetAddress.getByAddress(address);
    }
    /** Resolve at most one IPv4 on the exact authorized physical Network.
     * ACTIVE and the native lease are published before DNS dispatch; retirement
     * cancels both the OS request and the blocked Binder worker. */
    private static InetAddress resolve(Worker w,String host,int timeout)throws Exception{
        if(!w.valid())throw new CancellationException();
        if(host==null)throw new UnknownHostException("Missing host");
        if(InetAddresses.isNumericAddress(host))return numericIPv4(host);
        if(host.length()>253||!host.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")||host.matches("[0-9.]+"))
            throw new UnknownHostException("Unsupported host");
        if(!w.valid())throw new CancellationException();
        try{
            DnsResolver.getInstance().query(w.physical,host,DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP|DnsResolver.FLAG_NO_CACHE_STORE,Runnable::run,w.dnsSignal,
                new DnsResolver.Callback<java.util.List<InetAddress>>(){
                    @Override public void onAnswer(java.util.List<InetAddress> answers,int rcode){
                        if(w.retired.get()||w.dnsSignal.isCanceled()){w.dnsAnswer.cancel(false);return;}
                        if(rcode==0)for(InetAddress answer:answers){
                            if(answer instanceof Inet4Address&&!answer.isAnyLocalAddress()&&!answer.isLoopbackAddress()&&!answer.isMulticastAddress()){
                                w.dnsAnswer.complete(answer);return;
                            }
                        }
                        w.dnsAnswer.completeExceptionally(new UnknownHostException("No IPv4 answer"));
                    }
                    @Override public void onError(DnsResolver.DnsException error){w.dnsAnswer.completeExceptionally(error);}
                });
            w.dnsDispatched.set(true);
            InetAddress address=w.dnsAnswer.get(Math.min(timeout,2500),TimeUnit.MILLISECONDS);
            if(!w.valid())throw new CancellationException();
            return address;
        }catch(Exception e){w.dnsAnswer.cancel(false);w.dnsSignal.cancel();throw e;}
    }
    private static SSLSocketFactory fixtureTrust(String cert)throws Exception{
        byte[] der=android.util.Base64.decode(cert,android.util.Base64.DEFAULT);
        if(der.length>8192)throw new IOException("Fixture certificate too large");
        java.security.cert.Certificate leaf=java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        java.security.KeyStore trust=java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        trust.load(null,null);trust.setCertificateEntry("fixture",leaf);
        TrustManagerFactory managers=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());managers.init(trust);
        SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(null,managers.getTrustManagers(),null);return ssl.getSocketFactory();
    }
    private static TestHttpsProbe.Result denied(String stage){return new TestHttpsProbe.Result(false,-1,stage,false);}
    private TestHttpsProbe.Result measure(IBinder token,String link,int method,String fixture,int timeout){
        if(!privateProcess()||link==null||link.length()>8192||method<0||(method>=TestHttpsProbe.Method.values().length&&(fixture==null||method!=2))||
            timeout<500||timeout>8000)return denied("INVALID");
        TestProfiles.Row row;String host;int port;TestHttpsProbe.Target target;SSLSocketFactory factory;
        try{
            TestProfiles.Result parsed=TestProfiles.parse(link);
            if(parsed.rows.size()!=1||!TestHttpsProbe.eligible(parsed.rows.get(0)))return denied("INELIGIBLE");
            row=parsed.rows.get(0);JSONObject settings=row.profile.outbound.getJSONObject("settings");
            host=settings.getString("address");port=settings.getInt("port");
            if(fixture!=null){
                if(!fixtureAllowed()||fixture.length()>12000||!java.util.Arrays.asList("10.0.2.2","probe-remote.vento-fixture.test","probe-missing.vento-fixture.test","probe-hold.vento-fixture.test").contains(host)||!java.util.Arrays.asList(18443,18446,18450,18451,18452,18453,18454,18455,18457,18461,18462,18463,19400,19401).contains(port))return denied("FIXTURE_DENIED");
                factory=fixtureTrust(fixture);
                target=new TestHttpsProbe.Target("198.18.0.1",18456,method==0?"/probe-remote-get":method==1?"/probe-remote-head":"/probe-remote-hold");
            }else{
                factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
                target=TestHttpsProbe.Target.production();
            }
        }catch(Exception e){return denied("INELIGIBLE");}
        Worker w;
        synchronized(this){
            if(poisoned||destroyed||owner==null||!owner.equals(token)||ownerNetwork==null||ACTIVE.get()!=null||
                !validNetwork(token,ownerNetwork))return denied("OWNER");
            w=new Worker(this,token,ownerNetwork,port);
            if(!ACTIVE.compareAndSet(null,w))return denied("OWNER");
        }
        ScheduledFuture<?> deadline=deadlines.schedule(w::retire,timeout+3000L,TimeUnit.MILLISECONDS);
        TestHttpsProbe.Result result=denied("NATIVE");boolean clean=false;
        try{
            result=denied("DNS");
            InetAddress address=resolve(w,host,timeout);
            if(!w.valid()||!w.ip.compareAndSet(null,address.getHostAddress()))throw new CancellationException();
            if(fixture!=null&&!"10.0.2.2".equals(address.getHostAddress()))throw new IOException("Unexpected fixture answer");
            result=denied("NATIVE");
            installController();
            if(!w.valid()||running())throw new IOException("Native owner unavailable");
            TestHttpsProbe.Credentials credentials=TestHttpsProbe.Credentials.create();int local;
            try(ServerSocket s=new ServerSocket(0,1,InetAddress.getByAddress(new byte[]{127,0,0,1}))){local=s.getLocalPort();}
            JSONObject config=TestHttpsProbe.configuration(row,address,local,credentials);
            JSONObject payload=new JSONObject().put("xrayJson",config.toString());
            invoke("testXray",payload);
            if(!w.valid())throw new IOException("Permit retired");
            invoke("runXray",payload);
            if(!running()||!w.valid())throw new IOException("Permit retired");
            result=TestHttpsProbe.measure(local,credentials,target,method==2?TestHttpsProbe.Method.GET:TestHttpsProbe.Method.values()[method],w.control,timeout,factory);
            if(w.allowed.get()==0)result=denied("NO_ENDPOINT_WITNESS");
        }catch(Exception e){/* keep the failed stage; no direct fallback */}
        finally{
            // Forbid further sockets even if core shutdown stalls.
            boolean validBefore=w.valid();
            w.retire();
            clean=stopConfirmed();
            synchronized(this){
                if(clean&&ACTIVE.compareAndSet(w,null)){
                    // The worker has ended; only now may the exact owner release.
                    if(!validBefore||!validNetwork(token,w.physical))result=denied("RETIRED");
                    if(release(token)!=OK)clean=false;
                }else{clean=false;poisoned=true;}
            }
            deadline.cancel(false);
            if(!clean){killPrivate();result=denied("CLEANUP");}
        }
        return result;
    }

    private final Binder endpoint=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(DESCRIPTOR);return true;}
            if(code!=ACQUIRE&&code!=RELEASE&&code!=ACQUIRE_AUTHORIZED&&code!=MEASURE&&code!=FIXTURE_MEASURE&&code!=FIXTURE_SENT&&code!=FIXTURE_DNS_SENT)return super.onTransact(code,data,reply,flags);
            if(Binder.getCallingUid()!=android.os.Process.myUid())throw new SecurityException("Private probe reservation");
            if(reply==null||(flags&IBinder.FLAG_ONEWAY)!=0)throw new IllegalArgumentException("Synchronous reservation required");
            data.enforceInterface(DESCRIPTOR);
            IBinder token=data.readStrongBinder();
            if(token==null)throw new IllegalArgumentException("Invalid owner token");
            if(code==MEASURE||code==FIXTURE_MEASURE){
                String link=data.readString();int method=data.readInt(),timeout=data.readInt();
                String cert=code==FIXTURE_MEASURE?data.readString():null;
                if(data.dataAvail()!=0)throw new IllegalArgumentException("Unexpected measurement data");
                TestHttpsProbe.Result result=code==FIXTURE_MEASURE&&(cert==null||!fixtureAllowed())?denied("FIXTURE_DENIED"):measure(token,link,method,cert,timeout);
                reply.writeNoException();reply.writeInt(result.ok?1:0);reply.writeInt(result.ms);reply.writeString(result.stage);reply.writeInt(result.cancelled?1:0);return true;
            }
            if(data.dataAvail()!=0)throw new IllegalArgumentException("Invalid owner token");
            if(code==FIXTURE_SENT||code==FIXTURE_DNS_SENT){
                Worker w=ACTIVE.get();reply.writeNoException();reply.writeInt(fixtureAllowed()&&w!=null&&w.token.equals(token)&&(code==FIXTURE_SENT?w.control.requestSent.get():w.dnsDispatched.get())?1:0);return true;
            }
            int status;Network network=null;
            if(code==ACQUIRE_AUTHORIZED){
                synchronized(TestProbeReservationService.this){
                    status=acquireAuthorized(token);
                    if(status==OK)network=ownerNetwork;
                }
            }
            else if(code==RELEASE)status=release(token);
            else if(fixtureAllowed())status=acquire(token);
            else status=ERROR; // raw reservation is fixture-only
            reply.writeNoException();reply.writeInt(status);reply.writeInt(android.os.Process.myPid());
            reply.writeInt(network!=null?1:0);
            if(network!=null)network.writeToParcel(reply,0);
            return true;
        }
    };
    @Override public IBinder onBind(Intent intent){return endpoint;}

    // The main process supplies the Network. Independently reject it if the
    // remote process no longer observes that same current physical network.
    private boolean currentPhysical(Network expected){
        if(expected==null)return false;
        try{
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        if(manager==null||!expected.equals(manager.getActiveNetwork()))return false;
        NetworkCapabilities caps=manager.getNetworkCapabilities(expected);
        return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            &&!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            &&expected.equals(manager.getActiveNetwork());
        }catch(RuntimeException denied){return false;}
    }
    private boolean validNetwork(IBinder token,Network expected){
        Network captured=TestProbeAuthority.capture(token);
        boolean valid=expected!=null&&expected.equals(captured)&&currentPhysical(expected);
        if(!valid)TestProbeAuthority.retire(token);
        return valid;
    }
    private synchronized int acquireAuthorized(IBinder token){
        Network expected=TestProbeAuthority.capture(token);
        if(!currentPhysical(expected)){if(expected!=null)TestProbeAuthority.retire(token);return BUSY;}
        int result=acquire(token);
        if(result!=OK)return result;
        if(!validNetwork(token,expected)){release(token);return BUSY;}
        ownerNetwork=expected;
        try{
            checkTask=checks.scheduleWithFixedDelay(()->{
                synchronized(TestProbeReservationService.this){
                    if(owner!=null&&owner.equals(token)&&!validNetwork(token,expected))release(token);
                }
            },0,50,TimeUnit.MILLISECONDS);
        }catch(RejectedExecutionException e){release(token);return ERROR;}
        return OK;
    }

    private synchronized int acquire(IBinder token){
        if(poisoned||destroyed)return ERROR;
        if(owner!=null)return BUSY;
        try{
            lease=TestNativeLease.tryAcquire(getNoBackupFilesDir());
            if(lease==null)return BUSY;
            owner=token;death=()->release(token);
            try{token.linkToDeath(death,0);}
            catch(RemoteException e){release(token);return ERROR;}
            return OK;
        }catch(IOException|RuntimeException e){poisoned=true;return ERROR;}
    }
    private synchronized int release(IBinder token){
        if(owner==null||!owner.equals(token))return BUSY;
        if(poisoned)return ERROR;
        Worker w=ACTIVE.get();
        if(w!=null&&w.token.equals(token)){w.retire();return BUSY;}
        try{
            if(checkTask!=null){checkTask.cancel(false);checkTask=null;}
            if(death!=null){
                try{owner.unlinkToDeath(death,0);}catch(java.util.NoSuchElementException ignored){}
            }
            lease.close();
            lease=null;owner=null;ownerNetwork=null;death=null;
            return OK;
        }catch(IOException|RuntimeException e){
            // Do not admit a successor if the cleanup was not confirmed.
            poisoned=true;return ERROR;
        }
    }
    @Override public synchronized void onDestroy(){
        destroyed=true;
        checks.shutdownNow();
        if(owner!=null)release(owner);
        super.onDestroy();
    }
    static TestHttpsProbe.Result requestMeasurement(IBinder service,IBinder owner,String link,int method,int timeout,String fixtureCert)throws RemoteException{
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{
            data.writeInterfaceToken(DESCRIPTOR);data.writeStrongBinder(owner);data.writeString(link);data.writeInt(method);data.writeInt(timeout);
            if(fixtureCert!=null)data.writeString(fixtureCert);
            if(!service.transact(fixtureCert==null?MEASURE:FIXTURE_MEASURE,data,reply,0))throw new RemoteException("Measurement unavailable");
            reply.readException();return new TestHttpsProbe.Result(reply.readInt()==1,reply.readInt(),reply.readString(),reply.readInt()==1);
        }finally{reply.recycle();data.recycle();}
    }
    static boolean fixtureSent(IBinder service,IBinder owner)throws RemoteException{return fixtureEvent(service,owner,FIXTURE_SENT);}
    static boolean fixtureDnsSent(IBinder service,IBinder owner)throws RemoteException{return fixtureEvent(service,owner,FIXTURE_DNS_SENT);}
    private static boolean fixtureEvent(IBinder service,IBinder owner,int code)throws RemoteException{
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{data.writeInterfaceToken(DESCRIPTOR);data.writeStrongBinder(owner);if(!service.transact(code,data,reply,0))return false;
            reply.readException();return reply.readInt()==1;
        }finally{reply.recycle();data.recycle();}
    }
    static final class Result {
        final int status,pid;final Network physical;
        Result(int status,int pid,Network physical){this.status=status;this.pid=pid;this.physical=physical;}
    }
    static Result request(IBinder service,int command,IBinder owner)throws RemoteException{
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{
            data.writeInterfaceToken(DESCRIPTOR);data.writeStrongBinder(owner);
            if(!service.transact(command,data,reply,0))throw new RemoteException("Reservation unavailable");
            reply.readException();int status=reply.readInt(),pid=reply.readInt();
            Network physical=reply.readInt()==1?Network.CREATOR.createFromParcel(reply):null;
            if(reply.dataAvail()!=0)throw new RemoteException("Unexpected reservation result");
            return new Result(status,pid,physical);
        }finally{reply.recycle();data.recycle();}
    }
}

