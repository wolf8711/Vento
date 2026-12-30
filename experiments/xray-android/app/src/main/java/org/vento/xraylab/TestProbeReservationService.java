package org.vento.xraylab;

import android.app.Service;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.*;
import java.io.IOException;
import java.util.concurrent.*;

/**
 * Private-process reservation for the future native HTTPS probe worker.
 * No dial, DNS, native start or routing change is performed here. The exact
 * caller token owns the shared file lease until explicit release or death.
 */
public final class TestProbeReservationService extends Service {
    private static final String DESCRIPTOR="org.vento.xraylab.ProbeReservation";
    static final int ACQUIRE=IBinder.FIRST_CALL_TRANSACTION, RELEASE=ACQUIRE+1, ACQUIRE_AUTHORIZED=ACQUIRE+2;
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

    private final Binder endpoint=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(DESCRIPTOR);return true;}
            if(code!=ACQUIRE&&code!=RELEASE&&code!=ACQUIRE_AUTHORIZED)return super.onTransact(code,data,reply,flags);
            if(Binder.getCallingUid()!=android.os.Process.myUid())throw new SecurityException("Private probe reservation");
            if(reply==null||(flags&IBinder.FLAG_ONEWAY)!=0)throw new IllegalArgumentException("Synchronous reservation required");
            data.enforceInterface(DESCRIPTOR);
            IBinder token=data.readStrongBinder();
            if(token==null||data.dataAvail()!=0)throw new IllegalArgumentException("Invalid owner token");
            int status;Network network=null;
            if(code==ACQUIRE_AUTHORIZED){
                synchronized(TestProbeReservationService.this){
                    status=acquireAuthorized(token);
                    if(status==OK)network=ownerNetwork;
                }
            }
            else if(code==RELEASE)status=release(token);
            else if(BuildConfig.DEBUG&&("ranchu".equals(Build.HARDWARE)||"goldfish".equals(Build.HARDWARE)))status=acquire(token);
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
            // This service still has NO DNS, socket or native-core operations.
            // A future networking worker must cancel/verify cleanup BEFORE
            // this exact lease may be released, including caller death.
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

