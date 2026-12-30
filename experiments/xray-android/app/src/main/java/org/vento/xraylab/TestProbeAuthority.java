package org.vento.xraylab;

import android.app.Application;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/** Main-process authority for an isolated, not-yet-networking probe worker.
 * The remote worker never reads TestVpnService's process-local flags. */
final class TestProbeAuthority {
    private static final String DESCRIPTOR="org.vento.xraylab.ProbeAuthority";
    private static final int CHECK=IBinder.FIRST_CALL_TRANSACTION, RETIRE=CHECK+1;
    private static final AtomicReference<Permit> current=new AtomicReference<>();
    private static final AtomicLong lastRetired=new AtomicLong(Long.MIN_VALUE/2);

    static Permit issue(ConnectivityManager manager){
        if(!BuildConfig.APPLICATION_ID.equals(Application.getProcessName()))return null;
        Network network=TestPing.physical(manager);
        if(network==null)return null;
        Permit permit=new Permit(manager,network);
        if(!current.compareAndSet(null,permit))return null;
        if(!permit.valid()){permit.close();return null;}
        return permit;
    }
    /** Called before the VPN worker can acquire native ownership. Does not
     * block the UI on a remote Binder or manually release its file lease. */
    static boolean revoke(){
        Permit retired=current.getAndSet(null);
        if(retired!=null){retired.revoked.set(true);lastRetired.set(SystemClock.elapsedRealtime());return true;}
        return SystemClock.elapsedRealtime()-lastRetired.get()<2000;
    }

    static final class Permit extends Binder implements AutoCloseable {
        private final ConnectivityManager manager;
        private final AtomicBoolean revoked=new AtomicBoolean();
        final Network physical;
        private Permit(ConnectivityManager manager,Network physical){this.manager=manager;this.physical=physical;}
        private boolean valid(){
            if(revoked.get()||current.get()!=this||!physical.equals(TestPing.physical(manager)))return false;
            return !revoked.get()&&current.get()==this;
        }
        @Override public void close(){
            revoked.set(true);
            if(current.get()==this){
                lastRetired.set(SystemClock.elapsedRealtime());
                current.compareAndSet(this,null);
            }
        }
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(DESCRIPTOR);return true;}
            if(code!=CHECK&&code!=RETIRE)return super.onTransact(code,data,reply,flags);
            if(Binder.getCallingUid()!=android.os.Process.myUid()||Binder.getCallingPid()==android.os.Process.myPid())
                throw new SecurityException("Private remote authority only");
            if(reply==null||(flags&IBinder.FLAG_ONEWAY)!=0)throw new IllegalArgumentException("Synchronous check required");
            data.enforceInterface(DESCRIPTOR);
            if(data.dataAvail()!=0)throw new IllegalArgumentException("Unexpected authority data");
            if(code==RETIRE){close();reply.writeNoException();return true;}
            boolean valid=valid();
            if(!valid)revoked.set(true); // sticky, even if the same Network later returns
            reply.writeNoException();reply.writeInt(valid?1:0);
            if(valid)physical.writeToParcel(reply,0);
            return true;
        }
    }

    /** Remote side consults exactly the main-issued Binder, not static flags
     * inherited by a separate app process. Failure is denial. */
    static Network capture(IBinder permit){
        if(permit==null)return null;
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{
            data.writeInterfaceToken(DESCRIPTOR);
            if(!permit.transact(CHECK,data,reply,0))return null;
            reply.readException();
            if(reply.readInt()!=1)return null;
            Network network=Network.CREATOR.createFromParcel(reply);
            return reply.dataAvail()==0?network:null;
        }catch(RemoteException|RuntimeException e){return null;}
        finally{reply.recycle();data.recycle();}
    }
    static boolean authorized(IBinder permit){return capture(permit)!=null;}
    static void retire(IBinder permit){
        if(permit==null)return;
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{data.writeInterfaceToken(DESCRIPTOR);if(permit.transact(RETIRE,data,reply,0))reply.readException();}
        catch(RemoteException|RuntimeException ignored){}
        finally{reply.recycle();data.recycle();}
    }
}
