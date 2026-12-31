package org.vento.xraylab;

import java.io.IOException;

/**
 * Process-local serialization for catalog writers and optional scheduled refresh.
 * Manual actions preempt automatic work; a scheduled run cannot replace a catalog
 * after manual ownership or its own session/settings have been retired.
 *
 * The cancellation callback must only mark the exact lease invalid and arrange
 * asynchronous socket close. It must not call this class or block on network I/O.
 * Commit callback must be local-only and recheck catalog CAS and route before save.
 * No scheduler or network operation is enabled by this helper.
 */
final class TestRefreshOwnership {
    static final TestRefreshOwnership SHARED=new TestRefreshOwnership();
    interface Commit { long run() throws Exception; }
    private Permit current;
    static final class Permit {
        final boolean automatic;
        final String source;
        private Runnable cancel;
        private boolean retired;
        private Permit(boolean automatic,String source){this.automatic=automatic;this.source=source;}
    }
    synchronized Permit beginAutomatic(String source){
        if(current!=null||source==null||source.isEmpty())return null;
        return current=new Permit(true,source);
    }
    synchronized Permit beginManual(String source){
        if(current!=null&&!current.automatic)return null; // another explicit writer is busy
        if(current!=null)retireLocked(current);
        return current=new Permit(false,source==null?"":source);
    }
    private boolean owns(Permit permit){return permit!=null&&permit==current&&!permit.retired;}
    synchronized boolean valid(Permit permit){return owns(permit);}
    synchronized void requireCurrent(Permit permit)throws IOException {
        if(!owns(permit))throw new IOException("Refresh retired");
    }
    synchronized boolean attach(Permit permit,Runnable cancellation){
        if(cancellation==null)throw new IllegalArgumentException("Cancellation is required");
        if(!owns(permit)){cancellation.run();return false;}
        if(permit.cancel!=null)throw new IllegalStateException("Refresh already owns a lease");
        permit.cancel=cancellation;
        return true;
    }
    synchronized long commit(Permit permit,Commit localCommit)throws Exception {
        requireCurrent(permit);
        return localCommit.run();
    }
    // Called on disabling schedule, change of interval or retiring verified VPN.
    synchronized void retireAutomatic(){
        if(current!=null&&current.automatic)retireLocked(current);
    }
    // Exact permit only, harmless even when a late finally runs after a successor.
    synchronized void finish(Permit permit){
        if(owns(permit))retireLocked(permit);
    }
    private void retireLocked(Permit permit){
        permit.retired=true;current=null;
        Runnable cancel=permit.cancel;permit.cancel=null;
        if(cancel!=null)cancel.run();
    }
}
