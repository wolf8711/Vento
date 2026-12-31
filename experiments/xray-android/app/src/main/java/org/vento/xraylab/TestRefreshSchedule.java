package org.vento.xraylab;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.PersistableBundle;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Opt-in periodic schedule; never uses a wakeup alarm or a direct network. */
final class TestRefreshSchedule {
    static final int JOB_ID=0x56454e;
    static final String PREFERENCES="scheduled-refresh-config-v1";
    static final long[] INTERVALS={1800000L,3600000L,7200000L,21600000L,43200000L,86400000L};
    private static final AtomicReference<Run> active=new AtomicReference<>();
    private static final java.util.concurrent.ExecutorService settingsWorker=java.util.concurrent.Executors.newSingleThreadExecutor();
    private static final AtomicBoolean settingsPending=new AtomicBoolean();
    static boolean saving(){return settingsPending.get();}
    static boolean configureAsync(Context context,boolean enabled,long interval,java.util.function.Consumer<Boolean> done){
        if(!settingsPending.compareAndSet(false,true))return false;
        Context app=context.getApplicationContext();
        settingsWorker.execute(()->{
            boolean saved=false;
            try{saved=configure(app,enabled,interval);}
            catch(RuntimeException rejected){TestDiagnostics.event("SCHEDULED_JOB_REJECTED");}
            finally{settingsPending.set(false);done.accept(saved);}
        });
        return true;
    }
    private TestRefreshSchedule(){}
    static final class Config {
        final boolean enabled;
        final long interval,generation;
        Config(boolean enabled,long interval,long generation){this.enabled=enabled;this.interval=interval;this.generation=generation;}
    }
    static Config read(Context context){
        try{
            SharedPreferences p=context.getSharedPreferences(PREFERENCES,Context.MODE_PRIVATE);
            return new Config(p.getBoolean("enabled",false),TestRefreshTiming.chosenInterval(p.getLong("interval",TestRefreshTiming.DEFAULT_MS)),p.getLong("generation",0));
        }catch(RuntimeException invalid){return new Config(false,TestRefreshTiming.DEFAULT_MS,0);}
    }
    static int choice(long interval){for(int i=0;i<INTERVALS.length;i++)if(INTERVALS[i]==interval)return i;return 3;}
    // Called on background catalog worker. Disable/change invalidates the run before
    // touching disk or JobScheduler. A late stop only cancels its own exact run.
    static synchronized boolean configure(Context context,boolean enabled,long requested){
        Context app=context.getApplicationContext();
        long interval=TestRefreshTiming.chosenInterval(requested);
        Config prior=read(app);
        JobScheduler scheduler=app.getSystemService(JobScheduler.class);
        if(scheduler==null)return false;
        if(prior.enabled==enabled&&prior.interval==interval){
            if(!enabled){
                Run old=active.getAndSet(null);if(old!=null)old.cancel();
                scheduler.cancel(JOB_ID);return true;
            }
            JobInfo candidate=scheduler.getPendingJob(JOB_ID);
            if(candidate!=null&&candidate.getExtras().getLong("generation",-1)==prior.generation)return true;
        }
        Run old=active.getAndSet(null);if(old!=null)old.cancel();
        scheduler.cancel(JOB_ID);
        long generation=prior.generation==Long.MAX_VALUE?1:prior.generation+1;
        SharedPreferences p=app.getSharedPreferences(PREFERENCES,Context.MODE_PRIVATE);
        if(!p.edit().putBoolean("enabled",enabled).putLong("interval",interval).putLong("generation",generation).commit()){
            p.edit().putBoolean("enabled",false).commit();return false;
        }
        if(!enabled)return true;
        PersistableBundle extras=new PersistableBundle();extras.putLong("generation",generation);extras.putLong("interval",interval);
        try{
            JobInfo info=new JobInfo.Builder(JOB_ID,new ComponentName(app,TestRefreshJob.class))
                    .setPeriodic(interval).setPersisted(true).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setExtras(extras).build();
            if(scheduler.schedule(info)==JobScheduler.RESULT_SUCCESS)return true;
        }catch(RuntimeException rejected){TestDiagnostics.event("SCHEDULED_JOB_REJECTED");}
        p.edit().putBoolean("enabled",false).commit();scheduler.cancel(JOB_ID);return false;
    }
    static final class Run {
        final Context app;
        final long generation,interval;
        private final AtomicBoolean cancelled=new AtomicBoolean();
        private final AtomicReference<SubscriptionLease> lease=new AtomicReference<>();
        Run(Context app,long generation,long interval){this.app=app;this.generation=generation;this.interval=interval;}
        boolean valid(){
            if(cancelled.get()||active.get()!=this)return false;
            Config config=read(app);
            return config.enabled&&config.generation==generation&&config.interval==interval;
        }
        boolean attach(SubscriptionLease next){
            if(!lease.compareAndSet(null,next))return false;
            if(valid())return true;
            clear(next);next.retire();return false;
        }
        void clear(SubscriptionLease next){lease.compareAndSet(next,null);}
        void cancel(){cancelled.set(true);SubscriptionLease l=lease.getAndSet(null);if(l!=null)l.retire();}
    }
    static synchronized Run begin(Context app,long generation,long interval){
        Config config=read(app);
        if(!config.enabled||config.generation!=generation||config.interval!=interval)return null;
        Run run=new Run(app.getApplicationContext(),generation,interval);
        return active.compareAndSet(null,run)?run:null;
    }
    // A settings change and an already-admitted local catalog transaction have
    // a defined ordering. Never hold this lock while fetching or on the UI.
    static synchronized long commit(Run run,TestRefreshOwnership.Commit local)throws Exception{
        if(run==null||!run.valid())throw new java.io.IOException("Schedule retired");
        return local.run();
    }
    static void end(Run run){if(run==null)return;run.cancel();active.compareAndSet(run,null);}
}
