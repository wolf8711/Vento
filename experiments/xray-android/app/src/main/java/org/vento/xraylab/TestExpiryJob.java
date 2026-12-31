package org.vento.xraylab;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.os.Handler;
import android.os.Looper;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Framework job for local expiry metadata, deliberately has no network constraint. */
public final class TestExpiryJob extends JobService {
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private JobParameters current;
    private AtomicBoolean active;
    @Override public boolean onStartJob(JobParameters params){
        if(params.getJobId()!=TestExpirySchedule.JOB_ID||current!=null)return false;
        current=params;
        AtomicBoolean valid=new AtomicBoolean(true);
        active=valid;
        worker.execute(()->{
            try{TestExpirySchedule.scan(this,params.getExtras().getLong("generation",-1),valid::get);}
            finally{main.post(()->{if(current!=params||active!=valid)return;current=null;active=null;valid.set(false);jobFinished(params,false);TestDiagnostics.event("EXPIRY_JOB_FINISHED");});}
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters params){
        // A delayed stop for a prior generation cannot retire its successor.
        if(current!=null&&current.getJobId()==params.getJobId()
            &&current.getExtras().getLong("generation",-1)==params.getExtras().getLong("generation",-2)){
            if(active!=null)active.set(false);active=null;current=null;
        }
        return false;
    }
    @Override public void onDestroy(){
        if(active!=null)active.set(false);active=null;current=null;
        worker.shutdownNow();super.onDestroy();
    }
}
