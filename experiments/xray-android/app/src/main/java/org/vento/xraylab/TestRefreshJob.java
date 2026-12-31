package org.vento.xraylab;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.os.Handler;
import android.os.Looper;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Framework job. Only the exact opted-in generation can invoke the due worker. */
public final class TestRefreshJob extends JobService {
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private JobParameters current;
    private TestRefreshSchedule.Run running;
    @Override public boolean onStartJob(JobParameters params){
        if(params.getJobId()!=TestRefreshSchedule.JOB_ID||current!=null)return false;
        // The schedule lock is acquired off the main thread.
        current=params;
        worker.execute(()->{
            TestRefreshSchedule.Run run=TestRefreshSchedule.begin(getApplicationContext(),
                    params.getExtras().getLong("generation",-1),params.getExtras().getLong("interval",-1));
            boolean accepted=false;
            try{
                if(run!=null){
                    // Wait for main-thread lifecycle to publish the run before any request.
                    java.util.concurrent.FutureTask<Boolean> admission=new java.util.concurrent.FutureTask<>(()->{
                        if(current!=params)return false;
                        running=run;return true;
                    });
                    main.post(admission);
                    accepted=admission.get();
                    if(accepted&&run.valid()){
                        TestDiagnostics.event("SCHEDULED_JOB_STARTED");
                        TestSubscriptions.Snapshot snapshot=TestSubscriptions.snapshot(this);
                        for(TestSubscriptions.Group group:snapshot.groups){
                            if(!run.valid())break;
                            TestRefreshEngine.Outcome result=TestRefreshEngine.runOne(this,group.snapshotId,run.interval,System.currentTimeMillis(),run);
                            if(result==TestRefreshEngine.Outcome.NO_ROUTE||result==TestRefreshEngine.Outcome.BUSY||result==TestRefreshEngine.Outcome.STALE){
                                TestDiagnostics.event("SCHEDULED_JOB_DEFERRED reason="+result);break;
                            }
                        }
                    }
                }
            }catch(Exception ignored){TestDiagnostics.event("SCHEDULED_JOB_FAILED");}
            finally{
                TestRefreshSchedule.end(run);
                TestDiagnostics.event("SCHEDULED_JOB_WORKER_RETIRED");
                main.post(()->{
                    if(current!=params)return;
                    current=null;running=null;
                    TestDiagnostics.event("SCHEDULED_JOB_FINISHED");
                    jobFinished(params,false);
                });
            }
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters params){
        if(current!=null&&current.getJobId()==params.getJobId()
                &&current.getExtras().getLong("generation",-1)==params.getExtras().getLong("generation",-1)
                &&current.getExtras().getLong("interval",-1)==params.getExtras().getLong("interval",-1)){
            TestRefreshSchedule.end(running);current=null;running=null;
        }
        return false; // periodic job remains scheduled; no immediate retry
    }
    @Override public void onDestroy(){
        TestRefreshSchedule.end(running);current=null;running=null;
        worker.shutdownNow();super.onDestroy();
    }
}
