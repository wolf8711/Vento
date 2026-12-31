package org.vento.xraylab;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.PersistableBundle;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Opt-in local-only reminders. Never requests a subscription or changes VPN.
 * Only aggregate counts are exposed to notifications, not names, URLs or IDs. */
final class TestExpirySchedule {
    static final int JOB_ID=0x564550, NOTIFICATION_ID=0x564551;
    static final String CHANNEL="vento-subscription-expiry", PREFS="expiry-reminder-v1";
    private static final long PERIOD=6L*3600000L;
    private static final ExecutorService settingsWorker=Executors.newSingleThreadExecutor();
    private static final AtomicBoolean pending=new AtomicBoolean();
    private TestExpirySchedule(){}
    static final class Config {
        final boolean enabled;
        final int days;
        final long generation;
        Config(boolean enabled,int days,long generation){this.enabled=enabled;this.days=days;this.generation=generation;}
    }
    static Config read(Context context){
        try {
            SharedPreferences p=context.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
            return new Config(p.getBoolean("enabled",false),TestExpiry.lead(p.getInt("days",3)),p.getLong("generation",0));
        }catch(RuntimeException invalid){return new Config(false,3,0);}
    }
    static boolean saving(){return pending.get();}
    static boolean configureAsync(Context context,boolean enabled,int requested,java.util.function.Consumer<Boolean> done){
        if(!pending.compareAndSet(false,true))return false;
        Context app=context.getApplicationContext();
        settingsWorker.execute(()->{
            boolean ok=false;
            try{ok=configure(app,enabled,requested);}
            catch(RuntimeException rejected){TestDiagnostics.event("EXPIRY_CONFIG_FAILED");}
            finally{pending.set(false);done.accept(ok);}
        });
        return true;
    }
    static synchronized boolean configure(Context context,boolean enabled,int requested){
        Context app=context.getApplicationContext();
        JobScheduler scheduler=app.getSystemService(JobScheduler.class);
        NotificationManager notifications=app.getSystemService(NotificationManager.class);
        if(scheduler==null||notifications==null)return false;
        Config old=read(app);
        int days=TestExpiry.lead(requested);
        JobInfo previous=scheduler.getPendingJob(JOB_ID);
        if(old.enabled==enabled&&old.days==days&&enabled&&previous!=null
            &&previous.getExtras().getLong("generation",-1)==old.generation)return true;
        scheduler.cancel(JOB_ID);
        notifications.cancel(NOTIFICATION_ID);
        long generation=old.generation==Long.MAX_VALUE?1:old.generation+1;
        SharedPreferences p=app.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        if(!p.edit().putBoolean("enabled",enabled).putInt("days",days).putLong("generation",generation).remove("delivered").commit()){
            p.edit().putBoolean("enabled",false).commit();return false;
        }
        if(!enabled)return true;
        try{
            notifications.createNotificationChannel(new NotificationChannel(CHANNEL,"Срок подписок",NotificationManager.IMPORTANCE_LOW));
            PersistableBundle extras=new PersistableBundle();extras.putLong("generation",generation);
            JobInfo job=new JobInfo.Builder(JOB_ID,new ComponentName(app,TestExpiryJob.class))
                .setPeriodic(PERIOD).setPersisted(true).setExtras(extras).build();
            if(scheduler.schedule(job)==JobScheduler.RESULT_SUCCESS)return true;
        }catch(RuntimeException rejected){TestDiagnostics.event("EXPIRY_CONFIG_FAILED");}
        p.edit().putBoolean("enabled",false).commit();scheduler.cancel(JOB_ID);return false;
    }
    // Local catalog load can take time. Revalidate exact generation and the
    // observed revision under lock immediately before publishing a notification.
    static void scan(Context context,long generation,java.util.function.BooleanSupplier valid){
        Context app=context.getApplicationContext();
        Config initial=read(app);
        if(!valid.getAsBoolean()||!initial.enabled||initial.generation!=generation)return;
        try{
            TestSubscriptions.Snapshot snapshot=TestSubscriptions.snapshot(app);
            long now=System.currentTimeMillis();
            TestExpiry.Counts counts=TestExpiry.count(snapshot.groups,now,initial.days);
            synchronized(TestExpirySchedule.class){
              // Catalog writes synchronize on TestSubscriptions; keep the
              // revision check and publication atomic with respect to them.
              synchronized(TestSubscriptions.class){
                Config current=read(app);
                if(!valid.getAsBoolean()||!current.enabled||current.generation!=generation||current.days!=initial.days
                    ||snapshot.revision!=TestSubscriptions.currentRevision())return;
                NotificationManager manager=app.getSystemService(NotificationManager.class);
                if(manager==null)return;
                SharedPreferences p=app.getSharedPreferences(PREFS,Context.MODE_PRIVATE);
                if(counts.empty()){
                    manager.cancel(NOTIFICATION_ID);
                    p.edit().remove("delivered").commit();
                    TestDiagnostics.event("EXPIRY_SCAN_CLEAR");return;
                }
                NotificationChannel channel=manager.getNotificationChannel(CHANNEL);
                if(!manager.areNotificationsEnabled()||channel==null||channel.getImportance()==NotificationManager.IMPORTANCE_NONE){
                    TestDiagnostics.event("EXPIRY_SCAN_PERMISSION_BLOCKED");return;
                }
                String key=(now/86400000L)+":"+counts.expired+":"+counts.soon;
                if(key.equals(p.getString("delivered",""))){TestDiagnostics.event("EXPIRY_SCAN_ALREADY_NOTIFIED");return;}
                // Commit dedupe before posting, including across restart.
                if(!p.edit().putString("delivered",key).commit())return;
                PendingIntent open=PendingIntent.getActivity(app,NOTIFICATION_ID,
                    new Intent(app,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
                Notification n=new Notification.Builder(app,CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentTitle("Срок подписок Vento").setContentText("Истекло: "+counts.expired+" · Скоро истекут: "+counts.soon)
                    .setContentIntent(open).setVisibility(Notification.VISIBILITY_PRIVATE).setOnlyAlertOnce(true).setAutoCancel(true).build();
                try{manager.notify(NOTIFICATION_ID,n);}
                catch(RuntimeException rejected){p.edit().remove("delivered").commit();throw rejected;}
                TestDiagnostics.event("EXPIRY_SCAN_NOTIFIED");
              }
            }
        }catch(Exception rejected){TestDiagnostics.event("EXPIRY_SCAN_FAILED");}
    }
}
