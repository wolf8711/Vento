package com.vento.leakprobe;

import android.app.*;
import android.content.*;
import android.os.IBinder;
import java.util.concurrent.atomic.AtomicBoolean;

/** QA-only long-lived independent UID service; holds original sockets over Android
 * Settings navigation and VPN start. Never binds or protects sockets. */
public final class LongProbeService extends Service {
    private final AtomicBoolean running=new AtomicBoolean();
    @Override public IBinder onBind(Intent intent){return null;}
    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent==null||!running.compareAndSet(false,true)){stopSelf();return START_NOT_STICKY;}
        String phase=intent.getStringExtra("phase");int port=intent.getIntExtra("port",39120);
        int duration=Math.max(1000,Math.min(45000,intent.getIntExtra("duration",35000)));
        if(phase==null||!phase.matches("[a-z0-9-]{1,28}")||port<39100||port>39130){stopSelf();return START_NOT_STICKY;}
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("qa","Independent VPN leak QA",NotificationManager.IMPORTANCE_LOW));
        startForeground(81,new Notification.Builder(this,"qa").setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle("Disposable independent socket test").setContentText("Local test only").setOngoing(true).build());
        new Thread(()->{try{ProbeReceiver.runPhase(getApplicationContext(),phase,port,duration,true);}finally{stopForeground(true);stopSelf();}},"LongLeakFixture").start();
        return START_NOT_STICKY;
    }
}
