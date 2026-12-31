package org.vento.xraylab;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import java.util.UUID;

/** SystemUI entry point. No external intent can start/stop VPN without a one-use in-process ticket. */
public final class XrayQuickTile extends TileService {
    static final String ACTION="org.vento.xraylab.QUICK_TILE";
    private static final String TOKEN="tileTicket";
    private static final long TTL_MS=30000;
    private static Command pending;
    private static XrayQuickTile listening;
    private final Handler main=new Handler(Looper.getMainLooper());
    // Active tiles may be unbound between rendering and a user click. Keep
    // only the last successfully published state in this process, never on disk.
    private static volatile Rendered rendered;
    private static final class Rendered {
        final long revision; final boolean start,stop;
        Rendered(long revision,boolean start,boolean stop){this.revision=revision;this.start=start;this.stop=stop;}
    }
    static final class Command {
        final String token=UUID.randomUUID().toString();
        final boolean start;
        final long revision=TestVpnService.tileRevision(),issued=SystemClock.elapsedRealtime();
        final int group,row;
        final String key,snapshot;
        Command(boolean start,SharedPreferences p){
            this.start=start;
            group=p.getInt("group",-1);row=p.getInt("row",-1);
            key=p.getString("key","");snapshot=p.getString("snapshot","");
        }
        boolean current(){
            long elapsed=SystemClock.elapsedRealtime()-issued;
            return elapsed>=0&&elapsed<TTL_MS&&revision==TestVpnService.tileRevision()&&
                (start?!TestVpnService.active&&!TestVpnService.busy&&!TestVpnService.tileServiceLive()
                :TestVpnService.active&&!TestVpnService.busy);
        }
        boolean selectionKnown(){return group>=0&&row>=0&&!key.isEmpty()&&!snapshot.isEmpty();}
    }
    static synchronized Command consume(Intent intent){
        if(intent==null||!ACTION.equals(intent.getAction())||pending==null)return null;
        if(!pending.token.equals(intent.getStringExtra(TOKEN)))return null;
        Command accepted=pending;pending=null;
        return accepted.current()?accepted:null;
    }
    private static synchronized Command issue(boolean start,SharedPreferences p,long expectedRevision){
        pending=null;
        Command c=new Command(start,p);
        if(c.revision!=expectedRevision||!c.current()||start&&!c.selectionKnown())return null;
        return pending=c;
    }
    // A widget can only reach this helper through its private, immutable activity PendingIntent.
    static Intent widgetStart(Context c,long expectedRevision){
        Intent intent=new Intent(c,TestActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        Command command=issue(true,c.getSharedPreferences("ui-selection",MODE_PRIVATE),expectedRevision);
        if(command!=null)intent.setAction(ACTION).putExtra(TOKEN,command.token);
        return intent;
    }
    static void signal(Context c){
        // The system can bind while the old service is shutting down. Request a refresh
        // both for lifecycle and state changes; update an already listening tile directly.
        XrayQuickTile observer;
        synchronized(XrayQuickTile.class){observer=listening;}
        if(observer!=null)observer.main.post(observer::renderIfListening);
        Context app=c.getApplicationContext();
        XrayHomeWidget.signal(app);
        new Handler(Looper.getMainLooper()).post(()->{
            try{TileService.requestListeningState(app,new ComponentName(app,XrayQuickTile.class));}
            catch(RuntimeException ignored){}
        });
    }
    @Override public void onTileAdded(){super.onTileAdded();rendered=null;signal(this);}
    @Override public void onTileRemoved(){rendered=null;super.onTileRemoved();}
    @Override public void onStartListening(){super.onStartListening();synchronized(XrayQuickTile.class){listening=this;}renderIfListening();}
    @Override public void onStopListening(){synchronized(XrayQuickTile.class){if(listening==this)listening=null;}super.onStopListening();}
    @Override public void onDestroy(){synchronized(XrayQuickTile.class){if(listening==this)listening=null;}main.removeCallbacksAndMessages(null);super.onDestroy();}
    private void renderIfListening(){
        synchronized(XrayQuickTile.class){if(listening!=this)return;}
        Tile tile=getQsTile();if(tile==null)return;
        long revision=TestVpnService.tileRevision();
        String subtitle;
        if(TestVpnService.busy){subtitle="Открыть Vento";tile.setState(Tile.STATE_INACTIVE);}
        else if(TestVpnService.active){
            String status=TestVpnService.status;
            subtitle=status.contains("TUN заблокирован")?"TUN заблокирован":
                status.endsWith("HTTPS доступен")?"HTTPS проверен":"Туннель, без проверки";
            tile.setState(Tile.STATE_ACTIVE);
        }else{
            subtitle=TestVpnService.tileServiceLive()?"Открыть Vento":"Отключено";tile.setState(Tile.STATE_INACTIVE);
        }
        boolean start=!TestVpnService.active&&!TestVpnService.busy&&!TestVpnService.tileServiceLive();
        boolean stop=TestVpnService.active&&!TestVpnService.busy;
        tile.setLabel("Vento Xray");tile.setSubtitle(subtitle);
        tile.setContentDescription("Vento Xray · "+subtitle);
        rendered=null;
        try{
            tile.updateTile();
            if(revision==TestVpnService.tileRevision())rendered=new Rendered(revision,start,stop);
            android.util.Log.i("VentoXrayTile","Rendered: "+subtitle+" r="+revision);
        }catch(RuntimeException failure){android.util.Log.w("VentoXrayTile","Tile publication failed",failure);}
    }
    @Override public void onClick(){
        super.onClick();
        if(isLocked()){unlockAndRun(()->{if(!isLocked())launch();});return;}
        launch();
    }
    private void launch(){
        Intent intent=new Intent(this,TestActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP);
        // Never reverse the action on a stale tile. Stopping an existing service
        // does not need an Activity or permission dialog; the system-authenticated tile
        // can do so directly in the same process, without launching another service.
        Rendered shown=rendered;
        long revision=shown==null?-1:shown.revision;
        boolean same=shown!=null&&revision==TestVpnService.tileRevision();
        synchronized(XrayQuickTile.class){pending=null;}
        if(same&&shown.stop&&TestVpnService.stopFromTile(revision)){
            renderIfListening();
            return;
        }
        if(!same)signal(this); // Refresh stale cached SystemUI state without executing it.
        Command c=same&&shown.start?issue(true,getSharedPreferences("ui-selection",MODE_PRIVATE),revision):null;
        if(c!=null)intent.setAction(ACTION).putExtra(TOKEN,c.token);
        try{
            if(Build.VERSION.SDK_INT>=34){
                PendingIntent open=PendingIntent.getActivity(this,734,intent,
                    PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_ONE_SHOT|PendingIntent.FLAG_CANCEL_CURRENT);
                startActivityAndCollapse(open);
            }else startActivityAndCollapse(intent);
        }catch(RuntimeException failure){
            synchronized(XrayQuickTile.class){if(pending==c)pending=null;}
        }
    }
}
