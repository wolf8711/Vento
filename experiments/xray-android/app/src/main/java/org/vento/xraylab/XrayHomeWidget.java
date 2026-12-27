package org.vento.xraylab;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.widget.RemoteViews;
import java.util.UUID;

/** Passive RemoteViews widget. The host can only invoke an immutable, one-use
 * activity PendingIntent. Neither the provider nor a public intent controls VPN. */
public class XrayHomeWidget extends AppWidgetProvider {
    static final String ACTION="org.vento.xraylab.WIDGET_CLICK";
    static final String EPOCH=UUID.randomUUID().toString();
    private static final Handler MAIN=new Handler(Looper.getMainLooper());
    private static boolean queued;
    // Main-thread cache: a passive same-state refresh must not cancel the user's
    // displayed capability while the launcher is applying asynchronous RemoteViews.
    private static final java.util.Map<Integer,RenderedTicket> rendered=new java.util.HashMap<>();
    private static final class RenderedTicket {
        final String fingerprint,nonce;
        final PendingIntent action;
        RenderedTicket(String fingerprint,String nonce,PendingIntent action){
            this.fingerprint=fingerprint;this.nonce=nonce;this.action=action;
        }
    }
    private static SharedPreferences tickets(Context c){return c.getSharedPreferences("widget-tickets",Context.MODE_PRIVATE);}
    private static String pref(int id){return "id-"+id;}
    private static Intent base(Context c,int id){
        return new Intent(c,XrayWidgetActionActivity.class).setAction(ACTION)
            .setData(Uri.parse("vento-widget://click/"+id)).putExtra("widget",id)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_NO_ANIMATION);
    }
    static boolean registered(Context c,int id){
        AppWidgetManager mgr=AppWidgetManager.getInstance(c);
        for(Class<?> type:new Class<?>[]{XrayHomeWidget.class,XrayStatusWidget.class}){
            for(int current:mgr.getAppWidgetIds(new ComponentName(c,type)))if(current==id)return true;
        }
        return false;
    }
    // Main-thread only; never trust data delivered to an exported component.
    static boolean claim(Context c,Intent intent){
        if(intent==null||!ACTION.equals(intent.getAction()))return false;
        int id=intent.getIntExtra("widget",-1);
        String nonce=intent.getStringExtra("nonce");
        if(id<0||nonce==null||!registered(c,id)||!nonce.equals(tickets(c).getString(pref(id),"")))return false;
        tickets(c).edit().remove(pref(id)).apply();
        rendered.remove(id);
        return true;
    }
    static boolean selectionMatches(Context c,Intent i){
        SharedPreferences p=c.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
        String key=i.getStringExtra("key"),snapshot=i.getStringExtra("snapshot");
        int group=i.getIntExtra("group",-1),row=i.getIntExtra("row",-1);
        return group>=0&&row>=0&&key!=null&&!key.isEmpty()&&snapshot!=null&&!snapshot.isEmpty()
            &&group==p.getInt("group",-1)&&row==p.getInt("row",-1)
            &&key.equals(p.getString("key",""))&&snapshot.equals(p.getString("snapshot",""));
    }
    static void signal(Context c){
        Context app=c.getApplicationContext();
        synchronized(XrayHomeWidget.class){if(queued)return;queued=true;}
        MAIN.post(()->{
            synchronized(XrayHomeWidget.class){queued=false;}
            try{
                AppWidgetManager m=AppWidgetManager.getInstance(app);
                render(app,m,m.getAppWidgetIds(new ComponentName(app,XrayHomeWidget.class)),false);
                render(app,m,m.getAppWidgetIds(new ComponentName(app,XrayStatusWidget.class)),true);
            }catch(RuntimeException ignored){}
        });
    }
    protected boolean large(){return false;}
    @Override public void onUpdate(Context c,AppWidgetManager m,int[] ids){render(c,m,ids,large());}
    @Override public void onDeleted(Context c,int[] ids){
        SharedPreferences.Editor e=tickets(c).edit();
        for(int id:ids){
            e.remove(pref(id));
            rendered.remove(id);
            PendingIntent old=PendingIntent.getActivity(c,id,base(c,id),PendingIntent.FLAG_NO_CREATE|PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_ONE_SHOT);
            if(old!=null)old.cancel();
        }
        e.apply();
    }
    private static void render(Context c,AppWidgetManager m,int[] ids,boolean large){
        if(ids.length==0)return;
        long revision=TestVpnService.tileRevision();
        boolean active=TestVpnService.active,busy=TestVpnService.busy,live=TestVpnService.tileServiceLive();
        String status=TestVpnService.status;
        String direction=busy||!active&&live?"open":active?"stop":"start";
        String shortLabel,full;
        int color;
        if(busy||!active&&live){shortLabel="…";full="Открыть Vento";color=0xffa5b4c6;}
        else if(active&&status.contains("TUN заблокирован")){shortLabel="БЛОК";full="TUN заблокирован";color=0xffff9a73;}
        else if(active&&status.endsWith("HTTPS доступен")){shortLabel="HTTPS";full="HTTPS проверен";color=0xff9eead2;}
        else if(active){shortLabel="TUN";full="Туннель, без проверки";color=0xffffd18a;}
        else{shortLabel="ВЫКЛ";full="Отключено";color=0xffb5c3d6;}
        if(revision!=TestVpnService.tileRevision()){direction="open";shortLabel="…";full="Открыть Vento";color=0xffa5b4c6;}
        SharedPreferences p=c.getSharedPreferences("ui-selection",Context.MODE_PRIVATE);
        int group=p.getInt("group",-1),row=p.getInt("row",-1);
        String key=p.getString("key",""),snapshot=p.getString("snapshot","");
        // Only a START depends on the selected row. A STOP must remain valid while the
        // user browses another subscription, provided it still targets the same live revision.
        String fingerprint=EPOCH+"|"+revision+"|"+direction
            +("start".equals(direction)?"|"+group+"|"+row+"|"+key+"|"+snapshot:"");
        for(int id:ids){
            RenderedTicket ticket=rendered.get(id);
            if(ticket==null||!fingerprint.equals(ticket.fingerprint)
                    ||!ticket.nonce.equals(tickets(c).getString(pref(id),""))){
                String nonce=UUID.randomUUID().toString();
                Intent click=base(c,id).putExtra("nonce",nonce).putExtra("epoch",EPOCH).putExtra("revision",revision)
                    .putExtra("direction",direction).putExtra("group",group).putExtra("row",row)
                    .putExtra("key",key).putExtra("snapshot",snapshot);
                // Rotate only when capability semantics change or the previous nonce was consumed.
                // A stale direction/revision remains invalid; no new network path is introduced.
                tickets(c).edit().putString(pref(id),nonce).apply();
                PendingIntent action=PendingIntent.getActivity(c,id,click,
                    PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_ONE_SHOT|PendingIntent.FLAG_CANCEL_CURRENT);
                ticket=new RenderedTicket(fingerprint,nonce,action);
                rendered.put(id,ticket);
            }
            PendingIntent action=ticket.action;
            RemoteViews view=new RemoteViews(c.getPackageName(),large?R.layout.xray_widget_status:R.layout.xray_widget_compact);
            view.setTextViewText(R.id.widget_state,large?full:shortLabel);
            view.setTextColor(R.id.widget_state,color);
            view.setContentDescription(R.id.widget_root,(large?"Vento Xray панель · ":"Vento Xray компактный · ")+full);
            view.setOnClickPendingIntent(R.id.widget_root,action);
            m.updateAppWidget(id,view);
        }
    }
}
