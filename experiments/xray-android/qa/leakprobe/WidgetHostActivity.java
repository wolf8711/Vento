package com.vento.leakprobe;

import android.app.Activity;
import android.appwidget.AppWidgetHost;
import android.appwidget.AppWidgetHostView;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProviderInfo;
import android.content.ComponentName;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Independent-UID real framework widget host, for disposable emulator QA.
 * The test uses the same RemoteViews/PendingIntent path as a home launcher. */
public final class WidgetHostActivity extends Activity {
    private static final String PKG="org.vento.xraylab.safety",JAVA="org.vento.xraylab.";
    private AppWidgetHost host;
    private LinearLayout root;
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        host=new AppWidgetHost(this,280);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(12),dp(12),dp(12),dp(12));
        setContentView(root);render(getIntent());
    }
    @Override protected void onNewIntent(Intent i){super.onNewIntent(i);setIntent(i);render(i);}
    @Override protected void onStart(){super.onStart();host.startListening();}
    @Override protected void onStop(){host.stopListening();super.onStop();}
    private int dp(int v){return Math.round(v*getResources().getDisplayMetrics().density);}
    private void label(String text){TextView t=new TextView(this);t.setText(text);t.setTextSize(15);root.addView(t);}
    private void render(Intent i){
        root.removeAllViews();
        label("QA · настоящий AppWidgetHost");
        if(i!=null&&i.getBooleanExtra("forge",false)){
            try{
                startActivity(new Intent().setComponent(new ComponentName(PKG,JAVA+"XrayWidgetActionActivity"))
                    .setAction("org.vento.xraylab.WIDGET_CLICK").putExtra("direction","stop").putExtra("widget",1).putExtra("nonce","fake"));
                label("FORGED_ACTIVITY_NOT_BLOCKED");
            }catch(SecurityException expected){label("FORGED_ACTIVITY_BLOCKED");}
        }
        add("small","XrayHomeWidget",83,83);
        add("large","XrayStatusWidget",190,83);
    }
    private void add(String key,String cls,int width,int height){
        AppWidgetManager manager=AppWidgetManager.getInstance(this);
        SharedPreferences p=getSharedPreferences("widget-qa",MODE_PRIVATE);
        int id=p.getInt(key,-1);
        ComponentName provider=new ComponentName(PKG,JAVA+cls);
        AppWidgetProviderInfo info=id>=0?manager.getAppWidgetInfo(id):null;
        if(info==null||!provider.equals(info.provider)){
            id=host.allocateAppWidgetId();
            if(!manager.bindAppWidgetIdIfAllowed(id,provider)){
                host.deleteAppWidgetId(id);label("BIND_DENIED "+cls);return;
            }
            p.edit().putInt(key,id).apply();
            info=manager.getAppWidgetInfo(id);
        }
        if(info==null){label("NO_PROVIDER "+cls);return;}
        AppWidgetHostView view=host.createView(this,id,info);
        root.addView(view,new LinearLayout.LayoutParams(dp(width),dp(height)));
    }
}
