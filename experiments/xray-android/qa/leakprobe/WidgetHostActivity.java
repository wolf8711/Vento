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
    private int pendingId=-1;
    private String pendingKey;
    private ComponentName pendingProvider;
    private boolean bindFailed;
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        host=new AppWidgetHost(this,280);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(12),dp(12),dp(12),dp(12));
        setContentView(root);
        // API35+ enforces edge-to-edge for this QA host's target SDK; keep actual
        // hit regions clear of the status/navigation bars (no action bar overlay).
        root.setOnApplyWindowInsetsListener((view,insets)->{
            int top,bottom,left,right;
            if(android.os.Build.VERSION.SDK_INT>=30){
                android.graphics.Insets bars=insets.getInsets(android.view.WindowInsets.Type.systemBars());
                top=bars.top;bottom=bars.bottom;left=bars.left;right=bars.right;
            }else{
                top=insets.getSystemWindowInsetTop();bottom=insets.getSystemWindowInsetBottom();
                left=insets.getSystemWindowInsetLeft();right=insets.getSystemWindowInsetRight();
            }
            root.setPadding(dp(12)+left,dp(12)+top,dp(12)+right,dp(12)+bottom);
            return insets;
        });
        root.requestApplyInsets();render(getIntent());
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
        if(bindFailed){label("BIND_FAILED");return;}
        if(pendingId>=0){label("Waiting for widget consent");return;}
        if(add("small","XrayHomeWidget",83,83))add("large","XrayStatusWidget",190,83);
    }
    private boolean add(String key,String cls,int width,int height){
        AppWidgetManager manager=AppWidgetManager.getInstance(this);
        SharedPreferences p=getSharedPreferences("widget-qa",MODE_PRIVATE);
        int id=p.getInt(key,-1);
        ComponentName provider=new ComponentName(PKG,JAVA+cls);
        AppWidgetProviderInfo info=id>=0?manager.getAppWidgetInfo(id):null;
        if(info==null||!provider.equals(info.provider)){
            id=host.allocateAppWidgetId();
            Bundle options=new Bundle();
            options.putInt(AppWidgetManager.OPTION_APPWIDGET_HOST_CATEGORY,AppWidgetProviderInfo.WIDGET_CATEGORY_HOME_SCREEN);
            options.putInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH,width);
            options.putInt(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH,width);
            options.putInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT,height);
            options.putInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT,height);
            if(!manager.bindAppWidgetIdIfAllowed(id,provider,options)){
                // This is the documented host path; the test taps the real system confirmation.
                // No privileged grant or product receiver change is needed.
                pendingId=id;pendingKey=key;pendingProvider=provider;
                Intent bind=new Intent(AppWidgetManager.ACTION_APPWIDGET_BIND)
                    .putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID,id)
                    .putExtra(AppWidgetManager.EXTRA_APPWIDGET_PROVIDER,provider)
                    .putExtra(AppWidgetManager.EXTRA_APPWIDGET_OPTIONS,options);
                startActivityForResult(bind,280);
                return false;
            }
            p.edit().putInt(key,id).apply();
            info=manager.getAppWidgetInfo(id);
        }
        if(info==null){label("NO_PROVIDER "+cls);return false;}
        AppWidgetHostView view=host.createView(this,id,info);
        root.addView(view,new LinearLayout.LayoutParams(dp(width),dp(height)));
        return true;
    }
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode!=280||pendingId<0)return;
        int id=pendingId;
        AppWidgetProviderInfo info=AppWidgetManager.getInstance(this).getAppWidgetInfo(id);
        boolean ok=resultCode==RESULT_OK&&data!=null
            &&data.getIntExtra(AppWidgetManager.EXTRA_APPWIDGET_ID,-1)==id
            &&info!=null&&pendingProvider.equals(info.provider);
        if(ok)getSharedPreferences("widget-qa",MODE_PRIVATE).edit().putInt(pendingKey,id).apply();
        else{host.deleteAppWidgetId(id);bindFailed=true;}
        pendingId=-1;pendingKey=null;pendingProvider=null;
        render(getIntent());
    }
}
