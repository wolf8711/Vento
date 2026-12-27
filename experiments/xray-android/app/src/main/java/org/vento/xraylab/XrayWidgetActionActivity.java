package org.vento.xraylab;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Bundle;

/** Only an actual host-held PendingIntent can reach this non-exported Activity.
 * Show no window for a guarded stop; route starts to the normal visible Activity. */
public final class XrayWidgetActionActivity extends Activity {
    @Override protected void onCreate(Bundle state){
        super.onCreate(state);
        try{
            Intent i=getIntent();
            KeyguardManager keyguard=getSystemService(KeyguardManager.class);
            // A genuine one-shot invocation consumes its capability even if the device
            // has just locked, so the next refresh cannot reuse a spent PendingIntent.
            if(!XrayHomeWidget.claim(this,i)){diagnostic("WIDGET_TICKET_REJECTED");return;}
            if(keyguard==null||keyguard.isKeyguardLocked()){diagnostic("WIDGET_LOCKED");return;}
            String direction=i.getStringExtra("direction");
            long revision=i.getLongExtra("revision",-1);
            boolean sameEpoch=XrayHomeWidget.EPOCH.equals(i.getStringExtra("epoch"));
            boolean sameRevision=revision==TestVpnService.tileRevision();
            if("stop".equals(direction)&&sameEpoch&&sameRevision&&TestVpnService.stopFromTile(revision)){
                diagnostic("WIDGET_STOP_ACCEPTED");return;
            }
            if("stop".equals(direction))diagnostic("WIDGET_STOP_STALE");
            boolean off=!TestVpnService.active&&!TestVpnService.busy&&!TestVpnService.tileServiceLive();
            // A persisted OFF widget can legitimately start after the process was reclaimed:
            // its nonce must still be current, its exact saved selection unchanged, and the
            // live process genuinely OFF. An old STOP can never stop another generation.
            Intent open;
            if("start".equals(direction)&&off&&(!sameEpoch||sameRevision)&&XrayHomeWidget.selectionMatches(this,i))
                open=XrayQuickTile.widgetStart(this,TestVpnService.tileRevision());
            else open=new Intent(this,TestActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP);
            diagnostic(XrayQuickTile.ACTION.equals(open.getAction())?"WIDGET_START_ROUTED":"WIDGET_OPEN_ONLY");
            startActivity(open);
        }finally{
            XrayHomeWidget.signal(this);
            finish();
            overridePendingTransition(0,0);
        }
    }
    private static void diagnostic(String code){
        // Fixed reason codes; no token, endpoint, configuration or selection is logged.
        android.util.Log.i("VentoWidget",code);
        TestDiagnostics.event(code);
    }
}
