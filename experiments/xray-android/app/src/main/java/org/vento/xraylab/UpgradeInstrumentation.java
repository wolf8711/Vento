package org.vento.xraylab;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import android.widget.ListView;
import android.widget.Spinner;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/** CI-only synthetic upgrade fixture; seed refuses any existing subscriptions. */
public final class UpgradeInstrumentation extends Instrumentation {
    private static final String A="https://fixture.invalid/upgrade/a",B="https://fixture.invalid/upgrade/b";
    private static final String ID="12345678-1234-4234-8234-123456789abc";
    private String mode;
    @Override public void onCreate(Bundle args){super.onCreate(args);mode=args==null?"":args.getString("mode","");start();}
    @Override public void onStart(){
        Bundle out=new Bundle();
        try{
            Context c=getTargetContext();
            if("seed".equals(mode)){seed(c);out.putString("stream","\nPASS UPGRADE_SEED\n");}
            else if("verify".equals(mode)){verify(c);out.putString("stream","\nPASS UPGRADE_VERIFY\n");}
            else throw new IllegalStateException();
            finish(Activity.RESULT_OK,out);
        }catch(Exception e){out.putString("stream","\nFAIL UPGRADE_FIXTURE\n");finish(Activity.RESULT_CANCELED,out);}
    }
    private static void require(boolean valid){if(!valid)throw new IllegalStateException();}
    private static long version(Context c)throws Exception{return c.getPackageManager().getPackageInfo(c.getPackageName(),0).getLongVersionCode();}
    private static String uri(String name,int port){return "vless://"+ID+"@127.0.0.1:"+port+"?encryption=none&type=tcp&security=none#"+name;}
    private static String selectionKey(String name,String url)throws Exception{
        return Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest((name+"\0"+url).getBytes(StandardCharsets.UTF_8)),Base64.NO_WRAP);
    }
    private static void seed(Context c)throws Exception{
        require(TestSubscriptions.load(c).isEmpty());
        SharedPreferences marker=c.getSharedPreferences("upgrade-fixture",Context.MODE_PRIVATE);
        require(!marker.contains("version"));
        TestSubscriptions.ProviderInfo metadata=new TestSubscriptions.ProviderInfo("Upgrade fixture notice",12,34,5678,1924992000L,6,1234567L);
        ArrayList<TestSubscriptions.Group> groups=new ArrayList<>();
        groups.add(new TestSubscriptions.Group("Upgrade A",A,TestProfiles.parse(uri("UpgradeA",18443)),"BASE",metadata));
        groups.add(new TestSubscriptions.Group("Upgrade B",B,TestProfiles.parse(uri("UpgradeB1",18443)+"\n"+uri("UpgradeB2",18444)+"\ntuic://unused@127.0.0.1:18445#Unsupported"),"BASE"));
        require(groups.get(1).result.rows.size()==3&&groups.get(1).result.profiles.size()==2);
        TestSubscriptions.save(c,groups);
        require(c.getSharedPreferences("ui-selection",Context.MODE_PRIVATE).edit().putInt("group",1).putInt("row",1).putString("key",selectionKey("Upgrade B",B)).commit());
        // Compare only inside the private synthetic test preferences; never print identifiers.
        String identity=TestActivity.providerHwid(c,new URL(B));
        require(!identity.isEmpty()&&marker.edit().putLong("version",version(c)).putString("identity",identity).commit());
    }
    private void verify(Context c)throws Exception{
        SharedPreferences marker=c.getSharedPreferences("upgrade-fixture",Context.MODE_PRIVATE);
        require(marker.getLong("version",-1)>0&&version(c)>marker.getLong("version",-1));
        require(TestActivity.providerHwid(c,new URL(B)).equals(marker.getString("identity","")));
        ArrayList<TestSubscriptions.Group> groups=TestSubscriptions.load(c);
        require(groups.size()==2&&groups.get(0).url.equals(A)&&groups.get(1).url.equals(B));
        require(groups.get(0).provider.notice.equals("Upgrade fixture notice")&&groups.get(0).provider.total==5678);
        require(groups.get(1).result.rows.size()==3&&groups.get(1).result.profiles.size()==2
            &&groups.get(1).result.rows.get(1).name.equals("UpgradeB2")
            &&groups.get(1).result.rows.get(2).name.equals("Unsupported"));
        TestActivity ui=(TestActivity)startActivitySync(new Intent(c,TestActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        try{
            long deadline=SystemClock.elapsedRealtime()+15000;AtomicBoolean ok=new AtomicBoolean();
            while(SystemClock.elapsedRealtime()<deadline){
                runOnMainSync(()->{
                    Spinner picker=ui.findViewById(TestActivity.GROUPS_ID);ListView list=ui.findViewById(TestActivity.PROFILES_ID);
                    ok.set(picker.getSelectedItemPosition()==1&&list.getCount()==3&&ui.selectedProfileIndex()==1);
                });
                if(ok.get())break;SystemClock.sleep(100);
            }
            require(ok.get());
        }finally{runOnMainSync(ui::finish);}
    }
}
