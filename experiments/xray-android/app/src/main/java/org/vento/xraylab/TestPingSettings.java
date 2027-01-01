package org.vento.xraylab;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.Objects;

/** Immutable limits for one explicit user-requested ping pass. No AUTO or VPN
 * admission settings are changed. Old installs retain the original timings. */
final class TestPingSettings {
    static final String PREFS="ping-settings";
    static final String TCP_KEY="tcp_timeout_ms", HTTPS_KEY="https_timeout_ms", BUDGET_KEY="budget_ms";
    static final int[] TCP={1000,2500,4000}, HTTPS={1500,3000,6000}, BUDGET={25000,60000,120000};
    static final TestPingSettings DEFAULT=new TestPingSettings(2500,6000,25000);
    final int tcpMs,httpsMs,budgetMs;
    TestPingSettings(int tcp,int https,int budget){
        if(index(TCP,tcp)<0||index(HTTPS,https)<0||index(BUDGET,budget)<0)
            throw new IllegalArgumentException("Invalid ping timing choice");
        tcpMs=tcp;httpsMs=https;budgetMs=budget;
    }
    static int index(int[] choices,int value){
        for(int i=0;i<choices.length;i++)if(choices[i]==value)return i;
        return -1;
    }
    private static int option(SharedPreferences p,String key,int[] choices,int fallback){
        try{int v=p.getInt(key,fallback);return index(choices,v)>=0?v:fallback;}
        catch(ClassCastException e){return fallback;}
    }
    static synchronized TestPingSettings read(Context context){
        SharedPreferences p=context.getApplicationContext().getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        return new TestPingSettings(option(p,TCP_KEY,TCP,DEFAULT.tcpMs),option(p,HTTPS_KEY,HTTPS,DEFAULT.httpsMs),option(p,BUDGET_KEY,BUDGET,DEFAULT.budgetMs));
    }
    private SharedPreferences.Editor edit(SharedPreferences p){
        return p.edit().putInt(TCP_KEY,tcpMs).putInt(HTTPS_KEY,httpsMs).putInt(BUDGET_KEY,budgetMs);
    }
    static synchronized boolean replace(Context context,TestPingSettings expected,TestPingSettings desired){
        if(expected==null||desired==null||!read(context).equals(expected))return false;
        if(expected.equals(desired))return true;
        SharedPreferences p=context.getApplicationContext().getSharedPreferences(PREFS,Context.MODE_PRIVATE);
        if(!desired.edit(p).commit()){
            expected.edit(p).commit(); // best effort if the disk write failed
            return false;
        }
        // Keep verified successes; a failure under an old timeout is not a
        // reason to skip a new explicit scan with the changed timeout.
        if(expected.tcpMs!=desired.tcpMs)TestPing.forgetFailures();
        if(expected.httpsMs!=desired.httpsMs)TestHttpsBatch.forgetFailures();
        return true;
    }
    @Override public boolean equals(Object other){
        if(!(other instanceof TestPingSettings))return false;
        TestPingSettings p=(TestPingSettings)other;
        return tcpMs==p.tcpMs&&httpsMs==p.httpsMs&&budgetMs==p.budgetMs;
    }
    @Override public int hashCode(){return Objects.hash(tcpMs,httpsMs,budgetMs);}
}
