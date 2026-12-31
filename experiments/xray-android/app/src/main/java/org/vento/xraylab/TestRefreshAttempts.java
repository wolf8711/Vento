package org.vento.xraylab;

import android.content.Context;
import android.content.SharedPreferences;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.io.IOException;

/** Fail closed if cooldown cannot be durably recorded. No URL/credentials in preferences. */
final class TestRefreshAttempts {
    static final String PREFERENCES="scheduled-refresh-attempts-v1";
    private static final int MAX_SOURCES=1024;
    private TestRefreshAttempts(){}
    private static String key(String url)throws Exception{
        byte[] bytes=MessageDigest.getInstance("SHA-256").digest(("vento-refresh-v1\0"+url).getBytes(StandardCharsets.UTF_8));
        return android.util.Base64.encodeToString(bytes,android.util.Base64.NO_WRAP|android.util.Base64.URL_SAFE);
    }
    static synchronized boolean claim(Context context,TestSubscriptions.Group group,long now,long interval)throws Exception{
        SharedPreferences store=context.getSharedPreferences(PREFERENCES,Context.MODE_PRIVATE);
        String key=key(group.url);
        long last=store.getLong(key,0);
        long configured=TestRefreshTiming.effectiveConfigured(interval,group.refreshMinimumMs);
        if(!TestRefreshTiming.due(now,last,group.provider.received,configured,group.provider.interval))return false;
        if(!store.contains(key)&&store.getAll().size()>=MAX_SOURCES)throw new IOException("Refresh cooldown store full");
        if(!store.edit().putLong(key,now).commit())throw new IOException("Refresh cooldown not saved");
        return true;
    }
}
