package org.vento.xraylab;

import org.json.*;
import java.util.Iterator;

/** Match an explicitly selected original row, not a row number or a hostname.
 * Canonical object comparison keeps all transport/security/chain values.
 * Configurations stay in memory; no credentials or hashes enter diagnostics. */
final class TestSelection {
    static int find(TestProfiles.Result old, int index, TestProfiles.Result updated) {
        if (index < 0 || index >= old.rows.size()) return -1;
        TestProfiles.Row wanted = old.rows.get(index);
        int nearest = -1;
        for (int i = 0; i < updated.rows.size(); i++) {
            TestProfiles.Row candidate = updated.rows.get(i);
            if (!wanted.name.equals(candidate.name) || !wanted.protocol.equals(candidate.protocol)
                    || !wanted.reason.equals(candidate.reason)
                    || (wanted.profile == null) != (candidate.profile == null)) continue;
            try {
                if ((wanted.selector==null)!=(candidate.selector==null))continue;
                if(wanted.selector!=null){
                    if(wanted.memberIndex<0||candidate.memberIndex<0){
                        if(wanted.memberIndex!=candidate.memberIndex||!same(wanted.selector.serialized(),candidate.selector.serialized()))continue;
                    }else if(!wanted.selector.names.get(wanted.memberIndex).equals(candidate.selector.names.get(candidate.memberIndex)))continue;
                }
                if (wanted.profile != null && !same(wanted.profile.serialized(), candidate.profile.serialized())) continue;
            } catch (JSONException e) { continue; }
            if (nearest < 0 || Math.abs(i-index) < Math.abs(nearest-index)) nearest = i;
        }
        return nearest;
    }
    /** Preserve only an exact row of the previous persisted snapshot. No URL or
     * credential enters preferences. If an Activity changed selection meanwhile,
     * leave its newer selection alone. The comparison is off the UI thread. */
    static void remapSaved(android.content.Context context,int group,TestSubscriptions.Group old,TestSubscriptions.Group updated){
        android.content.SharedPreferences prefs=context.getSharedPreferences("ui-selection",android.content.Context.MODE_PRIVATE);
        final int row;
        synchronized(TestSelection.class){
            if(prefs.getInt("group",-1)!=group||!old.snapshotId.equals(prefs.getString("snapshot","")))return;
            row=prefs.getInt("row",-1);
        }
        int mapped=find(old.result,row,updated.result);
        synchronized(TestSelection.class){
            if(prefs.getInt("group",-1)!=group||!old.snapshotId.equals(prefs.getString("snapshot",""))||prefs.getInt("row",-1)!=row)return;
            prefs.edit().putString("snapshot",updated.snapshotId).putInt("row",mapped).apply();
        }
    }
    static boolean same(Object left, Object right) throws JSONException {
        if (left == right) return true;
        if (left == null || right == null) return false;
        if (left instanceof JSONObject && right instanceof JSONObject) {
            JSONObject a=(JSONObject)left,b=(JSONObject)right;
            if (a.length()!=b.length()) return false;
            Iterator<String> keys=a.keys();
            while(keys.hasNext()) { String k=keys.next(); if(!b.has(k)||!same(a.get(k),b.get(k)))return false; }
            return true;
        }
        if (left instanceof JSONArray && right instanceof JSONArray) {
            JSONArray a=(JSONArray)left,b=(JSONArray)right;
            if(a.length()!=b.length())return false;
            for(int i=0;i<a.length();i++)if(!same(a.get(i),b.get(i)))return false;
            return true;
        }
        return left.getClass()==right.getClass()&&left.equals(right);
    }
}
