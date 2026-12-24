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
                if (wanted.profile != null && !same(wanted.profile.serialized(), candidate.profile.serialized())) continue;
            } catch (JSONException e) { continue; }
            if (nearest < 0 || Math.abs(i-index) < Math.abs(nearest-index)) nearest = i;
        }
        return nearest;
    }
    private static boolean same(Object left, Object right) throws JSONException {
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
