package org.vento.xraylab;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import java.util.*;

/** One atomic, immutable package selection. No silent loss or full-route fallback. */
final class TestAppRouting {
    enum Mode { ALL, INCLUDE, EXCLUDE }
    static final class Policy {
        final Mode mode;
        final Set<String> packages;
        Policy(Mode mode,Collection<String> packages){
            if(mode==null||packages==null)throw new IllegalArgumentException("Invalid route");
            TreeSet<String> checked=new TreeSet<>();
            for(String name:packages){
                if(name==null||name.length()>255||!name.matches("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+"))
                    throw new IllegalArgumentException("Invalid package");
                checked.add(name);
            }
            if(checked.size()>1000||mode==Mode.ALL&&!checked.isEmpty()||mode!=Mode.ALL&&checked.isEmpty())
                throw new IllegalArgumentException("Invalid selection");
            this.mode=mode;this.packages=Collections.unmodifiableSet(checked);
        }
        static Policy all(){return new Policy(Mode.ALL,Collections.emptySet());}
        Resolved resolve(Context context)throws PackageManager.NameNotFoundException{
            PackageManager pm=context.getPackageManager();
            Map<String,Integer> ids=new TreeMap<>();
            Map<Integer,Set<String>> shared=new TreeMap<>();
            for(String name:packages){
                // Android 11+ package visibility can hide other packages
                // that share this UID. Never act on a partial shared group.
                // Even a seemingly complete visible list is insufficient.
                android.content.pm.PackageInfo packageInfo=pm.getPackageInfo(name,0);
                if(packageInfo.sharedUserId!=null)throw new IllegalArgumentException("Shared application UID");
                int uid=pm.getPackageUid(name,0);
                if(uid<=0)throw new PackageManager.NameNotFoundException();
                String[] aliases=pm.getPackagesForUid(uid);
                if(aliases==null||aliases.length==0)throw new PackageManager.NameNotFoundException();
                Set<String> group=new TreeSet<>(Arrays.asList(aliases));
                // Builder rules target UIDs, not labels. An incomplete shared
                // UID selection would route an app the user did not choose.
                if(!group.contains(name)||group.size()!=1)throw new IllegalArgumentException("Shared application UID");
                ids.put(name,uid);shared.put(uid,group);
            }
            int own=pm.getPackageUid(context.getPackageName(),0);
            boolean selected=ids.containsValue(own);
            return new Resolved(this,ids,shared,own,mode==Mode.ALL||mode==Mode.INCLUDE&&selected||mode==Mode.EXCLUDE&&!selected);
        }
    }
    static final class Resolved {
        final Policy policy;
        final Map<String,Integer> ids;
        final Map<Integer,Set<String>> groups;
        final int own;
        final boolean includesOwn;
        Resolved(Policy policy,Map<String,Integer> ids,Map<Integer,Set<String>> groups,int own,boolean includesOwn){
            this.policy=policy;this.ids=ids;this.groups=groups;this.own=own;this.includesOwn=includesOwn;
        }
        int count(){return ids.size();}
        void requireUnchanged(Context context)throws PackageManager.NameNotFoundException{
            Resolved current=policy.resolve(context);
            if(own!=current.own||includesOwn!=current.includesOwn||!ids.equals(current.ids)||!groups.equals(current.groups))
                throw new IllegalStateException("Application identity changed");
        }
        void apply(Context context,VpnService.Builder builder)throws PackageManager.NameNotFoundException{
            requireUnchanged(context);
            for(String name:policy.packages){
                if(policy.mode==Mode.INCLUDE)builder.addAllowedApplication(name);
                else if(policy.mode==Mode.EXCLUDE)builder.addDisallowedApplication(name);
            }
            requireUnchanged(context);
        }
    }
    private static SharedPreferences prefs(Context context){return context.getSharedPreferences("network-options",Context.MODE_PRIVATE);}
    static synchronized Policy read(Context context){
        Map<String,?> snapshot=prefs(context).getAll();
        Object mode=snapshot.get("app-route-mode"),names=snapshot.get("app-route-packages");
        if(mode==null&&names==null)return Policy.all();
        if(!(mode instanceof String)||!(names instanceof Set))throw new IllegalArgumentException("Invalid route store");
        ArrayList<String> decoded=new ArrayList<>();
        for(Object value:(Set<?>)names){
            if(!(value instanceof String))throw new IllegalArgumentException("Invalid route store");
            decoded.add((String)value);
        }
        return new Policy(Mode.valueOf((String)mode),decoded);
    }
    // Explicit editor/fixture writes only. A failed store never silently falls back.
    static synchronized boolean save(Context context,Policy policy){
        return prefs(context).edit().putString("app-route-mode",policy.mode.name())
            .putStringSet("app-route-packages",new HashSet<>(policy.packages)).commit();
    }
    // Compare and commit under the same store lock; no stale editor can
    // overwrite a policy that another legitimate writer just restored.
    static synchronized boolean replaceIfCurrent(Context context,Policy expected,Policy next){
        Policy current=read(context);
        if(current.mode!=expected.mode||!current.packages.equals(expected.packages))return false;
        return save(context,next);
    }
    enum ResetResult { RESET, VALID_POLICY, WRITE_FAILED }
    static synchronized ResetResult resetInvalid(Context context){
        try{read(context);return ResetResult.VALID_POLICY;}
        catch(IllegalArgumentException invalid){}
        return save(context,Policy.all())?ResetResult.RESET:ResetResult.WRITE_FAILED;
    }
    private TestAppRouting(){}
}
