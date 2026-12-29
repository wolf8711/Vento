package org.vento.xraylab;

import java.util.*;
import java.util.function.ToIntFunction;

/** Presentation only: source positions remain the selection and AUTO identities. */
final class TestCatalogSort {
    private static final java.util.regex.Pattern AUTO=java.util.regex.Pattern.compile("^[^\\p{L}\\p{N}]*(?:auto|авто)(?:$|[^\\p{L}\\p{N}].*)");
    static String valid(String raw) {
        if(raw==null)return "";
        String s=raw.trim().toLowerCase(Locale.ROOT);
        return "name".equals(s)||"ping".equals(s)||"none".equals(s)?s:"";
    }
    static String effective(String local,String provider) {
        String s=valid(local);
        if(s.isEmpty())s=valid(provider);
        return s.isEmpty()?"none":s;
    }
    private static boolean anchor(TestProfiles.Row row) {
        String name=row.name.toLowerCase(Locale.ROOT);
        return TestNetworkRows.marker(row.name)!=0||"GROUP".equals(row.protocol)
            ||(row.profile!=null&&row.profile.group!=null)
            ||AUTO.matcher(name).matches();
    }
    static ArrayList<Integer> positions(List<TestProfiles.Row> rows,String sort,ToIntFunction<TestProfiles.Row> delay){
        ArrayList<Integer> result=new ArrayList<>(rows.size());
        for(int i=0;i<rows.size();i++)result.add(i);
        if(!"name".equals(sort)&&!"ping".equals(sort))return result;
        List<TestNetworkRows.Role> roles=TestNetworkRows.roles(rows);
        // Freeze measurement freshness once per sort, so comparison is transitive
        // even at the exact expiration boundary.
        final int[] times=new int[rows.size()];
        if("ping".equals(sort))for(int i=0;i<rows.size();i++)times[i]=delay.applyAsInt(rows.get(i));
        Comparator<Integer> cmp="name".equals(sort)
            ?Comparator.comparing((Integer i)->rows.get(i).name,String.CASE_INSENSITIVE_ORDER)
            :Comparator.comparingInt((Integer i)->times[i]>0?times[i]:Integer.MAX_VALUE);
        int start=0;
        while(start<rows.size()){
            if(anchor(rows.get(start))){start++;continue;}
            int end=start+1;
            while(end<rows.size()&&!anchor(rows.get(end))&&roles.get(end)==roles.get(start))end++;
            result.subList(start,end).sort(cmp.thenComparingInt(i->i));
            start=end;
        }
        return result;
    }
}
