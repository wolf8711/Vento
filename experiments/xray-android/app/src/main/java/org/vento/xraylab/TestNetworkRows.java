package org.vento.xraylab;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Only explicit provider row labels and section markers determine network classes. */
final class TestNetworkRows {
    private static final Pattern MOBILE=Pattern.compile("(?iu)(?<![\\p{L}\\p{N}])(?:lte[0-9]*|лте[0-9]*|4g|5g|cellular|mobile|бс|мобильн\\p{L}*|whitelists?|white[\\s_-]*lists?|бел\\p{L}*\\s+спис\\p{L}*)(?![\\p{L}\\p{N}])");
    static char marker(String title){
        String label=title==null?"":title.replace("\uFE0F","").replace("\uFE0E","").trim();
        for(int i=0;i<label.length();i++){
            char ch=label.charAt(i);
            if(ch=='▼'||ch=='▲')return label.length()-i>=3&&label.charAt(label.length()-1)==ch?ch:0;
            if(Character.isLetterOrDigit(ch))return 0;
        }
        return 0;
    }
    static boolean mobileLabel(String name){
        if(name==null)return false;
        String s=name.toLowerCase(java.util.Locale.ROOT);
        // Help text about mobile mode is not itself a server classification.
        if(s.contains("если")||s.startsWith("if ")||s.contains(" if ")||s.contains("не грузит")||s.contains("не работает")||s.contains("обновите"))return false;
        return MOBILE.matcher(name).find();
    }
    enum Role { ORDINARY, MOBILE, MARKER }
    static List<Role> roles(List<TestProfiles.Row> rows){
        List<Role> roles=new ArrayList<>(rows.size());boolean mobileSection=false;
        for(TestProfiles.Row row:rows){
            char direction=marker(row.name);
            if(direction!=0){
                mobileSection=direction=='▼'&&MOBILE.matcher(row.name).find();
                roles.add(Role.MARKER);
            }else roles.add(mobileSection||mobileLabel(row.name)?Role.MOBILE:Role.ORDINARY);
        }
        return roles;
    }
    static boolean connectable(TestProfiles.Row row){return row.profile!=null&&marker(row.name)==0;}
}
