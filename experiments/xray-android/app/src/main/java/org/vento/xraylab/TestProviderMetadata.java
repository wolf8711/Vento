package org.vento.xraylab;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Subscription-level display metadata only. Never executes provider commands or fetches URLs. */
final class TestProviderMetadata {
    interface Header { String get(String key); }
    private static final Set<String> KEYS=new HashSet<>(Arrays.asList(
        "profile-title","profile-name","subscription-name","profile-description","subscription-description",
        "announce","sub-info-text","subscription-userinfo","profile-update-interval",
        "support-url","profile-web-page-url","homepage","announce-url"
    ));
    final String title;
    final TestSubscriptions.ProviderInfo info;
    private TestProviderMetadata(String title,TestSubscriptions.ProviderInfo info){this.title=title;this.info=info;}

    private static String decode(String encoded,int max){
        if(encoded==null||encoded.length()>max)return "";
        String normalized=encoded.replaceAll("\\s+","").replace('-','+').replace('_','/');
        if(!normalized.matches("[A-Za-z0-9+/]*={0,2}"))return "";
        int remainder=normalized.length()%4;
        if(remainder==1)return "";
        if(remainder!=0)normalized+=remainder==2?"==":"=";
        try{return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(java.util.Base64.getDecoder().decode(normalized))).toString();}
        catch(Exception e){return "";}
    }
    private static Map<String,String> inline(String body){
        Map<String,String> values=new HashMap<>();
        if(body==null||body.length()>TestProfiles.MAX_INPUT)return values;
        String layer=body.startsWith("\uFEFF")?body.substring(1):body;
        for(int depth=0;depth<3;depth++){
            StringBuilder rest=new StringBuilder();
            for(String raw:layer.split("\\n")){
                if(raw.startsWith("#")){
                    int sep=raw.indexOf(':');
                    if(sep>1){
                        String key=raw.substring(1,sep).trim().toLowerCase(Locale.ROOT);
                        String value=raw.substring(sep+1).trim();
                        if(KEYS.contains(key)&&!value.isEmpty()&&value.length()<=8192)values.putIfAbsent(key,value);
                    }
                } else {rest.append(raw).append('\n');}
            }
            String text=rest.toString().trim();
            if(text.isEmpty()||text.contains("://")||text.startsWith("{")||text.startsWith("["))break;
            String decoded=decode(text,TestProfiles.MAX_INPUT);
            if(decoded.isEmpty()||decoded.equals(text))break;
            layer=decoded.startsWith("\uFEFF")?decoded.substring(1):decoded;
        }
        return values;
    }
    private static String value(Header headers,Map<String,String> body,String... keys){
        // All header aliases take precedence over all inline aliases.
        for(String key:keys){
            String v=headers.get(key);
            if(v!=null)return v.length()<=8192?v:"";
        }
        for(String key:keys){String v=body.get(key);if(v!=null)return v;}
        return "";
    }
    private static String displayText(String raw,int max){
        if(raw==null||raw.length()>8192)return "";
        if(raw.regionMatches(true,0,"base64:",0,7))raw=decode(raw.substring(7),8192);
        String clean=raw.replace("\r\n","\n").replace('\r','\n')
            .replaceAll("[\\p{Cntrl}&&[^\n]]"," ").replaceAll("\\p{Cf}","").trim();
        if(clean.length()>max)return "";
        return clean.replaceAll("(?i)[a-z][a-z0-9+.-]*://\\S+","[ссылка]");
    }
    static String safeUrl(String raw){
        if(raw==null||raw.isEmpty()||raw.length()>2048)return "";
        for(int i=0;i<raw.length();i++){
            char c=raw.charAt(i);
            if(Character.isWhitespace(c)||Character.isSpaceChar(c)||Character.isISOControl(c)||Character.getType(c)==Character.FORMAT)return "";
        }
        try{
            URI uri=new URI(raw);
            String scheme=uri.getScheme();
            if(scheme==null||!Arrays.asList("http","https").contains(scheme.toLowerCase(Locale.ROOT))||
                uri.getHost()==null||uri.getRawUserInfo()!=null||uri.getPort()>65535||uri.getPort()==0)return "";
            return raw;
        }catch(Exception e){return "";}
    }
    private static long number(String raw){
        if(raw==null||!raw.trim().matches("[0-9]{1,19}"))return -1;
        try{return Long.parseLong(raw.trim());}catch(NumberFormatException e){return -1;}
    }
    static TestProviderMetadata read(String body,Header header,long received){
        Map<String,String> inline=inline(body);
        String fullTitle=displayText(value(header,inline,"profile-title","profile-name","subscription-name"),4096);
        String[] parts=fullTitle.split("\n",2);
        String title=parts[0].contains("[ссылка]")?"":parts[0].trim();
        if(title.length()>160)title="";
        String description=displayText(value(header,inline,"profile-description","subscription-description"),4096);
        if(description.isEmpty()&&parts.length>1)description=parts[1].trim();
        String notice=displayText(value(header,inline,"announce","sub-info-text"),4096);
        long upload=-1,download=-1,total=-1,expire=-1;
        String account=value(header,inline,"subscription-userinfo");
        if(account.length()<=4096)for(String part:account.split(";")){
            String[] pair=part.split("=",2);if(pair.length!=2)continue;
            long n=number(pair[1]);
            switch(pair[0].trim().toLowerCase(Locale.ROOT)){
                case "upload":upload=n;break;
                case "download":download=n;break;
                case "total":total=n;break;
                case "expire":expire=n;break;
            }
        }
        if(expire>32000000000L)expire/=1000L;
        if(expire>253402300799L)expire=-1;
        TestSubscriptions.ProviderInfo info=new TestSubscriptions.ProviderInfo(notice,upload,download,total,expire,
            number(value(header,inline,"profile-update-interval")),received,description,
            safeUrl(value(header,inline,"support-url")),safeUrl(value(header,inline,"profile-web-page-url","homepage")),
            safeUrl(value(header,inline,"announce-url")));
        return new TestProviderMetadata(title,info);
    }
}
