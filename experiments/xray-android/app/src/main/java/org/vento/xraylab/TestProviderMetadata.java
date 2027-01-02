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
        "support-url","support-email","sort-order","subscriptions-sort-type","profile-web-page-url","homepage","announce-url"
    ));
    private static final String[][] ALIAS_FAMILIES={
        {"profile-title","profile-name","subscription-name"},
        {"sort-order","subscriptions-sort-type"},
        {"profile-web-page-url","homepage"}
    };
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
            Map<String,String> layerValues=new HashMap<>();
            for(String raw:layer.split("\\n")){
                String line=raw.trim();
                if(line.startsWith("#")){
                    int sep=line.indexOf(':');
                    if(sep>1){
                        String key=line.substring(1,sep).trim().toLowerCase(Locale.ROOT);
                        String value=line.substring(sep+1).trim();
                        if(KEYS.contains(key))layerValues.putIfAbsent(key,value.length()<=8192?value:"");
                    }
                } else {rest.append(raw).append('\n');}
            }
            // All spellings of a display field belong to one layer.
            // Retain canonical priority within that layer and preserve blank withdrawal.
            for(String[] family:ALIAS_FAMILIES){
                if(!values.containsKey(family[0])){
                    for(String key:family){
                        if(layerValues.containsKey(key)){values.put(family[0],layerValues.get(key));break;}
                    }
                }
                for(String key:family)layerValues.remove(key);
            }
            layerValues.forEach(values::putIfAbsent);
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
    // Copy-only display metadata; never open a mail URI or send automatically.
    static String safeEmail(String raw){
        if(raw==null)return "";
        String s=raw.trim();
        if(s.length()>254)return "";
        String[] parts=s.split("@",-1);
        if(parts.length!=2||parts[0].length()>64||!parts[0].matches("[A-Za-z0-9!#$%&'*+=^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+=^_`{|}~-]+)*"))return "";
        String[] labels=parts[1].split("\\.",-1);
        if(labels.length<2||parts[1].length()>253)return "";
        for(String label:labels)if(!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"))return "";
        return s;
    }
    // Display fallback only; filenames are never paths, links or fetch targets.
    static String dispositionName(String header){
        if(header==null||header.length()>8192)return "";
        List<String> fields=new ArrayList<>();
        boolean quoted=false,escaped=false;int start=0;
        for(int i=0;i<header.length();i++){
            char c=header.charAt(i);
            if(escaped){escaped=false;continue;}
            if(quoted&&c=='\\'){escaped=true;continue;}
            if(c=='"')quoted=!quoted;
            else if(c==';'&&!quoted){fields.add(header.substring(start,i));start=i+1;}
        }
        if(quoted||escaped)return "";
        fields.add(header.substring(start));
        String type=fields.get(0).trim();
        if(!type.equalsIgnoreCase("attachment")&&!type.equalsIgnoreCase("inline"))return "";
        String ordinary="",extended="";boolean seenOrdinary=false,seenExtended=false;
        for(int i=1;i<fields.size();i++){
            String f=fields.get(i);int eq=f.indexOf('=');
            if(eq<1)continue;
            String key=f.substring(0,eq).trim(),raw=f.substring(eq+1).trim();
            if(key.equalsIgnoreCase("filename")){
                if(seenOrdinary)return "";seenOrdinary=true;
                if(raw.startsWith("\"")&&raw.endsWith("\"")&&raw.length()>=2){
                    StringBuilder out=new StringBuilder();
                    for(int j=1;j<raw.length()-1;j++){
                        char c=raw.charAt(j);
                        if(c=='\\'&&j+1<raw.length()-1)c=raw.charAt(++j);
                        out.append(c);
                    }
                    ordinary=out.toString();
                }else if(raw.matches("[!#$%&'+.^_`|~0-9A-Za-z*-]+"))ordinary=raw;
            }else if(key.equalsIgnoreCase("filename*")){
                if(seenExtended)return "";seenExtended=true;
                String[] parts=raw.split("'",3);
                if(parts.length==3&&parts[0].equalsIgnoreCase("UTF-8")&&parts[1].matches("[A-Za-z0-9-]*")){
                    try{
                        java.io.ByteArrayOutputStream data=new java.io.ByteArrayOutputStream();
                        for(int j=0;j<parts[2].length();j++){
                            char c=parts[2].charAt(j);
                            if(c=='%'){
                                if(j+2>=parts[2].length())throw new IllegalArgumentException();
                                int a=Character.digit(parts[2].charAt(++j),16),b=Character.digit(parts[2].charAt(++j),16);
                                if(a<0||b<0)throw new IllegalArgumentException();
                                data.write((a<<4)|b);
                            }else{
                                if(c>127||!(Character.isLetterOrDigit(c)||"!#$&+-.^_`|~".indexOf(c)>=0))throw new IllegalArgumentException();
                                data.write(c);
                            }
                        }
                        extended=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data.toByteArray())).toString();
                    }catch(Exception invalid){extended="";}
                }
            }
        }
        String chosen=safeFilename(extended);
        return chosen.isEmpty()?safeFilename(ordinary):chosen;
    }
    private static String safeFilename(String raw){
        if(raw.indexOf('/')>=0||raw.indexOf('\\')>=0)return "";
        for(int i=0;i<raw.length();){
            int c=raw.codePointAt(i);i+=Character.charCount(c);
            if(Character.isISOControl(c)||Character.getType(c)==Character.FORMAT||c==0xfffd||Character.getType(c)==Character.SURROGATE)return "";
        }
        String name=raw.trim(),lower=name.toLowerCase(Locale.ROOT);
        for(String suffix:Arrays.asList(".txt",".json",".yaml",".yml",".conf")){
            if(lower.endsWith(suffix)){name=name.substring(0,name.length()-suffix.length()).trim();break;}
        }
        if(name.equals(".")||name.equals("..")||name.codePointCount(0,name.length())>160)return "";
        return name;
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
        if(title.isEmpty())title=dispositionName(header.get("content-disposition"));
        String description=displayText(value(header,inline,"profile-description","subscription-description"),4096);
        if(description.isEmpty()&&parts.length>1)description=parts[1].trim();
        String notice=displayText(value(header,inline,"announce","sub-info-text"),4096);
        long upload=-1,download=-1,total=-1,expire=-1;
        boolean expirySeen=false,expiryInvalid=false;
        String account=value(header,inline,"subscription-userinfo");
        if(account.length()<=4096)for(String part:account.split(";")){
            String[] pair=part.split("=",2);if(pair.length!=2)continue;
            long n=number(pair[1]);
            switch(pair[0].trim().toLowerCase(Locale.ROOT)){
                case "upload":upload=n;break;
                case "download":download=n;break;
                case "total":total=n;break;
                case "expire":
                    if(n>32000000000L)n/=1000L;
                    if(n<0||n>253402300799L||(expirySeen&&n!=expire))expiryInvalid=true;
                    expirySeen=true;expire=n;break;
            }
        }
        if(expiryInvalid)expire=-1;
        TestSubscriptions.ProviderInfo info=new TestSubscriptions.ProviderInfo(notice,upload,download,total,expire,
            number(value(header,inline,"profile-update-interval")),received,description,
            safeUrl(value(header,inline,"support-url")),safeUrl(value(header,inline,"profile-web-page-url","homepage")),
            safeUrl(value(header,inline,"announce-url")),safeEmail(value(header,inline,"support-email")),value(header,inline,"sort-order","subscriptions-sort-type"));
        return new TestProviderMetadata(title,info);
    }
}
