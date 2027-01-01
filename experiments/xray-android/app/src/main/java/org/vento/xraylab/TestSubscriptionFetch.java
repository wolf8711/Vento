package org.vento.xraylab;

import android.content.Context;
import android.os.Build;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

/** Shared subscription fetch path. Callers must acquire the exact network lease first. */
final class TestSubscriptionFetch {
    private TestSubscriptionFetch(){}
    static String failureCategory(Exception e){
        if(e instanceof FetchStatus)return ((FetchStatus)e).restricted?"PROVIDER_RESTRICTED_"+((FetchStatus)e).reason:"HTTP";
        if(e instanceof TestLocalFile.InvalidFile)return "INVALID_FILE";
        if(e instanceof java.net.UnknownHostException)return "DNS";
        if(e instanceof javax.net.ssl.SSLException)return "TLS";
        if(e instanceof java.net.SocketTimeoutException)return "TIMEOUT";
        if(e instanceof java.net.ConnectException)return "CONNECT";
        if(e instanceof SecurityException)return "PERMISSION";
        if(e instanceof org.json.JSONException)return "JSON";
        if(e instanceof IOException)return "IO";
        return "INVALID";
    }
    private static final class Fetched {
        final String body,title;
        final URL effectiveUrl; // transient, never stored or logged
        final TestSubscriptions.ProviderInfo provider;
        Fetched(String body,String title,TestSubscriptions.ProviderInfo provider,URL effectiveUrl){
            this.body=body;this.title=title;this.provider=provider;this.effectiveUrl=effectiveUrl;
        }
    }
    private static String noticeText(String header){
        if(header==null||header.length()>8192)return "";
        String value=header;
        if(value.regionMatches(true,0,"base64:",0,7)){
            try{value=new String(android.util.Base64.decode(value.substring(7),android.util.Base64.DEFAULT),StandardCharsets.UTF_8);}
            catch(IllegalArgumentException e){return "";}
        }
        value=value.replace("\r\n","\n").replace('\r','\n').replaceAll("[\\p{Cntrl}&&[^\n]]"," ").trim();
        if(value.length()>4096)return "";
        // Announcements are plain text. Never render pasted credentials/URLs as clickable links.
        return value.replaceAll("(?i)[a-z][a-z0-9+.-]*://\\S+","[ссылка]");
    }
    static final class Selected {
        final TestProfiles.Result parsed;
        final String title,format;
        final TestSubscriptions.ProviderInfo provider;
        Selected(TestProfiles.Result parsed,String title,String format,TestSubscriptions.ProviderInfo provider){this.parsed=parsed;this.title=title;this.format=format;this.provider=provider;}
    }
    static final class FetchStatus extends IOException {
        final int code;
        final boolean restricted;
        final String reason;
        FetchStatus(int code,boolean restricted,String reason){this.code=code;this.restricted=restricted;this.reason=reason;}
    }
    private static String alternateFormatUrl(String address,String suffix)throws Exception {
        URL url=new URL(address);
        String path=url.getPath();
        if(path==null||path.isEmpty()||"/".equals(path))return null;
        while(path.endsWith("/")&&path.length()>1)path=path.substring(0,path.length()-1);
        String last=path.substring(path.lastIndexOf('/')+1).toLowerCase(java.util.Locale.ROOT);
        if(java.util.Arrays.asList("json","v2ray-json","singbox","mihomo","clash","stash").contains(last))return null;
        return new URL(url.getProtocol(),url.getHost(),url.getPort(),path+"/"+suffix+(url.getQuery()==null?"":"?"+url.getQuery())).toString();
    }
    // Refresh only the exact previously accepted provider format. An unavailable
    // format never fans out to other endpoints or overwrites the saved list.
    static Selected fetchSelected(Context context,String address,String priorFormat,SubscriptionLease lease)throws Exception {
        String format="XRAY_JSON".equals(priorFormat)||"SINGBOX_JSON".equals(priorFormat)?priorFormat:"BASE";
        String request=address;
        if(!"BASE".equals(format)){
            request=alternateFormatUrl(address,"XRAY_JSON".equals(format)?"json":"singbox");
            if(request==null)throw new IOException("Stored format path unavailable");
        }
        TestDiagnostics.event("FORMAT_SINGLE source="+format);
        Fetched response=fetch(context,request,!"BASE".equals(format),lease);
        Selected selected=parseFetched(response,format,lease,TestProfiles.nestedClashPlan(response.body));
        TestDiagnostics.event("FORMAT_SELECTED source="+format+" accepted="+selected.parsed.profiles.size());
        return selected;
    }
    static Selected fetchBest(Context context,String address,SubscriptionLease lease)throws Exception {
        // Public format URL only: same provider, same subscription token, same Vento identity.
        // Never imitate Happ/INCY, manufacture hardware IDs, combine two responses, or retry denial.
        Fetched normal=fetch(context,address,false,lease);
        TestProfiles.NestedClashPlan plan=TestProfiles.nestedClashPlan(normal.body);
        // A nested root and its ordered leaves are one publication. Do not
        // compare or retry alternate formats following a nested failure.
        if(plan!=null){
            Selected nested=parseFetched(normal,"BASE",lease,plan);
            TestDiagnostics.event("FORMAT_SELECTED source=BASE accepted="+nested.parsed.profiles.size());
            return nested;
        }
        TestProfiles.Result base;
        try{base=TestProfiles.parse(normal.body);}
        catch(Exception e){base=new TestProfiles.Result();base.skip("","MALFORMED");}
        TestDiagnostics.event("FORMAT_BASE "+base.report());
        Selected winner=new Selected(base,normal.title,"BASE",normal.provider);String selected="BASE";
        for(String suffix:new String[]{"json","singbox"}){
            String alternate=alternateFormatUrl(address,suffix);
            if(alternate==null)break;
            String format="json".equals(suffix)?"XRAY_JSON":"SINGBOX_JSON";
            try{
                Fetched json=fetch(context,alternate,true,lease);
                Selected candidate=parseFetched(json,format,lease,TestProfiles.nestedClashPlan(json.body));
                TestProfiles.Result other=candidate.parsed;
                TestDiagnostics.event("FORMAT_"+format+" "+other.report());
                // Keep one coherent response; a format with fewer accepted entries is never preferred.
                // At a tie, keep the original format unless another coherent response has more named logical entries.
                if(other.preferredOver(winner.parsed)){
                    winner=new Selected(other,json.title.isEmpty()?normal.title:json.title,format,candidate.provider);selected=format;
                }
            }catch(FetchStatus e){
                TestDiagnostics.event("FORMAT_"+format+"_UNAVAILABLE code="+e.code+" restricted="+(e.restricted?1:0)+" reason="+e.reason);
                if(e.restricted)throw e;
                if(!(e.code==404||e.code==406)){
                    if(winner.parsed.profiles.isEmpty())throw e;
                    break;
                }
            }catch(Exception e){
                TestDiagnostics.event("FORMAT_"+format+"_FAILED category="+failureCategory(e));
                // No repeated network requests after a transport failure.
                if(e instanceof IOException){
                    if(winner.parsed.profiles.isEmpty())throw e;
                    break;
                }
            }
        }
        TestDiagnostics.event("FORMAT_SELECTED source="+selected+" accepted="+winner.parsed.profiles.size());
        return winner;
    }
    private static Selected parseFetched(Fetched root,String format,SubscriptionLease lease,TestProfiles.NestedClashPlan plan)throws Exception{
        if(plan==null)return new Selected(TestProfiles.parse(root.body),root.title,format,root.provider);
        Map<String,URL> requests=new LinkedHashMap<>();
        for(Map.Entry<String,String> source:plan.sources.entrySet()){
            URL url=nestedUrl(root.effectiveUrl,source.getValue());
            // Duplicate source definitions can produce distinct rows but must
            // not cause repeated network loads within one publication.
            requests.put(source.getKey(),url);
        }
        // Every source is validated before any child request. Inline payloads
        // never cause network I/O; no files, arbitrary headers or health calls.
        Map<String,TestProfiles.Result> leaves=new LinkedHashMap<>();
        Map<String,TestProfiles.Result> cached=new HashMap<>();
        int remaining=12_000_000;
        long deadline=android.os.SystemClock.elapsedRealtime()+30_000L;
        for(Map.Entry<String,URL> entry:requests.entrySet()){
            lease.requireCurrent();
            String key=entry.getValue().toExternalForm();
            TestProfiles.Result leaf=cached.get(key);
            if(leaf==null){
                byte[] raw=fetchNested(root.effectiveUrl,entry.getValue(),lease,remaining,deadline);
                remaining-=raw.length;
                // Reject invalid UTF-8 rather than turning a broken publication
                // into a valid-looking replacement with substituted names.
                String text=StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString();
                if(text.length()<=8192){
                    String decoded=text;
                    if(!text.contains("://"))try{decoded=new String(android.util.Base64.decode(text.trim(),android.util.Base64.DEFAULT),StandardCharsets.UTF_8);}catch(IllegalArgumentException ignored){}
                    if(deviceLimitNotice(text)||deviceLimitNotice(decoded))throw new FetchStatus(200,true,"NOTICE_BODY");
                }
                leaf=TestProfiles.nestedClashLeaf(text);
                cached.put(key,leaf);
            }
            leaves.put(entry.getKey(),leaf);
        }
        lease.requireCurrent();
        TestProfiles.Result parsed=plan.resolve(leaves);
        lease.requireCurrent();
        TestSubscriptions.ProviderInfo p=root.provider;
        long interval=Math.max(p.interval,plan.minimumHours);
        TestSubscriptions.ProviderInfo metadata=new TestSubscriptions.ProviderInfo(p.notice,p.upload,p.download,p.total,p.expire,interval,p.received,
            p.description,p.supportUrl,p.websiteUrl,p.announceUrl,p.supportEmail,p.sortOrder);
        TestDiagnostics.event("NESTED_PROVIDER_COMPLETE sources="+requests.size()+" rows="+parsed.rows.size());
        return new Selected(parsed,root.title,format,metadata);
    }
    private static URL nestedUrl(URL root,String reference)throws Exception{
        if(reference==null||reference.length()>8192||reference.isEmpty()||!reference.equals(reference.trim())||reference.startsWith("?")||reference.startsWith("#")
            ||reference.contains("\\")||reference.matches(".*[\\p{Cntrl}].*"))throw new IOException("Nested provider URL invalid");
        URI relative=new URI(reference);if(relative.getRawFragment()!=null||relative.getRawUserInfo()!=null)throw new IOException("Nested provider URL invalid");
        URL url=new URL(root,reference);
        if(!"https".equals(url.getProtocol())||url.getUserInfo()!=null||url.getRef()!=null
            ||!root.getHost().equalsIgnoreCase(url.getHost())||effectivePort(root)!=effectivePort(url)
            ||url.getPath()==null||url.getPath().isEmpty())throw new IOException("Nested provider origin differs");
        return url;
    }
    private static int nestedTimeout(long deadline)throws IOException{
        long remaining=deadline-android.os.SystemClock.elapsedRealtime();
        if(remaining<=0)throw new SocketTimeoutException("Nested provider deadline");
        return (int)Math.min(12_000L,remaining);
    }
    private static byte[] fetchNested(URL root,URL initial,SubscriptionLease lease,int remaining,long deadline)throws Exception{
        if(remaining<=0)throw new IOException("Nested provider size limit");
        // Never allow a process cookie jar to send a root-session cookie to
        // a child publication. Vento has no cookie dependency for this path.
        if(CookieHandler.getDefault()!=null)throw new IOException("Nested provider cookie handler unavailable");
        URL current=initial;
        for(int hops=0;hops<=3;hops++){
            int timeout=nestedTimeout(deadline);
            HttpsURLConnection conn=lease.open(current);
            try{
                conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(timeout);conn.setReadTimeout(timeout);
                conn.setRequestProperty("User-Agent","Vento-Xray-Test/"+TestDiagnostics.VERSION);
                conn.setRequestProperty("Accept","application/x-yaml, application/json, text/plain, */*;q=0.1");
                // No HWID, OS, authorization, cookie, referrer or root query forwarding.
                lease.requireCurrent();int code=conn.getResponseCode();lease.requireCurrent();
                TestDiagnostics.event("NESTED_PROVIDER_HTTP code="+code+" hop="+hops);
                if(flagged(conn.getHeaderField("x-hwid-max-devices-reached"))||flagged(conn.getHeaderField("x-hwid-limit")))
                    throw new FetchStatus(code,true,"DEVICE_LIMIT");
                if(flagged(conn.getHeaderField("x-hwid-not-supported")))throw new FetchStatus(code,true,"HWID_REQUIRED");
                for(String header:new String[]{"announce","sub-info-text","device-limit-message","x-device-limit-message"}){
                    String value=conn.getHeaderField(header);
                    if(value!=null&&(deviceLimitNotice(value)||deviceLimitNotice(noticeText(value))))throw new FetchStatus(code,true,"NOTICE_HEADER");
                }
                if(code>=300&&code<400){
                    String location=conn.getHeaderField("Location");if(location==null)throw new IOException("Nested redirect missing");
                    URL next=nestedUrl(current,location);
                    if(!root.getHost().equalsIgnoreCase(next.getHost())||effectivePort(root)!=effectivePort(next))throw new IOException("Nested redirect origin differs");
                    current=next;continue;
                }
                if(code!=200)throw new FetchStatus(code,code==401||code==403||code==429,"HTTP_"+code);
                int max=Math.min(remaining,TestProfiles.MAX_INPUT);
                try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[8192];int n;
                    while((n=in.read(buffer))!=-1){
                        lease.requireCurrent();nestedTimeout(deadline);
                        if(out.size()+n>max)throw new IOException("Nested provider size limit");
                        out.write(buffer,0,n);
                    }
                    lease.requireCurrent();nestedTimeout(deadline);
                    if(out.size()==0)throw new IOException("Nested provider empty");
                    return out.toByteArray();
                }
            }finally{lease.release(conn);}
        }
        throw new IOException("Nested redirect limit");
    }
    private static boolean deviceLimitNotice(String value){
        String n=value.toLowerCase(java.util.Locale.ROOT).replace('ё','е');
        boolean devices=n.contains("устройств")||n.contains("device");
        boolean limit=n.contains("лимит")||n.contains("максимальн")||n.contains("limit")||n.contains("maximum")||n.contains("max devices");
        boolean reached=n.contains("достиг")||n.contains("превыш")||n.contains("исчерпан")||n.contains("reached")||n.contains("exceeded")||n.contains("exhausted");
        return n.contains("too many devices")||(devices&&limit&&reached);
    }
    // Android ID is scoped to signing key, user and device. Derive a stable per-origin
    // identifier; no IMEI, serial number, external client identity, or rotating IDs.
    static String providerHwid(Context context,URL origin)throws Exception {
        String androidId=android.provider.Settings.Secure.getString(context.getContentResolver(),android.provider.Settings.Secure.ANDROID_ID);
        if(androidId==null||androidId.isEmpty())throw new IOException("Device identity unavailable");
        int port=origin.getPort()==-1?443:origin.getPort();
        String scoped="vento-xraylab-device-v1\0"+origin.getHost().toLowerCase(java.util.Locale.ROOT)+":"+port+"\0"+androidId;
        byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(scoped.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex=new StringBuilder(64);
        for(byte b:digest){hex.append(Character.forDigit((b>>>4)&15,16));hex.append(Character.forDigit(b&15,16));}
        return hex.toString();
    }
    private static int effectivePort(URL url){return url.getPort()<0?443:url.getPort();}
    private static boolean flagged(String value){return value!=null&&("true".equalsIgnoreCase(value.trim())||"1".equals(value.trim()));}
    private static Fetched fetch(Context context,String address,boolean jsonFormat,SubscriptionLease lease) throws Exception {
        URL original=new URL(address),current=original;
        if(!"https".equals(original.getProtocol()) || original.getUserInfo()!=null)throw new IOException();
        String hwid=providerHwid(context,original);
        for(int count=0;count<=3;count++){
            HttpsURLConnection conn=lease.open(current);
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(12000);conn.setReadTimeout(12000);
            conn.setRequestProperty("User-Agent","Vento-Xray-Test/"+TestDiagnostics.VERSION);conn.setRequestProperty("x-hwid",hwid);conn.setRequestProperty("x-device-os","Android");conn.setRequestProperty("x-ver-os",Build.VERSION.RELEASE);conn.setRequestProperty("Accept",jsonFormat?"application/json, text/plain;q=0.8, */*;q=0.1":"application/json, application/x-yaml, text/plain, */*;q=0.1");
            try {
                lease.requireCurrent();int code=conn.getResponseCode();lease.requireCurrent();TestDiagnostics.event("FETCH_HTTP code="+code+" hop="+count);
                if(flagged(conn.getHeaderField("x-hwid-max-devices-reached"))||flagged(conn.getHeaderField("x-hwid-limit")))
                    throw new FetchStatus(code,true,"DEVICE_LIMIT");
                if(flagged(conn.getHeaderField("x-hwid-not-supported")))throw new FetchStatus(code,true,"HWID_REQUIRED");
                for(String header:new String[]{"announce","sub-info-text","device-limit-message","x-device-limit-message"}){
                    String value=conn.getHeaderField(header);
                    if(value!=null&&(deviceLimitNotice(value)||deviceLimitNotice(noticeText(value))))throw new FetchStatus(code,true,"NOTICE_HEADER");
                }
                if(code>=300&&code<400){
                    String location=conn.getHeaderField("Location");if(location==null)throw new IOException();
                    URL next=new URL(current,location);
                    if(!"https".equals(next.getProtocol())||!original.getHost().equalsIgnoreCase(next.getHost())||next.getUserInfo()!=null||effectivePort(next)!=effectivePort(original))throw new IOException();
                    current=next;continue;
                }
                if(code!=200)throw new FetchStatus(code,code==401||code==403||code==429,"HTTP_"+code);
                try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[8192];int n;
                    while((n=in.read(buffer))!=-1){lease.requireCurrent();if(out.size()+n>TestProfiles.MAX_INPUT)throw new IOException();out.write(buffer,0,n);}
                    lease.requireCurrent();
                    TestDiagnostics.event("FETCH_BYTES count="+out.size());
                    String body=out.toString("UTF-8");
                    // Device-limit notices may be plain or Base64; do not make another request when denied.
                    if(body.length()<=8192){
                        String decoded=body;
                        if(!body.contains("://"))try{decoded=new String(android.util.Base64.decode(body.trim(),android.util.Base64.DEFAULT),StandardCharsets.UTF_8);}catch(IllegalArgumentException ignored){}
                        if(deviceLimitNotice(body)||deviceLimitNotice(decoded))throw new FetchStatus(code,true,"NOTICE_BODY");
                    }
                    TestProviderMetadata metadata=TestProviderMetadata.read(body,conn::getHeaderField,System.currentTimeMillis());
                    return new Fetched(body,metadata.title,metadata.info,current);
                }
            } finally {lease.release(conn);}
        }
        throw new IOException();
    }
}
