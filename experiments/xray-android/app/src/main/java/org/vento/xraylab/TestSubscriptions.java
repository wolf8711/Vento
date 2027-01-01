package org.vento.xraylab;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.security.KeyStore;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;

/** Test subscriptions are independent; credentials and URL are encrypted at rest. */
final class TestSubscriptions {
    static final int MAX_GROUPS=20;
    private static final int MAX_BYTES=24_000_000;
    private static final String ALIAS="vento-xray-test-subscriptions-v1";
    // All catalog writers share this process and the existing class monitor.
    // A synchronized write alone is not sufficient: an Activity can retain a
    // stale copy across recreation and overwrite a newer complete catalog.
    // Process restart retires every old writer, so no disk schema change.
    private static volatile long revision;
    static long currentRevision(){return revision;}
    static final class Snapshot {
        final ArrayList<Group> groups;
        final long revision;
        Snapshot(ArrayList<Group> groups,long revision){this.groups=groups;this.revision=revision;}
    }
    static final class StaleWriteException extends IOException {
        StaleWriteException(){super("Catalog changed since it was read");}
    }
    static synchronized Snapshot snapshot(Context c)throws Exception {
        return new Snapshot(load(c),revision);
    }
    static synchronized long saveIfCurrent(Context c,ArrayList<Group> groups,long expectedRevision)throws Exception {
        if(expectedRevision!=revision)throw new StaleWriteException();
        save(c,groups);
        return revision;
    }

    /** Only provider-supplied values; missing fields remain unknown. */
    static final class ProviderInfo {
        final String notice,description,supportUrl,websiteUrl,announceUrl,supportEmail,sortOrder;
        final long upload,download,total,expire,interval,received;
        ProviderInfo(String notice,long upload,long download,long total,long expire,long interval,long received){
            this(notice,upload,download,total,expire,interval,received,"","","","","");
        }
        ProviderInfo(String notice,long upload,long download,long total,long expire,long interval,long received,
                     String description,String supportUrl,String websiteUrl,String announceUrl,String supportEmail){
            this(notice,upload,download,total,expire,interval,received,description,supportUrl,websiteUrl,announceUrl,supportEmail,"");
        }
        ProviderInfo(String notice,long upload,long download,long total,long expire,long interval,long received,
                     String description,String supportUrl,String websiteUrl,String announceUrl,String supportEmail,String sortOrder){
            this.notice=notice;this.upload=upload;this.download=download;this.total=total;this.expire=expire;this.interval=interval;this.received=received;
            this.description=description;this.supportUrl=TestProviderMetadata.safeUrl(supportUrl);
            this.websiteUrl=TestProviderMetadata.safeUrl(websiteUrl);this.announceUrl=TestProviderMetadata.safeUrl(announceUrl);this.supportEmail=TestProviderMetadata.safeEmail(supportEmail);this.sortOrder=TestCatalogSort.valid(sortOrder);
        }
        boolean hasLinks(){return !supportUrl.isEmpty()||!websiteUrl.isEmpty()||!announceUrl.isEmpty();}
        boolean hasContacts(){return hasLinks()||!supportEmail.isEmpty();}
        static ProviderInfo empty(){return new ProviderInfo("",-1,-1,-1,-1,-1,0);}
        JSONObject json()throws JSONException{return new JSONObject().put("notice",notice).put("upload",upload).put("download",download).put("total",total).put("expire",expire).put("interval",interval).put("received",received)
            .put("description",description).put("supportUrl",supportUrl).put("websiteUrl",websiteUrl).put("announceUrl",announceUrl).put("supportEmail",supportEmail).put("sortOrder",sortOrder);}
        static ProviderInfo read(JSONObject obj){
            if(obj==null)return empty();
            return new ProviderInfo(obj.optString("notice",""),obj.optLong("upload",-1),obj.optLong("download",-1),obj.optLong("total",-1),obj.optLong("expire",-1),obj.optLong("interval",-1),obj.optLong("received",0),
                obj.optString("description",""),obj.optString("supportUrl",""),obj.optString("websiteUrl",""),obj.optString("announceUrl",""),obj.optString("supportEmail",""),obj.optString("sortOrder",""));
        }
    }
    static final class Group {
        final String name,url,format,snapshotId,localSort;
        final TestProfiles.Result result;
        final ProviderInfo provider;
        final boolean autoRefresh;
        final long refreshMinimumMs;
        final String sourcePingMethod; // empty = inherit global method; local/pasted groups always inherit
        Group(String name,String url,TestProfiles.Result result,String format){this(name,url,result,format,ProviderInfo.empty());}
        Group(String name,String url,TestProfiles.Result result,String format,ProviderInfo provider){
            this(name,url,result,format,provider,UUID.randomUUID().toString(),"",true,0,"");
        }
        private Group(String name,String url,TestProfiles.Result result,String format,ProviderInfo provider,String snapshotId,String localSort,boolean autoRefresh,long minimumMs,String pingMethod){
            this.name=name;this.url=url;this.result=result;this.format=format;this.provider=provider;this.snapshotId=snapshotId;this.localSort=TestCatalogSort.valid(localSort);this.autoRefresh=autoRefresh;this.refreshMinimumMs=TestRefreshTiming.sourceMinimum(minimumMs);this.sourcePingMethod=url.isEmpty()?"":validPingMethod(pingMethod);
        }
        static String validPingMethod(String value){return "TCP".equals(value)||"GET".equals(value)||"HEAD".equals(value)||"ICMP".equals(value)?value:"";}
        Group withPingMethod(String value){return new Group(name,url,result,format,provider,snapshotId,localSort,autoRefresh,refreshMinimumMs,value);}
        Group withSort(String sort){return new Group(name,url,result,format,provider,snapshotId,sort,autoRefresh,refreshMinimumMs,sourcePingMethod);}
        Group withResult(TestProfiles.Result replacement){
            return new Group(name,url,replacement,format,provider,UUID.randomUUID().toString(),localSort,autoRefresh,refreshMinimumMs,sourcePingMethod);
        }
        Group withAutoRefresh(boolean allowed){return withRefreshSettings(allowed,refreshMinimumMs);}
        Group withRefreshSettings(boolean allowed,long minimumMs){return new Group(name,url,result,format,provider,snapshotId,localSort,allowed,minimumMs,sourcePingMethod);}
        @Override public String toString(){return name+" · "+result.rows.size()+" записей";}
    }
    private static SecretKey key() throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(ks.containsAlias(ALIAS))return ((KeyStore.SecretKeyEntry)ks.getEntry(ALIAS,null)).getSecretKey();
        KeyGenerator kg=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return kg.generateKey();
    }
    private static AtomicFile file(Context c){return new AtomicFile(new File(c.getNoBackupFilesDir(),"subscriptions-v1.enc"));}
    static synchronized ArrayList<Group> load(Context c)throws Exception {
        AtomicFile f=file(c);
        ArrayList<Group> groups=new ArrayList<>();
        if(!f.getBaseFile().exists()&&!new File(f.getBaseFile().getPath()+".bak").exists())return groups;
        byte[] raw=f.readFully();
        if(raw.length<29||raw.length>MAX_BYTES+64||raw[0]!=1)throw new IOException("Invalid encrypted store");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Arrays.copyOfRange(raw,1,13)));
        JSONArray a=new JSONArray(new String(cipher.doFinal(raw,13,raw.length-13),StandardCharsets.UTF_8));
        if(a.length()>MAX_GROUPS)throw new IOException("Too many groups");
        HashSet<String> snapshotIds=new HashSet<>();
        for(int i=0;i<a.length();i++){
            JSONObject row=a.getJSONObject(i);
            JSONArray profiles=row.getJSONArray("profiles");
            if(profiles.length()>TestProfiles.MAX_ROWS)throw new IOException("Too many profiles");
            TestProfiles.Result result=new TestProfiles.Result();
            ArrayList<TestProfiles.Profile> accepted=new ArrayList<>();
            for(int j=0;j<profiles.length();j++){
                JSONObject p=profiles.getJSONObject(j);
                TestProfiles.Result parsed=TestProfiles.parse(p.getJSONObject("outbound").toString());
                if(parsed.profiles.size()!=1)throw new IOException("Unsupported saved profile");
                TestProfiles.Profile validated=parsed.profiles.get(0);
                accepted.add(new TestProfiles.Profile(p.getString("name"),validated.description,validated.outbound,validated.dependencies,validated.group,p.optString("providerDescription",validated.providerDescription)));
            }
            JSONArray ordered=row.optJSONArray("rows");
            if(ordered==null){
                // Old versions only stored accepted profiles and an aggregate skip count.
                for(TestProfiles.Profile profile:accepted)result.accept(profile);
                result.skipped=row.optInt("skipped",0);
            }else{
                if(ordered.length()>TestProfiles.MAX_ROWS)throw new IOException("Too many entries");
                int consumed=0;
                for(int j=0;j<ordered.length();j++){
                    JSONObject entry=ordered.getJSONObject(j);
                    if(entry.has("selector")){
                        try{
                            if(entry.optBoolean("accepted"))throw new IOException("Ambiguous selector row");
                            TestProfiles.Selector selector=TestProfiles.restoreSelector(entry.getJSONObject("selector"));
                            if(result.selectorMembers+selector.names.size()>TestProfiles.MAX_ROWS)throw new IOException("Too many selector members");
                            Object choice=entry.get("choice");
                            if(!(choice instanceof Integer))throw new IOException("Invalid selector choice");
                            Object origin=entry.has("choiceOrigin")?entry.opt("choiceOrigin"):((Integer)choice<0?"none":"user");
                            if(!(origin instanceof String)||selector.defaultIndex>=0&&!entry.has("choiceOrigin"))throw new IOException("Invalid selector choice origin");
                            result.acceptSelector(selector,(Integer)choice,(String)origin);
                        }catch(Exception invalid){throw new IOException("Invalid saved selector",invalid);}
                    }else if(entry.optBoolean("accepted")){
                        if(consumed>=accepted.size())throw new IOException("Invalid entry index");
                        result.accept(accepted.get(consumed++));
                    }else{
                        String reason=entry.optString("reason","MALFORMED");
                        if(!reason.matches("[A-Z_0-9]{1,60}"))reason="MALFORMED";
                        String protocol=entry.optString("protocol"),name=entry.optString("name"),description=entry.optString("providerDescription","");
                        Object retired=entry.opt("choiceOrigin");
                        if(retired!=null&&(!"pending".equals(retired)||!"GROUP".equals(protocol)))throw new IOException("Invalid retired selector marker");
                        result.skip(protocol,reason,name,description);
                        if("pending".equals(retired))result.rows.set(result.rows.size()-1,new TestProfiles.Row(name,"GROUP",reason,description,"pending"));
                    }
                }
                if(consumed!=accepted.size())throw new IOException("Missing profile row");
                result.skipped=Math.max(result.skipped,row.optInt("skipped",0));
            }
            result.ignored=row.optInt("ignored",0); result.capped=row.optBoolean("capped",false);result.format=row.optString("bodyFormat","TEXT");
            // Legacy encrypted records have no ID. Derive a stable local-only ID from
            // the exact serialized row/index without storing or logging its contents.
            String snapshot=row.optString("snapshotId","");
            if(!snapshot.matches("[a-zA-Z0-9_-]{20,96}")||snapshotIds.contains(snapshot)){
                byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest((i+"\0"+row.toString()).getBytes(StandardCharsets.UTF_8));
                snapshot=android.util.Base64.encodeToString(digest,android.util.Base64.NO_WRAP|android.util.Base64.URL_SAFE|android.util.Base64.NO_PADDING);
            }
            if(!snapshotIds.add(snapshot))throw new IOException("Duplicate snapshot");
            groups.add(new Group(row.getString("name"),row.optString("url",""),result,row.optString("format","UNKNOWN"),ProviderInfo.read(row.optJSONObject("provider")),snapshot,row.optString("localSort",""),row.optBoolean("autoRefresh",true),row.optLong("refreshMinimumMs",0),row.optString("sourcePingMethod","")));
        }
        return groups;
    }
    static synchronized void save(Context c,ArrayList<Group> groups)throws Exception {
        if(groups.size()>MAX_GROUPS)throw new IOException("Too many groups");
        JSONArray a=new JSONArray();
        for(Group group:groups){
            JSONArray profiles=new JSONArray();
            JSONArray rows=new JSONArray();
            for(TestProfiles.Row entry:group.result.rows){
                if(entry.selector!=null)rows.put(new JSONObject().put("accepted",false).put("selector",entry.selector.serialized()).put("choice",entry.memberIndex).put("choiceOrigin",entry.choiceOrigin));
                else if(entry.profile!=null){
                    TestProfiles.Profile p=entry.profile;
                    profiles.put(new JSONObject().put("name",p.name).put("outbound",p.serialized()).put("providerDescription",p.providerDescription));
                    rows.put(new JSONObject().put("accepted",true));
                }else {
                    JSONObject retired=new JSONObject().put("accepted",false).put("name",entry.name).put("protocol",entry.protocol).put("reason",entry.reason).put("providerDescription",entry.providerDescription);
                    if("pending".equals(entry.choiceOrigin))retired.put("choiceOrigin","pending");
                    rows.put(retired);
                }
            }
            a.put(new JSONObject().put("snapshotId",group.snapshotId).put("localSort",group.localSort).put("autoRefresh",group.autoRefresh).put("refreshMinimumMs",group.refreshMinimumMs).put("sourcePingMethod",group.sourcePingMethod).put("name",group.name).put("url",group.url).put("format",group.format).put("bodyFormat",group.result.format).put("skipped",group.result.skipped).put("ignored",group.result.ignored).put("capped",group.result.capped).put("profiles",profiles).put("rows",rows).put("provider",group.provider.json()));
        }
        byte[] plain=a.toString().getBytes(StandardCharsets.UTF_8);
        if(plain.length>MAX_BYTES)throw new IOException("Store size limit");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key());
        byte[] iv=cipher.getIV();if(iv.length!=12)throw new IOException("IV length");
        byte[] ciphertext=cipher.doFinal(plain);
        AtomicFile f=file(c);FileOutputStream stream=f.startWrite();
        try {stream.write(1);stream.write(iv);stream.write(ciphertext);f.finishWrite(stream);revision++;}
        catch(Exception e){f.failWrite(stream);throw e;}
    }
    static String label(String title,String fallback){
        if(title==null||title.trim().isEmpty())return fallback;
        title=title.replaceAll("[\\p{Cntrl}]"," ").trim();
        if(title.isEmpty())return fallback;
        return title.substring(0,Math.min(title.length(),80));
    }
}

