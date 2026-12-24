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
    private static final int MAX_BYTES=8_000_000;
    private static final String ALIAS="vento-xray-test-subscriptions-v1";
    static final class Group {
        final String name,url,format;
        final TestProfiles.Result result;
        Group(String name,String url,TestProfiles.Result result,String format){this.name=name;this.url=url;this.result=result;this.format=format;}
        @Override public String toString(){return name+" · "+result.profiles.size();}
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
        for(int i=0;i<a.length();i++){
            JSONObject row=a.getJSONObject(i);
            JSONArray profiles=row.getJSONArray("profiles");
            if(profiles.length()>500)throw new IOException("Too many profiles");
            TestProfiles.Result result=new TestProfiles.Result();result.skipped=row.optInt("skipped",0);
            for(int j=0;j<profiles.length();j++){
                JSONObject p=profiles.getJSONObject(j);
                TestProfiles.Result parsed=TestProfiles.parse(p.getJSONObject("outbound").toString());
                if(parsed.profiles.size()!=1)throw new IOException("Unsupported saved profile");
                TestProfiles.Profile validated=parsed.profiles.get(0);
                result.profiles.add(new TestProfiles.Profile(p.getString("name"),validated.description,validated.outbound,validated.dependencies));
            }
            groups.add(new Group(row.getString("name"),row.optString("url",""),result,row.optString("format","UNKNOWN")));
        }
        return groups;
    }
    static synchronized void save(Context c,ArrayList<Group> groups)throws Exception {
        if(groups.size()>MAX_GROUPS)throw new IOException("Too many groups");
        JSONArray a=new JSONArray();
        for(Group group:groups){
            JSONArray profiles=new JSONArray();
            for(TestProfiles.Profile p:group.result.profiles)profiles.put(new JSONObject().put("name",p.name).put("outbound",p.serialized()));
            a.put(new JSONObject().put("name",group.name).put("url",group.url).put("format",group.format).put("skipped",group.result.skipped).put("profiles",profiles));
        }
        byte[] plain=a.toString().getBytes(StandardCharsets.UTF_8);
        if(plain.length>MAX_BYTES)throw new IOException("Store size limit");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key());
        byte[] iv=cipher.getIV();if(iv.length!=12)throw new IOException("IV length");
        byte[] ciphertext=cipher.doFinal(plain);
        AtomicFile f=file(c);FileOutputStream stream=f.startWrite();
        try {stream.write(1);stream.write(iv);stream.write(ciphertext);f.finishWrite(stream);}
        catch(Exception e){f.failWrite(stream);throw e;}
    }
    static String label(String title,String fallback){
        if(title==null||title.trim().isEmpty())return fallback;
        title=title.replaceAll("[\\p{Cntrl}]"," ").trim();
        if(title.isEmpty())return fallback;
        return title.substring(0,Math.min(title.length(),80));
    }
}
