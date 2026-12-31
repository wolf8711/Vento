package org.vento.xraylab;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Explicit snapshot archive. This store does not start recording or write live samples. */
final class TestHistoryStore {
    private TestHistoryStore(){}
    private static final String ALIAS="vento.xray.measured-history.v1";
    private static final String NAME="measured-history-v1.enc";
    private static KeyStore keys()throws Exception {KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);return ks;}
    private static SecretKey key(boolean create)throws Exception {
        KeyStore ks=keys();
        if(ks.containsAlias(ALIAS)){
            KeyStore.Entry entry=ks.getEntry(ALIAS,null);
            if(!(entry instanceof KeyStore.SecretKeyEntry))throw new IOException("History key unavailable");
            return ((KeyStore.SecretKeyEntry)entry).getSecretKey();
        }
        if(!create)throw new IOException("History key unavailable");
        KeyGenerator kg=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return kg.generateKey();
    }
    private static AtomicFile file(Context c){return new AtomicFile(new File(c.getNoBackupFilesDir(),NAME));}
    private static boolean present(AtomicFile f){File base=f.getBaseFile();return base.exists()||new File(base.getPath()+".bak").exists()||new File(base.getPath()+".new").exists();}
    static synchronized List<TestHistoryCodec.Entry> read(Context c)throws Exception {
        AtomicFile f=file(c);if(!present(f))return Collections.emptyList();
        ByteArrayOutputStream raw=new ByteArrayOutputStream(TestHistoryCodec.MAX_BYTES);
        try(FileInputStream in=f.openRead()){
            byte[] buf=new byte[128];int n;
            while((n=in.read(buf))!=-1){if(raw.size()+n>TestHistoryCodec.MAX_BYTES)throw new IOException("History too large");raw.write(buf,0,n);}
        }
        return TestHistoryCodec.decode(raw.toByteArray(),key(false));
    }
    static synchronized void save(Context c,List<TestTraffic.Interval> data)throws Exception {
        if(data==null||data.isEmpty()||data.size()>TestHistoryCodec.LIMIT)throw new IOException("No completed history");
        List<TestHistoryCodec.Entry> entries=new ArrayList<>(data.size());
        for(TestTraffic.Interval interval:data)entries.add(TestHistoryCodec.Entry.from(interval));
        AtomicFile f=file(c);
        // Never silently overwrite damaged/unreadable data. Clear is explicit.
        if(present(f))read(c);
        byte[] encrypted=TestHistoryCodec.encode(entries,key(true));
        FileOutputStream stream=f.startWrite();
        try{stream.write(encrypted);f.finishWrite(stream);}catch(Exception e){f.failWrite(stream);throw e;}
        // finishWrite may report some filesystem errors only via log; verify the committed contents.
        List<TestHistoryCodec.Entry> verified=read(c);
        if(verified.size()!=entries.size())throw new IOException("History save not verified");
        for(int i=0;i<entries.size();i++){
            TestHistoryCodec.Entry a=entries.get(i),b=verified.get(i);
            if(a.elapsedMs!=b.elapsedMs||a.up!=b.up||a.down!=b.down)throw new IOException("History save not verified");
        }
    }
    static synchronized void clear(Context c)throws Exception {
        AtomicFile f=file(c);KeyStore ks=keys();
        if(ks.containsAlias(ALIAS))ks.deleteEntry(ALIAS); // invalidate ciphertext even if disk deletion fails
        if(ks.containsAlias(ALIAS))throw new IOException("History key not removed");
        f.delete();
        if(present(f))throw new IOException("History archive not deleted");
    }
}
