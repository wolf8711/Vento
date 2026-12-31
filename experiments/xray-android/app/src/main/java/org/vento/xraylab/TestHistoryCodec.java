package org.vento.xraylab;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Bounded authenticated format for completed measured intervals only. */
final class TestHistoryCodec {
    private TestHistoryCodec(){}
    static final int LIMIT=30;
    private static final int HEADER=5, IV=12, TAG=16, RECORD=24;
    static final int MAX_BYTES=HEADER+IV+TAG+1+LIMIT*RECORD;
    private static final byte[] MAGIC={(byte)'V',(byte)'T',(byte)'H',(byte)'1',1};
    static final class Entry {
        final long elapsedMs,up,down;
        Entry(long elapsedMs,long up,long down)throws IOException {
            if(elapsedMs<100||up<0||down<0)throw new IOException("Invalid measured interval");
            this.elapsedMs=elapsedMs;this.up=up;this.down=down;
        }
        static Entry from(TestTraffic.Interval i)throws IOException{return new Entry(i.elapsedMs,i.up,i.down);}
    }
    static byte[] encode(List<Entry> entries,SecretKey key)throws Exception {
        if(entries==null||entries.size()>LIMIT)throw new IOException("History exceeds limit");
        ByteBuffer plain=ByteBuffer.allocate(1+entries.size()*RECORD).order(ByteOrder.BIG_ENDIAN);
        plain.put((byte)entries.size());
        for(Entry entry:entries){if(entry==null)throw new IOException("Invalid history entry");plain.putLong(entry.elapsedMs).putLong(entry.up).putLong(entry.down);}
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key);cipher.updateAAD(MAGIC);
        byte[] iv=cipher.getIV();if(iv==null||iv.length!=IV)throw new IOException("Invalid GCM IV");
        byte[] data=cipher.doFinal(plain.array());
        return ByteBuffer.allocate(HEADER+IV+data.length).put(MAGIC).put(iv).put(data).array();
    }
    static List<Entry> decode(byte[] encoded,SecretKey key)throws Exception {
        if(encoded==null||encoded.length<HEADER+IV+TAG+1||encoded.length>MAX_BYTES)throw new IOException("Invalid history size");
        ByteBuffer raw=ByteBuffer.wrap(encoded);
        for(byte b:MAGIC)if(raw.get()!=b)throw new IOException("Invalid history version");
        byte[] iv=new byte[IV],ciphertext=new byte[raw.remaining()-IV];raw.get(iv);raw.get(ciphertext);
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv));cipher.updateAAD(MAGIC);
        byte[] decrypted=cipher.doFinal(ciphertext);ByteBuffer plain=ByteBuffer.wrap(decrypted).order(ByteOrder.BIG_ENDIAN);
        if(plain.remaining()<1)throw new IOException("Invalid history data");
        int count=plain.get()&255;if(count>LIMIT||plain.remaining()!=count*RECORD)throw new IOException("Invalid history records");
        ArrayList<Entry> entries=new ArrayList<>(count);
        for(int i=0;i<count;i++)entries.add(new Entry(plain.getLong(),plain.getLong(),plain.getLong()));
        return entries;
    }
}
