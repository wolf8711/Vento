package org.vento.xraylab;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;

/** Exclusive ownership of native state, including between private app processes. */
final class TestNativeLease implements AutoCloseable {
    private static TestNativeLease held;
    private final RandomAccessFile handle;
    private final FileLock lock;
    private boolean closed;

    private TestNativeLease(RandomAccessFile handle, FileLock lock) {
        this.handle=handle; this.lock=lock;
    }

    // Directory is the application's getNoBackupFilesDir(). Never unlink or
    // replace this file: different inodes would create different locks.
    static synchronized TestNativeLease tryAcquire(File privateDirectory) throws IOException {
        if (held!=null) return null;
        RandomAccessFile handle=new RandomAccessFile(new File(privateDirectory,"xray-native-owner.lock"),"rw");
        boolean acquired=false;
        try {
            FileLock lock;
            try { lock=handle.getChannel().tryLock(); }
            catch(OverlappingFileLockException e) { return null; }
            if(lock==null)return null;
            held=new TestNativeLease(handle,lock);
            acquired=true;
            return held;
        } finally { if(!acquired)handle.close(); }
    }

    static synchronized boolean heldInProcess(){return held!=null;}

    // Only the exact owner may release. A cleanup error quarantines the
    // process-local reservation until process death, instead of allowing an
    // unverified second owner. A stale/repeated close cannot release a successor.
    @Override public void close() throws IOException {
        synchronized(TestNativeLease.class) {
            if(closed)return;
            if(held!=this)throw new IOException("Native owner mismatch");
            lock.release();
            handle.close();
            closed=true;
            held=null;
        }
    }
}
