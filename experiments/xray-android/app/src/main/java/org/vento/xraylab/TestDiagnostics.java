package org.vento.xraylab;

import android.os.SystemClock;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

/** In-memory, bounded diagnostics. Only fixed labels and numeric metrics are written. */
final class TestDiagnostics {
    static final String VERSION=BuildConfig.VERSION_NAME.replaceFirst("-test$","");
    private static final ArrayDeque<String> lines=new ArrayDeque<>();
    private static final SimpleDateFormat time=new SimpleDateFormat("HH:mm:ss.SSS",Locale.ROOT);
    static long now(){return SystemClock.elapsedRealtime();}
    static synchronized void event(String event){
        while(lines.size()>=250)lines.removeFirst();
        lines.addLast(time.format(new Date())+"  "+event);
    }
    static void elapsed(String event,long started){event(event+" ms="+Math.max(0,now()-started));}
    static synchronized String snapshot(){
        StringBuilder text=new StringBuilder("Vento Xray TEST "+VERSION+" • build "+BuildConfig.VERSION_CODE+" • Android "+android.os.Build.VERSION.SDK_INT+"\n");
        for(String line:lines)text.append(line).append('\n');
        return text.toString();
    }
    static synchronized void clear(){lines.clear();event("LOG_CLEARED");}
}
