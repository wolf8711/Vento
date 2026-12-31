package org.vento.xraylab;

import java.util.concurrent.CopyOnWriteArrayList;

/** In-process only. No externally forgeable catalog broadcast. */
final class TestRefreshEvents {
    private static final CopyOnWriteArrayList<Runnable> listeners=new CopyOnWriteArrayList<>();
    private TestRefreshEvents(){}
    static void add(Runnable callback){listeners.addIfAbsent(callback);}
    static void remove(Runnable callback){listeners.remove(callback);}
    static void changed(){for(Runnable callback:listeners)try{callback.run();}catch(RuntimeException ignored){}}
}
