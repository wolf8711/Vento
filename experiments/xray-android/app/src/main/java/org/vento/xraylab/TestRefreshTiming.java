package org.vento.xraylab;

/** Conservative periodic eligibility. All interval values are hours or milliseconds
 * as named. A backwards wall clock cannot trigger a duplicate network attempt. */
final class TestRefreshTiming {
    private static final long HOUR=3600000L;
    static final long DEFAULT_MS=6*HOUR;
    static final long[] SOURCE_MINIMUMS={0,HOUR/2,HOUR,2*HOUR,6*HOUR,12*HOUR,24*HOUR};
    static final long MAX_PROVIDER_HOURS=24L*365;
    private TestRefreshTiming(){}
    static long chosenInterval(long configuredMs){
        if(configuredMs==HOUR/2||configuredMs==HOUR||configuredMs==2*HOUR
                ||configuredMs==6*HOUR||configuredMs==12*HOUR||configuredMs==24*HOUR)
            return configuredMs;
        return DEFAULT_MS;
    }
    static long sourceMinimum(long requested){
        for(long value:SOURCE_MINIMUMS)if(value==requested)return value;
        return 0;
    }
    static int sourceChoice(long requested){
        for(int i=0;i<SOURCE_MINIMUMS.length;i++)if(SOURCE_MINIMUMS[i]==requested)return i;
        return 0;
    }
    // Per-source settings can lengthen the shared schedule, but never make it
    // faster than the user-selected framework cadence or provider minimum.
    static long effectiveConfigured(long globalMs,long sourceMs){
        return Math.max(chosenInterval(globalMs),sourceMinimum(sourceMs));
    }
    static long interval(long configuredMs,long providerHours){
        long chosen=chosenInterval(configuredMs);
        if(providerHours<=0||providerHours>MAX_PROVIDER_HOURS)return chosen;
        return Math.max(chosen,providerHours*HOUR);
    }
    static boolean due(long nowWall,long lastAttemptWall,long lastReceivedWall,long configuredMs,long providerHours){
        if(nowWall<=0||lastAttemptWall<0||lastReceivedWall<0)return false;
        long last=Math.max(lastAttemptWall,lastReceivedWall);
        if(last>nowWall)return false;
        return last==0||nowWall-last>=interval(configuredMs,providerHours);
    }
}
