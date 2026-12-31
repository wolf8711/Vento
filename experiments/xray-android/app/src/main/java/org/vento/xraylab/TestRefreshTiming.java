package org.vento.xraylab;

/** Conservative periodic eligibility. All interval values are hours or milliseconds
 * as named. A backwards wall clock cannot trigger a duplicate network attempt. */
final class TestRefreshTiming {
    private static final long HOUR=3600000L;
    static final long DEFAULT_MS=6*HOUR;
    static final long MAX_PROVIDER_HOURS=24L*365;
    private TestRefreshTiming(){}
    static long chosenInterval(long configuredMs){
        if(configuredMs==HOUR/2||configuredMs==HOUR||configuredMs==2*HOUR
                ||configuredMs==6*HOUR||configuredMs==12*HOUR||configuredMs==24*HOUR)
            return configuredMs;
        return DEFAULT_MS;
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
