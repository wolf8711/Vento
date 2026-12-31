package org.vento.xraylab;

/** Subscription timestamps are provider supplied Unix seconds. Unknown or invalid
 * values must not produce an expiry warning. This policy has no network access. */
final class TestExpiry {
    private static final long MAX_SECONDS=253402300799L, DAY=86400000L, HOUR=3600000L, MIN=60000L;
    static final int[] LEADS={1,3,5,7,14};
    private TestExpiry(){}
    static int lead(int days){for(int value:LEADS)if(value==days)return value;return 3;}
    static int choice(int days){for(int i=0;i<LEADS.length;i++)if(LEADS[i]==days)return i;return 1;}
    // Negative means unknown, zero means expired.
    static long remaining(long expiresSeconds,long nowMs){
        if(nowMs<=0||expiresSeconds<=0||expiresSeconds>MAX_SECONDS)return -1;
        return Math.max(0,expiresSeconds*1000L-nowMs);
    }
    static String label(long seconds,long nowMs){
        long ms=remaining(seconds,nowMs);
        if(ms<0)return "";
        if(ms==0)return "Срок истёк";
        long minutes=(ms-1)/MIN+1;
        if(minutes<60)return "Осталось "+minutes+" мин";
        long hours=(ms-1)/HOUR+1;
        if(hours<24)return "Осталось "+hours+" ч";
        return "Осталось "+(hours/24)+" д"+(hours%24==0?"":" "+(hours%24)+" ч");
    }
    static final class Counts {
        final int expired,soon;
        Counts(int expired,int soon){this.expired=expired;this.soon=soon;}
        boolean empty(){return expired==0&&soon==0;}
    }
    static Counts count(java.util.List<TestSubscriptions.Group> groups,long nowMs,int days){
        int expired=0,soon=0;
        long threshold=lead(days)*DAY;
        for(TestSubscriptions.Group group:groups){
            long ms=remaining(group.provider.expire,nowMs);
            if(ms==0)expired++;
            else if(ms>0&&ms<=threshold)soon++;
        }
        return new Counts(expired,soon);
    }
}
