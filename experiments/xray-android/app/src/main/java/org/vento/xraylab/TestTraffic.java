package org.vento.xraylab;

import java.util.Locale;
import java.util.ArrayList;
import java.util.List;

// Process-local measured Xray TUN payload and opt-in observed intervals. No persistence or network requests.
final class TestTraffic {
    private TestTraffic(){}
    static final class Sample {
        final long session,revision,elapsed,up,down;
        Sample(long session,long revision,long elapsed,long up,long down){
            this.session=session;this.revision=revision;this.elapsed=elapsed;this.up=up;this.down=down;
        }
    }
    static Sample parse(String value,long session,long revision,long elapsed){
        if(value==null||session<=0||revision<0||elapsed<session||value.length()>39
            ||!value.matches("(0|[1-9][0-9]{0,18}):(0|[1-9][0-9]{0,18})"))return null;
        int split=value.indexOf(':');
        try{return new Sample(session,revision,elapsed,Long.parseLong(value.substring(0,split)),Long.parseLong(value.substring(split+1)));}
        catch(NumberFormatException e){return null;}
    }
    static final class Rate {
        final double up,down;
        Rate(double up,double down){this.up=up;this.down=down;}
    }
    static Rate between(Sample before,Sample after){
        if(before==null||after==null||before.session!=after.session||before.revision!=after.revision
            ||before.elapsed>=after.elapsed||before.up>after.up||before.down>after.down
            ||before.up<0||before.down<0)return null;
        long dt=after.elapsed-before.elapsed;
        if(dt<100||dt>5000)return null;
        return new Rate((after.up-before.up)*1000.0/dt,(after.down-before.down)*1000.0/dt);
    }
    // A completed interval contains only measured deltas, no session/revision,
    // absolute clock, server, endpoint, or subscription metadata. An interruption
    // ends the observed interval at its last valid sample, never across a gap.
    static final class Interval {
        final long elapsedMs,up,down;
        Interval(Sample first,Sample last){
            elapsedMs=last.elapsed-first.elapsed;up=last.up-first.up;down=last.down-first.down;
        }
    }
    static final class History {
        private static final int LIMIT=30;
        private final ArrayList<Interval> intervals=new ArrayList<>();
        private Sample first,last;
        synchronized boolean start(Sample sample){
            if(first!=null||sample==null||sample.session<=0||sample.revision<0
                ||sample.elapsed<sample.session||sample.up<0||sample.down<0)return false;
            first=last=sample;return true;
        }
        synchronized boolean recording(){return first!=null;}
        synchronized boolean observe(Sample sample){
            if(first==null)return false;
            if(sample==null||sample.session!=last.session||sample.revision!=last.revision
                ||sample.elapsed<last.elapsed||sample.up<last.up||sample.down<last.down
                ||sample.elapsed-last.elapsed>5000){
                finish();return false;
            }
            // Too-close reads are not measurement intervals. Keep the prior
            // baseline until there is a genuine monotonic interval.
            if(sample.elapsed-last.elapsed>=100)last=sample;
            return true;
        }
        synchronized void finish(){
            if(first!=null&&last!=null&&last.elapsed-first.elapsed>=100){
                if(intervals.size()==LIMIT)intervals.remove(0);
                intervals.add(new Interval(first,last));
            }
            first=last=null;
        }
        synchronized void clear(){first=last=null;intervals.clear();}
        synchronized List<Interval> snapshot(){return new ArrayList<>(intervals);}
        synchronized Interval observed(){
            return first!=null&&last.elapsed-first.elapsed>=100?new Interval(first,last):null;
        }
    }
    static String intervalLabel(Interval interval){
        return String.format(Locale.ROOT,"%.1f с · ↑ %s · ↓ %s",interval.elapsedMs/1000.0,bytes(interval.up),bytes(interval.down));
    }
    static String bytes(double value){
        if(!Double.isFinite(value)||value<0)return "—";
        String[] units={"Б","КиБ","МиБ","ГиБ","ТиБ","ПиБ","ЭиБ"};
        int n=0;while(value>=1024&&n<units.length-1){value/=1024;n++;}
        return n==0?String.format(Locale.ROOT,"%.0f %s",value,units[n]):String.format(Locale.ROOT,"%.1f %s",value,units[n]);
    }
    static String display(Sample sample,Rate rate){
        if(sample==null)return "Статистика недоступна";
        return "Передано: "+bytes(sample.up)+"\nПолучено: "+bytes(sample.down)
            +"\n\nОтправка: "+(rate==null?"—":bytes(rate.up)+"/с")
            +"\nЗагрузка: "+(rate==null?"—":bytes(rate.down)+"/с");
    }
}
