package org.vento.xraylab;

import android.content.Intent;
import android.net.VpnService;
import android.os.Binder;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;

public final class LabVpn extends VpnService {
    public final class Local extends Binder { public LabVpn service() { return LabVpn.this; } }
    private ParcelFileDescriptor tun;
    @Override public IBinder onBind(Intent intent) {
        if ("org.vento.xraylab.BIND".equals(intent.getAction())) return new Local();
        return super.onBind(intent);
    }
    public synchronized int openTun() throws Exception { return openTun(false); }
    public synchronized int openTun(boolean dualStack) throws Exception {
        if (tun != null) throw new IllegalStateException("TUN already established");
        Builder builder = new Builder().setSession("Vento Xray experiment")
            .addAddress("10.78.0.2", 30).addRoute("198.18.0.1", 32)
            .addAllowedApplication(getPackageName()).setMtu(1500).setBlocking(false);
        if(dualStack) builder.addAddress("fd78::2",64).addRoute("2001:db8:78::1",128)
            .addRoute("198.18.0.53",32).addDnsServer("198.18.0.53");
        tun = builder.establish();
        if (tun == null) throw new IllegalStateException("VPN permission missing");
        return tun.getFd();
    }
    public synchronized void closeTun() {
        if (tun != null) {
            try { tun.close(); } catch (Exception ignored) {}
            tun = null;
        }
    }
    @Override public void onDestroy() { closeTun(); super.onDestroy(); }
}
