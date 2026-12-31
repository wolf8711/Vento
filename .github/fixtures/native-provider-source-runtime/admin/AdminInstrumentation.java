package com.vento.fixture.admin;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Bundle;
import java.util.Collections;
import java.util.Set;
import java.net.Socket;
import java.net.InetSocketAddress;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;

// Test-only, on a fresh isolated CI emulator. This APK must never be shipped.
public final class AdminInstrumentation extends Instrumentation {
    private static final String VPN = "com.vento.vpn";
    private Bundle args;
    @Override public void onCreate(Bundle b) { super.onCreate(b); args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            Context c=getTargetContext();
            DevicePolicyManager d=c.getSystemService(DevicePolicyManager.class);
            ComponentName admin=new ComponentName(c,FixtureAdmin.class);
            if (!d.isDeviceOwnerApp(c.getPackageName())) throw new IllegalStateException("not fixture owner");
            String mode=args.getString("mode");
            if ("ON".equals(mode)) {
                if (d.getAlwaysOnVpnPackage(admin)!=null) throw new IllegalStateException("existing owner VPN");
                d.setAlwaysOnVpnPackage(admin, VPN, true, Collections.emptySet());
            } else if ("SPLIT".equals(mode)) {
                if (d.getAlwaysOnVpnPackage(admin)!=null) throw new IllegalStateException("existing owner VPN");
                d.setAlwaysOnVpnPackage(admin, VPN, false, Collections.emptySet());
            } else if ("PROBE".equals(mode)) {
                if (!VPN.equals(d.getAlwaysOnVpnPackage(admin)) || d.isAlwaysOnVpnLockdownEnabled(admin)) throw new IllegalStateException("not split fixture policy");
                String nonce=args.getString("nonce");
                if(nonce==null||!nonce.matches("[a-f0-9]{32}"))throw new IllegalArgumentException("bad nonce");
                try(Socket sock=new Socket()){
                    sock.connect(new InetSocketAddress("10.0.2.2",38097),4000);sock.setSoTimeout(4000);
                    sock.getOutputStream().write(("VENTO-SPLIT:"+nonce).getBytes(StandardCharsets.US_ASCII));
                    byte[] data=new byte[39];new DataInputStream(sock.getInputStream()).readFully(data);
                    String body=new String(data,StandardCharsets.US_ASCII);
                    if(!body.equals("PROXY::"+nonce)&&!body.equals("DIRECT:"+nonce))throw new IllegalStateException("bad response");
                    result.putString("split",body.substring(0,6));
                    result.putString("uid",Integer.toString(android.os.Process.myUid()));
                }
            } else if ("OFF".equals(mode)) {
                String current=d.getAlwaysOnVpnPackage(admin);
                if (current!=null && !VPN.equals(current)) throw new IllegalStateException("foreign VPN");
                d.setAlwaysOnVpnPackage(admin,null,false,Collections.emptySet());
            } else if (!"READ".equals(mode)) throw new IllegalArgumentException("bad mode");
            String pkg=d.getAlwaysOnVpnPackage(admin);
            boolean locked=d.isAlwaysOnVpnLockdownEnabled(admin);
            Set<String> exempt=d.getAlwaysOnVpnLockdownWhitelist(admin);
            if ("ON".equals(mode) && (!VPN.equals(pkg)||!locked||exempt==null||!exempt.isEmpty()))
                throw new IllegalStateException("policy readback failed");
            if (("SPLIT".equals(mode)||"PROBE".equals(mode)) && (!VPN.equals(pkg)||locked))
                throw new IllegalStateException("split policy readback failed");
            if ("OFF".equals(mode) && (pkg!=null||locked))
                throw new IllegalStateException("policy clear failed");
            result.putString("owner", "true");
            result.putString("vpn",pkg==null?"NONE":pkg);
            result.putString("lockdown",Boolean.toString(locked));
            result.putString("allowlist",exempt==null?"NONE":Integer.toString(exempt.size()));
            finish(Activity.RESULT_OK,result);
        } catch(Throwable t) {
            result.putString("error",t.toString());
            finish(Activity.RESULT_CANCELED,result);
        }
    }
}
