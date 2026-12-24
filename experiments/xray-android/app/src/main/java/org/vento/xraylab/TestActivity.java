package org.vento.xraylab;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.util.concurrent.*;
import java.io.*;
import java.net.*;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;

public final class TestActivity extends Activity {
    private static final int VPN_PERMISSION=45;
    static final int INPUT_ID=0x70000001, IMPORT_ID=0x70000002, CONNECT_ID=0x70000003, PROFILES_ID=0x70000004;
    private static final int BG=0xff0d1421, FG=0xffe6edf7, MUTED=0xffa6b4cb, ACCENT=0xff70deca;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private TestProfiles.Result imported=new TestProfiles.Result();
    private TextView status, info;
    private EditText input;
    private Spinner profiles;
    private Button load, connect;
    private String pending;
    private boolean importing;
    private final BroadcastReceiver receiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){refreshState();}
    };
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(true);scroll.setBackgroundColor(BG);
        LinearLayout page=new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);page.setPadding(dp(20),dp(26),dp(20),dp(24));
        scroll.addView(page);
        TextView header=label("VENTO  XRAY",30,ACCENT);header.setTypeface(Typeface.DEFAULT,Typeface.BOLD);page.addView(header);
        page.addView(label("TEST  ·  отдельная экспериментальная версия",13,MUTED));
        status=label("Отключено",19,FG);space(page,18);page.addView(status);
        page.addView(label("Перед тестом отключите основной Vento. Это приложение его не заменяет. При отключении VPN обычный интернет восстанавливается.",13,MUTED));
        space(page,18);
        input=new EditText(this);input.setId(INPUT_ID);input.setSaveEnabled(false);
        input.setTextColor(FG);input.setHintTextColor(MUTED);input.setHint("VLESS, VMess, Trojan, SS, Hysteria2, JSON / HTTPS");
        input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setMinLines(3);input.setMaxLines(5);input.setGravity(Gravity.TOP|Gravity.START);
        page.addView(input,new LinearLayout.LayoutParams(-1,-2));
        load=button("Импортировать");load.setId(IMPORT_ID);page.addView(load);
        info=label("Вставьте ссылку или список. Подписка может занять отдельное место у провайдера.",13,MUTED);page.addView(info);
        space(page,12);
        profiles=new Spinner(this,Spinner.MODE_DROPDOWN);profiles.setId(PROFILES_ID);profiles.setSaveEnabled(false);
        page.addView(profiles,new LinearLayout.LayoutParams(-1,dp(54)));
        connect=button("Подключить");connect.setId(CONNECT_ID);page.addView(connect);
        space(page,12);
        page.addView(label("Поддержка теста: VLESS TCP / REALITY / XHTTP / WS / gRPC / TLS, VMess, Trojan, Shadowsocks, Hysteria2. DNS: Cloudflare через VPN. Не проверяет автоматически доступность интернета или работу LTE.",13,MUTED));
        space(page,16);
        TextView license=label("Исходники и лицензии",14,ACCENT);
        license.setOnClickListener(v->showLicenses());page.addView(license);
        setContentView(scroll);
        load.setOnClickListener(v->loadProfiles());
        connect.setOnClickListener(v->toggle());
        refreshState();
    }
    private int dp(int value){return (int)(getResources().getDisplayMetrics().density*value+0.5f);}
    private TextView label(String value,int size,int color){
        TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setTextColor(color);t.setPadding(0,dp(3),0,dp(5));return t;
    }
    private Button button(String name){
        Button b=new Button(this);b.setText(name);b.setAllCaps(false);b.setTextSize(15);return b;
    }
    private void space(LinearLayout layout,int height){View v=new View(this);layout.addView(v,new LinearLayout.LayoutParams(-1,dp(height)));}
    @Override protected void onStart(){super.onStart();registerReceiver(receiver,new IntentFilter(TestVpnService.STATUS));refreshState();}
    @Override protected void onStop(){unregisterReceiver(receiver);super.onStop();}
    @Override protected void onDestroy(){worker.shutdownNow();super.onDestroy();}
    private void refreshState(){
        status.setText(TestVpnService.status);
        boolean running=TestVpnService.active, busy=TestVpnService.busy;
        connect.setText(running||busy?"Отключить":"Подключить");
        connect.setEnabled(running||busy||(!importing&&!imported.profiles.isEmpty()));
        load.setEnabled(!running&&!busy&&!importing);
        input.setEnabled(!running&&!busy&&!importing);
        profiles.setEnabled(!running&&!busy&&!importing);
    }
    private void toggle(){
        if(TestVpnService.active||TestVpnService.busy){
            startService(new Intent(this,TestVpnService.class).setAction(TestVpnService.STOP));return;
        }
        int index=profiles.getSelectedItemPosition();
        if(index<0||index>=imported.profiles.size())return;
        pending=imported.profiles.get(index).outbound.toString();
        Intent permission=VpnService.prepare(this);
        if(permission!=null)startActivityForResult(permission,VPN_PERMISSION);
        else startVpn();
    }
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode==VPN_PERMISSION){if(resultCode==RESULT_OK)startVpn();else{pending=null;status.setText("Разрешение VPN не предоставлено");}}
    }
    private void startVpn(){
        if(pending==null)return;
        startForegroundService(new Intent(this,TestVpnService.class).setAction(TestVpnService.START).putExtra(TestVpnService.EXTRA_OUTBOUND,pending));
        pending=null;
    }
    private void loadProfiles(){
        String body=input.getText().toString().trim();
        if(body.isEmpty()){info.setText("Вставьте ссылку или конфигурацию.");return;}
        importing=true;info.setText("Импорт…");refreshState();
        worker.execute(()->{
            try {
                String text=body;
                if(body.startsWith("https://")&&!body.contains("\n"))text=fetch(body);
                TestProfiles.Result parsed=TestProfiles.parse(text);
                runOnUiThread(()->{
                    if(isDestroyed())return;
                    importing=false;
                    if(parsed.profiles.isEmpty()){
                        info.setText("Поддерживаемых серверов нет. Список не изменён.");
                    } else {
                        imported=parsed;
                        ArrayAdapter<TestProfiles.Profile> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,parsed.profiles);
                        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
                        profiles.setAdapter(adapter);
                        input.setText("");
                        info.setText("Серверов: "+parsed.profiles.size()+" · пропущено: "+parsed.skipped);
                    }
                    refreshState();
                });
            } catch(Throwable e){
                runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Ошибка импорта. Попробуйте вставить отдельную ссылку.");refreshState();});
            }
        });
    }
    private static String fetch(String address) throws Exception {
        URL original=new URL(address),current=original;
        if(!"https".equals(original.getProtocol()) || original.getUserInfo()!=null)throw new IOException();
        for(int count=0;count<=3;count++){
            HttpsURLConnection conn=(HttpsURLConnection)current.openConnection(Proxy.NO_PROXY);
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(12000);conn.setReadTimeout(12000);
            conn.setRequestProperty("User-Agent","Vento-Xray-Test/0.2");conn.setRequestProperty("Accept","application/json, text/plain, */*");
            try {
                int code=conn.getResponseCode();
                if(code>=300&&code<400){
                    String location=conn.getHeaderField("Location");if(location==null)throw new IOException();
                    URL next=new URL(current,location);
                    if(!"https".equals(next.getProtocol())||!original.getHost().equalsIgnoreCase(next.getHost())||next.getUserInfo()!=null||next.getPort()!=original.getPort())throw new IOException();
                    current=next;continue;
                }
                if(code!=200)throw new IOException();
                try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[8192];int n;
                    while((n=in.read(buffer))!=-1){if(out.size()+n>2_000_000)throw new IOException();out.write(buffer,0,n);}
                    return out.toString("UTF-8");
                }
            } finally {conn.disconnect();}
        }
        throw new IOException();
    }
    private void showLicenses(){
        String text="GPL-3.0 Vento test source. libXray MIT, Xray / REALITY MPL-2.0, juju/ratelimit LGPL-3.0 с исключением.\n\n"
            +"Исходники: https://github.com/wolf8711/Vento/tree/experiment/xray-android\n"
            +"Xray: https://github.com/XTLS/Xray-core/tree/cb0b20ee851d\n"
            +"libXray: https://github.com/XTLS/libXray/tree/6088b4e52f1e65f3e708c4db1ab9998d23fe2d2e\n"
            +"Лицензии: https://github.com/wolf8711/Vento/blob/experiment/xray-android/docs/XRAY_ANDROID_FEASIBILITY_AUDIT.md";
        new AlertDialog.Builder(this).setTitle("О версии").setMessage(text).setPositiveButton("Закрыть",null).show();
    }
}
