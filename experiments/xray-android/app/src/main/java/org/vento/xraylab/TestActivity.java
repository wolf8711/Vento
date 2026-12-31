package org.vento.xraylab;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.util.concurrent.*;
import java.util.ArrayList;
import java.io.*;
import java.net.*;
import javax.net.ssl.HttpsURLConnection;
import java.nio.charset.StandardCharsets;

public final class TestActivity extends Activity {
    private static final int VPN_PERMISSION=45, OPEN_FILE=46, EXPORT_LOG=47;
    static final int INPUT_ID=0x70000001, IMPORT_ID=0x70000002, CONNECT_ID=0x70000003, PROFILES_ID=0x70000004, GROUPS_ID=0x70000005, LOG_ID=0x70000006, UPDATE_ID=0x70000007, DELETE_ID=0x70000008, COMPARE_ID=0x70000009, PROVIDER_INFO_ID=0x7000000a, PING_ID=0x7000000b, PING_INFO_ID=0x7000000c, AUTO_ID=0x7000000d, ADD_ID=0x7000000e, SEARCH_ID=0x7000000f, SEARCH_TOGGLE_ID=0x70000010, SESSION_ID=0x70000011, PROBE_ID=0x70000012, PROBE_STATUS_ID=0x70000013, VERSION_ID=0x70000014, PROBE_HEAD_ID=0x70000015, LAN_ID=0x70000016, NETWORK_SETTINGS_ID=0x70000017, FRAGMENT_ID=0x70000018, SORT_ID=0x70000019, PING_MODE_ID=0x7000001a;
    private static final int BG=0xff0d1421, FG=0xffe6edf7, MUTED=0xffa6b4cb, ACCENT=0xff70deca;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final ExecutorService manualChecks=Executors.newFixedThreadPool(2);
    private final ExecutorService logWriter=Executors.newSingleThreadExecutor();
    private final ExecutorService lanWorker=Executors.newSingleThreadExecutor();
    private final java.util.concurrent.atomic.AtomicBoolean lanStartWanted=new java.util.concurrent.atomic.AtomicBoolean();
    private boolean lanStarting;
    private Button lanButton;
    private AlertDialog lanInfoDialog,lanSetupDialog;
    private String pendingLogExport;
    private TestManualProbe.Check manualCheck;
    private long manualResultSession;
    private Network manualResultNetwork;
    TestManualProbe.Task manualTaskForTest;
    private TestProfiles.Result imported=new TestProfiles.Result();
    private ArrayList<TestSubscriptions.Group> groups=new ArrayList<>();
    private long catalogRevision=-1; // only the UI thread publishes a snapshot revision
    private TextView status, info, probeStatus, providerInfo, sessionInfo,protectionInfo;
    private EditText input,groupName;
    private ListView profiles;
    private Spinner groupPicker;
    private Button add;
    private LinearLayout importPanel;
    private AlertDialog importDialog;
    private android.net.Uri importFile;
    private Button chooseFile, clearFile;
    private TextView fileInfo;
    private TextView serverTitle;
    private EditText serverSearch;
    private Button searchToggle,sortButton;
    private AlertDialog sortDialog;
    AlertDialog sortDialogForFixture(){return sortDialog;}
    private boolean resettingSearch;
    private int selectedProfile=-1,currentGroup=-1;
    private boolean bindingGroups;
    private final java.util.WeakHashMap<TestProfiles.Result,RowState> rowStates=new java.util.WeakHashMap<>();
    private static final class RowState {
        final int selected,first,top;
        RowState(int selected,int first,int top){this.selected=selected;this.first=first;this.top=top;}
    }
    private CheckBox compareFormats;
    private Button load, connect, updateGroup, deleteGroup, probe,probeHead,ping,auto;
    private TextView pingInfo;
    private TestPing.Check pingCheck;
    private boolean pingCancelled;
    private TestHttpsBatch.Check httpsCheck;
    private TestHttpsProbe.Method httpsMethod; // null = TCP, kept separate from AUTO ranking
    private static final String PING_PREFERENCES="ping-settings",PING_METHOD="method";
    private TestHttpsProbe.Method loadPingMethod(){
        try{
            String saved=getSharedPreferences(PING_PREFERENCES,MODE_PRIVATE).getString(PING_METHOD,"TCP");
            if("GET".equals(saved))return TestHttpsProbe.Method.GET;
            if("HEAD".equals(saved))return TestHttpsProbe.Method.HEAD;
        }catch(ClassCastException ignored){} // legacy/corrupt preference falls back to TCP
        return null;
    }
    private void savePingMethod(){
        getSharedPreferences(PING_PREFERENCES,MODE_PRIVATE).edit()
            .putString(PING_METHOD,httpsMethod==null?"TCP":httpsMethod.name()).apply();
    }
    private Button pingMode;
    private AlertDialog pingModeDialog;
    String httpsFixtureCertForTest; // same-package disposable instrumentation only; no intent or subscription input
    AlertDialog pingModeDialogForFixture(){return pingModeDialog;}
    private boolean pingBusy(){return pingCheck!=null||httpsCheck!=null;}
    private String pingMethodName(){return httpsMethod==null?"TCP":"HTTPS "+httpsMethod.name();}
    private TestHttpsBatch.Batch cachedHttps(){return TestHttpsBatch.cached(currentSnapshot(),httpsMethod);}
    private void cancelPing(){pingCancelled=true;if(pingCheck!=null)pingCheck.cancel();if(httpsCheck!=null)httpsCheck.cancel();}

    // Only the exact immutable group snapshot can restore fresh TCP measurements.
    private String currentSnapshot(){
        return currentGroup>=0&&currentGroup<groups.size()&&groups.get(currentGroup).result==imported
            ?groups.get(currentGroup).snapshotId:null;
    }
    private TestPing.Batch cachedPing(){return TestPing.cached(currentSnapshot());}
    private Network displayNetwork;
    private ServerAdapter serverAdapter;
    private ConnectivityManager.NetworkCallback networkCallback;
    private final Handler mainHandler=new Handler(Looper.getMainLooper());
    private final Runnable sessionTick=()->{showSession();showProtectionState();};
    private final Runnable expirePing=()->{if(!isDestroyed()){showPingSummary();refreshCatalogOrder();}};
    private boolean initializing=true,storageError,visible;
    private boolean tileResumed;
    private XrayQuickTile.Command tileCommand;
    private String pending,pendingLabel;
    private TestAuto.Request pendingAuto;
    private TestProfiles.Result autoScope;
    private String autoSessionToken;
    private final java.util.WeakHashMap<TestProfiles.Result,AutoHistory> autoHistory=new java.util.WeakHashMap<>();
    private static final class AutoHistory {
        final Network physical;final java.util.Set<Integer> tried=new java.util.LinkedHashSet<>();
        AutoHistory(Network physical){this.physical=physical;}
    }
    // Package-private instrumentation hook, never supplied by a subscription.
    TestAuto.Probe autoProbeForTest;
    private boolean importing;
    private final BroadcastReceiver receiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){refreshState();}
    };
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        httpsMethod=loadPingMethod();
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        LinearLayout page=new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);page.setPadding(dp(12),dp(10),dp(12),dp(8));page.setBackgroundColor(BG);
        LinearLayout top=new LinearLayout(this);top.setGravity(Gravity.CENTER_VERTICAL);
        TextView header=label("VENTO",23,ACCENT);header.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        top.addView(header,new LinearLayout.LayoutParams(0,-2,1));
        TextView version=label("XRAY · TEST "+TestDiagnostics.VERSION,11,MUTED);version.setId(VERSION_ID);top.addView(version);
        add=button("+");add.setTextSize(23);add.setId(ADD_ID);add.setContentDescription("Добавить подписку");
        top.addView(add,new LinearLayout.LayoutParams(dp(48),dp(48)));
        lanButton=button("LAN");lanButton.setId(LAN_ID);lanButton.setContentDescription("Раздача VPN по Wi-Fi");
        lanButton.setOnClickListener(v->showLanSharing());
        top.addView(lanButton,new LinearLayout.LayoutParams(dp(54),dp(48)));
        Button settings=button("⚙");settings.setTextSize(20);settings.setId(NETWORK_SETTINGS_ID);
        settings.setContentDescription("Настройки соединения");settings.setOnClickListener(v->showNetworkSettings());
        top.addView(settings,new LinearLayout.LayoutParams(dp(42),dp(48)));
        Button logs=button("⋯");logs.setTextSize(22);logs.setId(LOG_ID);logs.setContentDescription("Журнал диагностики");logs.setOnClickListener(v->showLogs());
        top.addView(logs,new LinearLayout.LayoutParams(dp(48),dp(48)));page.addView(top);
        status=label("Отключено",16,FG);status.setMaxLines(3);page.addView(status);
        sessionInfo=label("",13,FG);sessionInfo.setId(SESSION_ID);sessionInfo.setMaxLines(3);sessionInfo.setVisibility(View.GONE);page.addView(sessionInfo);
        LinearLayout action=new LinearLayout(this);
        connect=button("Подключить");connect.setId(CONNECT_ID);
        connect.setBackgroundTintList(new android.content.res.ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},new int[]{0xff334452,ACCENT}));
        connect.setTextColor(BG);
        auto=button("AUTO");auto.setId(AUTO_ID);auto.setContentDescription("AUTO по выбранной подписке");auto.setOnClickListener(v->chooseAuto());
        action.addView(connect,new LinearLayout.LayoutParams(0,dp(54),1));action.addView(auto,new LinearLayout.LayoutParams(0,dp(54),1));page.addView(action);
        LinearLayout connectionTools=new LinearLayout(this);
        probe=button("GET");probe.setId(PROBE_ID);probe.setContentDescription("HTTPS GET через VPN");probe.setOnClickListener(v->probeInternet("GET"));
        connectionTools.addView(probe,new LinearLayout.LayoutParams(dp(66),dp(44)));
        probeHead=button("HEAD");probeHead.setId(PROBE_HEAD_ID);probeHead.setContentDescription("HTTPS HEAD через VPN");probeHead.setOnClickListener(v->probeInternet("HEAD"));
        connectionTools.addView(probeHead,new LinearLayout.LayoutParams(dp(66),dp(44)));
        probeStatus=label("",12,MUTED);probeStatus.setId(PROBE_STATUS_ID);connectionTools.addView(probeStatus,new LinearLayout.LayoutParams(0,-2,1));
        page.addView(connectionTools);
        probe.setVisibility(View.GONE);probeHead.setVisibility(View.GONE);probeStatus.setVisibility(View.GONE);
        info=label("Загрузка подписок…",12,MUTED);info.setMaxLines(2);info.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Подписки").setMessage(info.getText()).setPositiveButton("Закрыть",null).show());page.addView(info);
        page.addView(label("Подписки",14,ACCENT));
        groupPicker=new Spinner(this,Spinner.MODE_DROPDOWN);groupPicker.setId(GROUPS_ID);groupPicker.setSaveEnabled(false);page.addView(groupPicker,new LinearLayout.LayoutParams(-1,dp(42)));
        LinearLayout row=new LinearLayout(this);
        updateGroup=button("↻ Обн.");updateGroup.setId(UPDATE_ID);updateGroup.setContentDescription("Обновить подписку");
        ping=button("Пинг TCP");ping.setId(PING_ID);ping.setOnClickListener(v->checkPing());
        deleteGroup=button("Удалить");deleteGroup.setId(DELETE_ID);
        row.addView(updateGroup,new LinearLayout.LayoutParams(0,dp(44),1));
        row.addView(ping,new LinearLayout.LayoutParams(0,dp(44),1));
        pingMode=button("▾");pingMode.setId(PING_MODE_ID);pingMode.setContentDescription("Метод пинга");
        pingMode.setOnClickListener(v->choosePingMethod());row.addView(pingMode,new LinearLayout.LayoutParams(dp(36),dp(44)));
        row.addView(deleteGroup,new LinearLayout.LayoutParams(0,dp(44),1));page.addView(row);
        pingInfo=label("",11,MUTED);pingInfo.setId(PING_INFO_ID);pingInfo.setMaxLines(2);page.addView(pingInfo);
        providerInfo=label("",12,MUTED);providerInfo.setId(PROVIDER_INFO_ID);providerInfo.setVisibility(View.GONE);providerInfo.setMaxLines(4);
        providerInfo.setEllipsize(android.text.TextUtils.TruncateAt.END);providerInfo.setOnClickListener(v->showProviderInfo());page.addView(providerInfo);
        LinearLayout listHeading=new LinearLayout(this);listHeading.setGravity(Gravity.CENTER_VERTICAL);
        serverTitle=label("Серверы",15,ACCENT);listHeading.addView(serverTitle,new LinearLayout.LayoutParams(0,-2,1));
        searchToggle=button("⌕");searchToggle.setTextSize(23);searchToggle.setId(SEARCH_TOGGLE_ID);searchToggle.setContentDescription("Поиск сервера");
        listHeading.addView(searchToggle,new LinearLayout.LayoutParams(dp(48),dp(40)));
        sortButton=button("⇅");sortButton.setId(SORT_ID);sortButton.setContentDescription("Сортировка серверов");sortButton.setOnClickListener(v->chooseSort());
        listHeading.addView(sortButton,new LinearLayout.LayoutParams(dp(48),dp(40)));page.addView(listHeading);
        serverSearch=new EditText(this);serverSearch.setId(SEARCH_ID);serverSearch.setSaveEnabled(false);serverSearch.setSingleLine(true);
        serverSearch.setTextColor(FG);serverSearch.setHintTextColor(MUTED);serverSearch.setHint("Название или протокол");
        serverSearch.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        serverSearch.setVisibility(View.GONE);page.addView(serverSearch);
        searchToggle.setOnClickListener(v->{
            if(serverSearch.getVisibility()==View.VISIBLE){resetSearch();if(serverAdapter!=null){serverAdapter.filter("");updateServerCount();int visible=serverAdapter.visiblePosition(selectedProfile);if(visible>=0)profiles.setSelectionFromTop(visible,0);refreshState();}}
            else{serverSearch.setVisibility(View.VISIBLE);serverSearch.requestFocus();}
        });
        serverSearch.addTextChangedListener(new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){
                if(resettingSearch||serverAdapter==null)return;
                serverAdapter.filter(s.toString());updateServerCount();
                int visible=serverAdapter.visiblePosition(selectedProfile);profiles.setSelectionFromTop(visible<0?0:visible,0);refreshState();
            }
            public void afterTextChanged(android.text.Editable e){}
        });
        profiles=new ListView(this);profiles.setId(PROFILES_ID);profiles.setSaveEnabled(false);
        profiles.setDivider(new android.graphics.drawable.ColorDrawable(0xff263342));profiles.setDividerHeight(dp(1));
        profiles.setCacheColorHint(Color.TRANSPARENT);profiles.setSelector(new android.graphics.drawable.ColorDrawable(0x2270deca));
        page.addView(profiles,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout footer=new LinearLayout(this);
        TextView license=label("Лицензии",11,MUTED);license.setOnClickListener(v->showLicenses());footer.addView(license,new LinearLayout.LayoutParams(dp(65),-2));
        protectionInfo=label("",11,MUTED);protectionInfo.setOnClickListener(v->showAndroidProtection());footer.addView(protectionInfo,new LinearLayout.LayoutParams(0,-2,1));page.addView(footer);
        setContentView(page);
        makeImportPanel();
        add.setOnClickListener(v->showImport());
        load.setOnClickListener(v->{loadProfiles(false);if(importing&&importDialog!=null)importDialog.dismiss();});
        updateGroup.setOnClickListener(v->loadProfiles(true));deleteGroup.setOnClickListener(v->confirmDelete());
        connect.setOnClickListener(v->toggle());
        groupPicker.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            @Override public void onItemSelected(AdapterView<?> parent,View view,int position,long id){if(!bindingGroups)showGroup(position);}
            @Override public void onNothingSelected(AdapterView<?> parent){if(!bindingGroups)showGroup(-1);}
        });
        profiles.setOnItemClickListener((parent,view,position,id)->{
            if(!TestVpnService.active&&!TestVpnService.busy&&!importing&&!initializing&&!pingBusy())selectProfile(serverAdapter.originalPosition(position),false);
        });
        refreshState();receiveTile(getIntent());restoreGroups();
    }
    private void makeImportPanel(){
        importPanel=new LinearLayout(this);importPanel.setOrientation(LinearLayout.VERTICAL);importPanel.setPadding(dp(16),dp(8),dp(16),dp(8));
        importPanel.addView(label("Добавление отдельной подписки может учитываться провайдером как ещё одно устройство.",12,MUTED));
        groupName=new EditText(this);groupName.setSaveEnabled(false);groupName.setSingleLine(true);groupName.setTextColor(FG);groupName.setHintTextColor(MUTED);groupName.setHint("Название (необязательно)");importPanel.addView(groupName);
        input=new EditText(this);input.setId(INPUT_ID);input.setSaveEnabled(false);input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setTextColor(FG);input.setHintTextColor(MUTED);input.setHint("Ссылка HTTPS или конфигурация");
        input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setMinLines(3);input.setMaxLines(5);input.setGravity(Gravity.TOP|Gravity.START);importPanel.addView(input,new LinearLayout.LayoutParams(-1,-2));
        LinearLayout fileActions=new LinearLayout(this);fileActions.setOrientation(LinearLayout.HORIZONTAL);
        chooseFile=button("Выбрать файл");clearFile=button("Убрать");
        fileActions.addView(chooseFile,new LinearLayout.LayoutParams(0,-2,1));
        fileActions.addView(clearFile,new LinearLayout.LayoutParams(-2,-2));
        importPanel.addView(fileActions);
        fileInfo=label("",11,MUTED);importPanel.addView(fileInfo);
        chooseFile.setOnClickListener(v->chooseImportFile());
        clearFile.setOnClickListener(v->setImportFile(null));
        clearFile.setVisibility(View.GONE);fileInfo.setVisibility(View.GONE);
        compareFormats=new CheckBox(this);compareFormats.setText("Сравнить форматы (до 3 запросов)");compareFormats.setTextColor(MUTED);compareFormats.setTextSize(13);compareFormats.setId(COMPARE_ID);compareFormats.setSaveEnabled(false);importPanel.addView(compareFormats);
        load=button("Импортировать");load.setId(IMPORT_ID);importPanel.addView(load);
    }
    private void showImport(){
        if(!load.isEnabled()||importDialog!=null&&importDialog.isShowing())return;
        if(importPanel.getParent() instanceof ViewGroup)((ViewGroup)importPanel.getParent()).removeView(importPanel);
        ScrollView scroll=new ScrollView(this);scroll.addView(importPanel);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Добавить подписку / серверы").setView(scroll).setNegativeButton("Отмена",null).create();
        importDialog=dialog;dialog.setOnDismissListener(d->{if(importDialog==dialog){importDialog=null;setImportFile(null);}});
        dialog.show();
    }
    private void chooseImportFile(){
        if(!load.isEnabled())return;
        Intent picker=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try{startActivityForResult(picker,OPEN_FILE);}
        catch(ActivityNotFoundException e){Toast.makeText(this,"Нет системного выбора файлов",Toast.LENGTH_SHORT).show();}
    }
    private void setImportFile(android.net.Uri uri){
        importFile=uri;
        boolean chosen=uri!=null;
        if(chosen){input.setText("");compareFormats.setChecked(false);}
        input.setVisibility(chosen?View.GONE:View.VISIBLE);
        compareFormats.setVisibility(chosen?View.GONE:View.VISIBLE);
        clearFile.setVisibility(chosen?View.VISIBLE:View.GONE);
        fileInfo.setVisibility(chosen?View.VISIBLE:View.GONE);
        fileInfo.setText(chosen?"Файл выбран · импорт только локального содержимого, до 4 МБ":"");
    }
    // Inject only the result of the Android document picker in CI; the real
    // confirmation button handles the file using the same UI path.
    void fileResultForTest(android.net.Uri uri){
        add.performClick();
        onActivityResult(OPEN_FILE,RESULT_OK,new Intent().setData(uri));
    }
    void confirmFileForTest(){load.performClick();}
    boolean importReadyForTest(){return load.isEnabled();}
    void pasteForTest(String value,boolean compare){
        add.performClick();input.setText(value);compareFormats.setChecked(compare);load.performClick();
    }
    int selectedProfileIndex(){return selectedProfile;}
    void selectProfile(int position,boolean reveal){
        if(position<0||position>=imported.rows.size())return;
        boolean changed=selectedProfile!=position;selectedProfile=position;
        if(changed&&serverAdapter!=null)serverAdapter.notifyDataSetChanged();
        if(reveal&&serverAdapter!=null){int visible=serverAdapter.visiblePosition(position);if(visible>=0)profiles.setSelectionFromTop(visible,0);}
        rememberSelection();if(changed)refreshState();
    }
    private String groupKey(TestSubscriptions.Group group){
        // Only a private fixed-length digest; never save the subscription URL in UI preferences.
        try{
            byte[] data=java.security.MessageDigest.getInstance("SHA-256").digest((group.name+"\0"+group.url).getBytes(StandardCharsets.UTF_8));
            return android.util.Base64.encodeToString(data,android.util.Base64.NO_WRAP);
        }catch(Exception e){return "";}
    }
    private void rememberSelection(){
        if(currentGroup<0||currentGroup>=groups.size()||imported!=groups.get(currentGroup).result)return;
        android.content.SharedPreferences prefs=getSharedPreferences("ui-selection",MODE_PRIVATE);
        String key=groupKey(groups.get(currentGroup)), snapshot=groups.get(currentGroup).snapshotId;
        if(prefs.getInt("group",-1)==currentGroup&&prefs.getInt("row",-1)==selectedProfile
                &&key.equals(prefs.getString("key",""))&&snapshot.equals(prefs.getString("snapshot","")))return;
        prefs.edit().putInt("group",currentGroup).putInt("row",selectedProfile)
            .putString("key",key).putString("snapshot",snapshot).apply();
        XrayHomeWidget.signal(this);
    }
    private void rememberRows(){
        if(serverAdapter!=null&&currentGroup>=0){
            View first=profiles.getChildAt(0);int original=serverAdapter.originalPosition(profiles.getFirstVisiblePosition());rowStates.put(imported,new RowState(selectedProfile,original<0?Math.max(0,selectedProfile):original,first==null?0:first.getTop()));
        }
    }
    private int dp(int value){return (int)(getResources().getDisplayMetrics().density*value+0.5f);}
    private TextView label(String value,int size,int color){
        TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setTextColor(color);t.setPadding(0,dp(3),0,dp(5));return t;
    }
    private Button button(String name){
        Button b=new Button(this);b.setText(name);b.setAllCaps(false);b.setTextSize(14);b.setSingleLine(true);
        b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(0);b.setMinimumHeight(0);b.setPadding(dp(6),0,dp(6),0);
        b.setTextColor(new android.content.res.ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},new int[]{0xff748195,FG}));
        android.graphics.drawable.StateListDrawable bg=new android.graphics.drawable.StateListDrawable();
        bg.addState(new int[]{-android.R.attr.state_enabled},buttonShape(0xff202936));
        bg.addState(new int[]{android.R.attr.state_pressed},buttonShape(0xff405367));
        bg.addState(new int[]{},buttonShape(0xff293a4c));b.setBackgroundTintList(null);b.setBackground(bg);
        return b;
    }
    private android.graphics.drawable.Drawable buttonShape(int color){
        android.graphics.drawable.GradientDrawable d=new android.graphics.drawable.GradientDrawable();
        d.setColor(color);d.setCornerRadius(dp(9));return new android.graphics.drawable.InsetDrawable(d,dp(2),dp(3),dp(2),dp(3));
    }
    private void space(LinearLayout layout,int height){View v=new View(this);layout.addView(v,new LinearLayout.LayoutParams(-1,dp(height)));}
    private void receiveTile(Intent intent){
        tileCommand=XrayQuickTile.consume(intent);
        if(intent!=null&&XrayQuickTile.ACTION.equals(intent.getAction()))setIntent(new Intent(this,TestActivity.class));
        applyTile();
    }
    @Override protected void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);receiveTile(intent);}
    @Override protected void onResume(){super.onResume();tileResumed=true;applyTile();}
    @Override protected void onPause(){tileResumed=false;tileCommand=null;super.onPause();}
    private void applyTile(){
        XrayQuickTile.Command command=tileCommand;
        if(command==null||!tileResumed||!visible||isFinishing()||isDestroyed())return;
        if(command.start&&initializing)return;
        tileCommand=null;
        if(!command.current())return;
        refreshState();
        if(!command.start)return;
        // Never start a fallback row when restored data differs from the tap's exact snapshot.
        if(storageError||importing||pingBusy()||pending!=null||pendingAuto!=null||!connect.isEnabled()
                ||currentGroup!=command.group||selectedProfile!=command.row||currentGroup<0||currentGroup>=groups.size()
                ||!command.snapshot.equals(currentSnapshot())||!command.key.equals(groupKey(groups.get(currentGroup))))return;
        // First-time permission remains a visible, explicit action inside the app.
        if(VpnService.prepare(this)!=null){
            status.setText("Разрешите VPN кнопкой «Подключить»");
            return;
        }
        if(command.current())toggle();
    }
    @Override protected void onStart(){
        super.onStart();visible=true;
        IntentFilter stateEvents=new IntentFilter(TestVpnService.STATUS);stateEvents.addAction(TestVpnService.LAN_STATUS);
        registerReceiver(receiver,stateEvents);
        // Reconcile host after process recreation, even when persisted selection already matches.
        XrayHomeWidget.signal(this);
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        networkCallback=new ConnectivityManager.NetworkCallback(){
            @Override public void onCapabilitiesChanged(Network n,android.net.NetworkCapabilities c){if(!isDestroyed()&&networkCallback==this)refreshState();}
            @Override public void onLost(Network n){if(!isDestroyed()&&networkCallback==this)refreshState();}
        };
        try{manager.registerDefaultNetworkCallback(networkCallback,mainHandler);}
        catch(Exception ignored){networkCallback=null;}
        refreshState();showPingSummary();
    }
    @Override protected void onStop(){
        visible=false;
        clearManualProbe();
        if(pingBusy())cancelPing();
        if(networkCallback!=null){getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkCallback);networkCallback=null;}
        mainHandler.removeCallbacks(expirePing);mainHandler.removeCallbacks(sessionTick);
        unregisterReceiver(receiver);super.onStop();
    }
    @Override protected void onDestroy(){lanStartWanted.set(false);lanWorker.shutdownNow();if(lanInfoDialog!=null)lanInfoDialog.dismiss();if(lanSetupDialog!=null)lanSetupDialog.dismiss();if(networkSettingsDialog!=null)networkSettingsDialog.dismiss();if(pingModeDialog!=null)pingModeDialog.dismiss();if(pingBusy())cancelPing();clearManualProbe();manualChecks.shutdownNow();logWriter.shutdownNow();pendingLogExport=null;worker.shutdownNow();super.onDestroy();}
    private void showSession(){
        mainHandler.removeCallbacks(sessionTick);
        long started=TestVpnService.connectedAtElapsed;
        if(!TestVpnService.active||started<=0){sessionInfo.setVisibility(View.GONE);sessionInfo.setText("");return;}
        long seconds=Math.max(0,(SystemClock.elapsedRealtime()-started)/1000);
        String time=String.format(java.util.Locale.ROOT,"%02d:%02d:%02d",seconds/3600,(seconds/60)%60,seconds%60);
        String name=TestVpnService.connectedName;
        sessionInfo.setText((name.isEmpty()?"":name+" · ")+time);
        sessionInfo.setVisibility(View.VISIBLE);
        if(visible)mainHandler.postDelayed(sessionTick,Math.max(1,1000-(SystemClock.elapsedRealtime()-started)%1000));
    }
    private void showProtectionState(){
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        boolean confirmed=TestVpnService.protectedReady(manager);
        protectionInfo.setText(confirmed?"Android: блокировка + TUN подтверждены ⚙"
            :TestVpnService.lockdownConfirmed()?"Android: блокировка включена · TUN не подтверждён ⚙"
            :"Android: блокировка не подтверждена · риск прямого трафика ⚙");
        protectionInfo.setTextColor(confirmed?ACCENT:0xfff0b968);
    }
    private void refreshState(){
        status.setText(TestVpnService.status);showSession();showProtectionState();
        boolean lanOn=TestVpnService.lanInfo()!=null;
        lanButton.setText(lanOn?"LAN ✓":"LAN");
        lanButton.setContentDescription(lanOn?"Раздача VPN включена":"Раздача VPN по Wi-Fi");
        if(!lanOn&&lanInfoDialog!=null&&lanInfoDialog.isShowing()){
            lanInfoDialog.dismiss();Toast.makeText(this,"Раздача остановлена",Toast.LENGTH_SHORT).show();
        }
        boolean running=TestVpnService.active, busy=TestVpnService.busy;
        connect.setText(running||busy?"Отключить":"Подключить");
        boolean editable=!running&&!busy&&!importing&&!initializing&&!storageError&&!pingBusy();
        sortButton.setEnabled(editable&&currentGroup>=0&&currentGroup<groups.size());
        Network current=TestPing.physical(getSystemService(ConnectivityManager.class));
        if(!java.util.Objects.equals(displayNetwork,current)){
            displayNetwork=current;
            refreshCatalogOrder();
            if(!pingBusy())showPingSummary();
        }
        if((pingCheck!=null&&(current==null||!pingCheck.network.equals(current)))||
            (httpsCheck!=null&&(current==null||!httpsCheck.network.equals(current))))cancelPing();
        int rowIndex=selectedProfile;
        connect.setEnabled(running||busy||(editable&&rowIndex>=0&&rowIndex<imported.rows.size()&&serverAdapter!=null&&serverAdapter.visiblePosition(rowIndex)>=0&&TestNetworkRows.connectable(imported.rows.get(rowIndex))));
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        if(manualCheck!=null&&!manualCheck.current(manager))clearManualProbe();
        if(manualResultSession!=0&&(!running||manualResultSession!=TestVpnService.connectedAtElapsed
                ||!java.util.Objects.equals(manualResultNetwork,manager.getActiveNetwork())))clearManualProbe();
        boolean verifiedRouteAvailable=running&&TestVpnService.ownVpn(manager)!=null;
        probe.setEnabled(verifiedRouteAvailable&&manualCheck==null);probeHead.setEnabled(verifiedRouteAvailable&&manualCheck==null);
        probe.setVisibility(running?View.VISIBLE:View.GONE);probeHead.setVisibility(running?View.VISIBLE:View.GONE);probeStatus.setVisibility(running?View.VISIBLE:View.GONE);
        if(!running)probeStatus.setText("");
        load.setEnabled(editable);add.setEnabled(editable);
        input.setEnabled(editable);groupName.setEnabled(editable);compareFormats.setEnabled(editable);chooseFile.setEnabled(editable);clearFile.setEnabled(editable);
        groupPicker.setEnabled(editable);
        int index=groupPicker.getSelectedItemPosition();
        boolean chosen=index>=0&&index<groups.size();
        updateGroup.setEnabled((editable||!busy&&!importing&&!initializing&&!storageError&&verifiedRouteAvailable)
            &&chosen&&!groups.get(index).url.isEmpty());
        updateGroup.setContentDescription(running?"Обновить подписку через VPN":"Обновить подписку");
        deleteGroup.setEnabled(editable&&chosen);
        ping.setText(!pingBusy()?(httpsMethod==null?"Пинг TCP":"Пинг "+httpsMethod.name()):"Остановить пинг");
        ping.setContentDescription(!pingBusy()?"Пинг "+pingMethodName():"Остановить пинг");
        ping.setEnabled(pingBusy()&&!pingCancelled||editable&&chosen&&current!=null&&!imported.rows.isEmpty());
        pingMode.setEnabled(editable&&chosen);
        auto.setEnabled(editable&&chosen&&TestPing.connectionPhysical(manager)!=null&&!imported.rows.isEmpty());
        TestAuto.Report report=TestVpnService.autoReport;
        if(!busy&&report!=null&&autoSessionToken!=null&&autoSessionToken.equals(report.token)){
            autoSessionToken=null;
            if(autoScope!=null){
                if(report.success)autoHistory.remove(autoScope);
                else if(report.continueNext){
                    AutoHistory history=autoHistory.get(autoScope);
                    if(history==null||!history.physical.equals(report.physical))history=new AutoHistory(report.physical);
                    history.tried.addAll(report.tried);autoHistory.put(autoScope,history);
                }
            }
        }
        if(running&&autoScope==imported&&TestVpnService.autoSelected>=0&&TestVpnService.autoSelected<imported.rows.size()
            &&selectedProfile!=TestVpnService.autoSelected){
            if(serverAdapter!=null&&serverAdapter.visiblePosition(TestVpnService.autoSelected)<0){resetSearch();serverAdapter.filter("");updateServerCount();}
            selectProfile(TestVpnService.autoSelected,true);
        }
    }
    private void toggle(){
        if(TestVpnService.active||TestVpnService.busy){
            startService(new Intent(this,TestVpnService.class).setAction(TestVpnService.STOP));return;
        }
        if(pingBusy())return;
        int index=selectedProfile;
        if(index<0||index>=imported.rows.size()||!TestNetworkRows.connectable(imported.rows.get(index)))return;
        pendingAuto=null;autoScope=null;
        try{pending=imported.rows.get(index).profile.serialized().toString();pendingLabel=imported.rows.get(index).name;}catch(Exception e){status.setText("Ошибка конфигурации сервера");return;}
        Intent permission=VpnService.prepare(this);
        if(permission!=null)startActivityForResult(permission,VPN_PERMISSION);
        else startVpn();
    }
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode==EXPORT_LOG){
            String snapshot=pendingLogExport;pendingLogExport=null;
            if(resultCode==RESULT_OK&&snapshot!=null&&data!=null&&data.getData()!=null&&"content".equals(data.getData().getScheme()))
                writeLog(data.getData(),snapshot);
            return;
        }
        if(requestCode==OPEN_FILE){
            if(resultCode==RESULT_OK&&data!=null&&data.getData()!=null&&"content".equals(data.getData().getScheme())&&load.isEnabled()){
                if(importDialog==null)showImport();
                if(importDialog!=null)setImportFile(data.getData());
            }
            return;
        }
        if(requestCode==VPN_PERMISSION){
            if(resultCode==RESULT_OK){if(pendingAuto!=null)startAuto();else startVpn();}
            else{pending=null;pendingLabel=null;pendingAuto=null;status.setText("Разрешение VPN не предоставлено");}
        }
    }
    private void chooseAuto(){
        if(TestVpnService.active||TestVpnService.busy||pingBusy()||importing||initializing||storageError)return;
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        Network physical=TestPing.connectionPhysical(manager);
        if(physical==null){status.setText("AUTO: нет обычной сети");return;}
        boolean cellular=TestAuto.cellular(manager,physical);
        TestPing.Batch cached=cachedPing();
        if(cached!=null&&!physical.equals(cached.network))cached=null;
        TestAuto.Plan plan=TestAuto.plan(imported.rows,cellular,cached);
        if(plan.candidates.isEmpty()){
            status.setText(cellular?"AUTO: нет доступных LTE-серверов в выбранной подписке":"AUTO: нет обычных серверов в выбранной подписке");
            return;
        }
        AutoHistory history=autoHistory.get(imported);
        if(history!=null&&physical.equals(history.physical)){
            TestAuto.Plan remaining=plan.remaining(history.tried);
            if(remaining==plan)autoHistory.remove(imported);else plan=remaining;
        }
        pending=null;pendingLabel=null;autoScope=imported;
        pendingAuto=new TestAuto.Request(plan,physical,autoProbeForTest==null?TestAuto.defaultProbe():autoProbeForTest);
        Intent permission=VpnService.prepare(this);
        if(permission!=null)startActivityForResult(permission,VPN_PERMISSION);else startAuto();
    }
    private void startAuto(){
        TestAuto.Request request=pendingAuto;pendingAuto=null;
        if(request==null)return;
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        if(!request.physical.equals(TestPing.connectionPhysical(cm))||request.plan.mobile!=TestAuto.cellular(cm,request.physical)
                ||imported!=autoScope){
            status.setText("AUTO: сеть или выбранная подписка изменилась");return;
        }
        String token=TestAuto.offer(request);
        if(token==null){status.setText("AUTO уже запускается");return;}
        autoSessionToken=token;
        try{startForegroundService(new Intent(this,TestVpnService.class).setAction(TestVpnService.AUTO).putExtra(TestVpnService.EXTRA_AUTO,token));}
        catch(Exception e){TestAuto.discard(request);autoSessionToken=null;status.setText("AUTO: не удалось запустить VPN");}
    }
    private void startVpn(){
        if(pending==null)return;
        startForegroundService(new Intent(this,TestVpnService.class).setAction(TestVpnService.START).putExtra(TestVpnService.EXTRA_OUTBOUND,pending).putExtra(TestVpnService.EXTRA_LABEL,pendingLabel));
        pending=null;pendingLabel=null;
    }
    private void restoreGroups(){restoreGroups(false);}
    private void restoreGroups(boolean conflict){
        worker.execute(()->{
            long start=TestDiagnostics.now();
            try{
                TestSubscriptions.Snapshot snapshot=TestSubscriptions.snapshot(this);
                ArrayList<TestSubscriptions.Group> restored=snapshot.groups;
                TestDiagnostics.elapsed("STORE_LOAD groups="+restored.size(),start);
                runOnUiThread(()->{
                    if(isDestroyed())return;initializing=false;storageError=false;groups=restored;catalogRevision=snapshot.revision;
                    android.content.SharedPreferences prefs=getSharedPreferences("ui-selection",MODE_PRIVATE);
                    int saved=prefs.getInt("group",-1),savedRow=prefs.getInt("row",-1);
                    boolean valid=saved>=0&&saved<groups.size()&&groupKey(groups.get(saved)).equals(prefs.getString("key",""));
                    bindGroups(valid?saved:groups.size()-1);
                    if(valid&&savedRow>=0&&savedRow<imported.rows.size())selectProfile(savedRow,true);
                    else if(valid&&savedRow==-1){selectedProfile=-1;if(serverAdapter!=null)serverAdapter.notifyDataSetChanged();rememberSelection();}
                    info.setText(conflict?"Список изменился. Данные сохранены. Повторите действие.":groups.isEmpty()?"Добавьте ссылку или список.":"Подписки восстановлены: "+groups.size());refreshState();applyTile();
                });
            }catch(Exception e){
                TestDiagnostics.elapsed("STORE_LOAD_FAILED",start);
                runOnUiThread(()->{if(isDestroyed())return;initializing=false;storageError=true;info.setText("Ошибка сохранённых подписок. Данные не перезаписаны.");refreshState();applyTile();});
            }
        });
    }
    private void reloadAfterCatalogConflict(){
        if(isDestroyed())return;
        TestDiagnostics.event("STORE_STALE_WRITE_REJECTED");
        importing=false;initializing=true;refreshState();
        restoreGroups(true);
    }
    private void bindGroups(int index){
        bindingGroups=true;
        ArrayAdapter<TestSubscriptions.Group> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,groups);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);groupPicker.setAdapter(adapter);
        if(index>=0&&index<groups.size())groupPicker.setSelection(index);
        bindingGroups=false;showGroup(index);
    }
    private void showGroup(int index){
        TestProfiles.Result next=index>=0&&index<groups.size()?groups.get(index).result:new TestProfiles.Result();
        if(serverAdapter!=null&&imported==next&&currentGroup==index){refreshState();return;}
        rememberRows();resetSearch();currentGroup=index;imported=next;
        String details=index>=0&&index<groups.size()?providerSummary(groups.get(index).provider):"";
        providerInfo.setText(details);providerInfo.setVisibility(details.isEmpty()?View.GONE:View.VISIBLE);
        RowState prior=rowStates.get(imported);
        selectedProfile=prior==null?-1:prior.selected;
        if(prior==null||selectedProfile>=imported.rows.size()){
            selectedProfile=-1;for(int i=0;i<imported.rows.size();i++)if(TestNetworkRows.connectable(imported.rows.get(i))){selectedProfile=i;break;}
        }
        serverAdapter=new ServerAdapter(imported.rows);profiles.setAdapter(serverAdapter);updateServerCount();
        if(prior!=null){int shown=serverAdapter.visiblePosition(prior.first);profiles.setSelectionFromTop(Math.max(0,shown),prior.top);}
        showPingSummary();rememberSelection();refreshState();
    }
    private void resetSearch(){
        resettingSearch=true;serverSearch.setText("");
        if(serverSearch.hasFocus()){
            android.view.inputmethod.InputMethodManager keyboard=getSystemService(android.view.inputmethod.InputMethodManager.class);
            if(keyboard!=null)keyboard.hideSoftInputFromWindow(serverSearch.getWindowToken(),0);
            serverSearch.clearFocus();
        }
        serverSearch.setVisibility(View.GONE);resettingSearch=false;
    }
    private void updateServerCount(){
        int total=imported.rows.size(),visible=serverAdapter==null?total:serverAdapter.getCount();
        serverTitle.setText("Серверы · "+(visible==total?String.valueOf(total):visible+" из "+total));
    }
    private String effectiveSort(){
        if(currentGroup<0||currentGroup>=groups.size())return "none";
        TestSubscriptions.Group group=groups.get(currentGroup);
        return TestCatalogSort.effective(group.localSort,group.provider.sortOrder);
    }
    private void refreshCatalogOrder(){
        if(serverAdapter==null)return;
        View first=profiles.getChildAt(0);
        int orig=serverAdapter.originalPosition(profiles.getFirstVisiblePosition()),top=first==null?0:first.getTop();
        serverAdapter.filter(serverSearch.getText().toString());
        int shown=serverAdapter.visiblePosition(orig);
        if(shown>=0)profiles.setSelectionFromTop(shown,top);
        updateServerCount();
    }
    private void chooseSort(){
        if(currentGroup<0||currentGroup>=groups.size()||importing||initializing||storageError||pingBusy())return;
        final TestSubscriptions.Group group=groups.get(currentGroup);
        String[] values={"","none","name","ping"};
        String[] options={"Настройка подписки","Как у провайдера","По названию","По пингу TCP"};
        int selected=java.util.Arrays.asList(values).indexOf(group.localSort);
        sortDialog=new AlertDialog.Builder(this).setTitle("Сортировка серверов")
            .setSingleChoiceItems(options,selected,(d,which)->{
                d.dismiss();saveSort(group,values[which]);
            }).setNegativeButton("Отмена",null).show();
    }
    private void saveSort(TestSubscriptions.Group group,String value){
        if(TestVpnService.active||TestVpnService.busy||importing||initializing||storageError||pingBusy()||currentGroup<0||currentGroup>=groups.size()||groups.get(currentGroup)!=group)return;
        if(group.localSort.equals(value))return;
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);
        next.set(currentGroup,group.withSort(value));
        final long expectedRevision=catalogRevision;
        importing=true;refreshState();
        worker.execute(()->{
            try{
                long savedRevision=TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                runOnUiThread(()->{
                    if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;refreshCatalogOrder();refreshState();
                });
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            }catch(Exception e){
                runOnUiThread(()->{
                    if(isDestroyed())return;importing=false;info.setText("Не удалось сохранить сортировку.");refreshState();
                });
            }
        });
    }
    private final class ServerAdapter extends BaseAdapter{
        final java.util.List<TestProfiles.Row> rows;
        final ArrayList<Integer> positions=new ArrayList<>();
        final ArrayList<String> searchKeys=new ArrayList<>();
        final java.util.IdentityHashMap<TestProfiles.Row,Integer> originalIndices=new java.util.IdentityHashMap<>();
        ServerAdapter(java.util.List<TestProfiles.Row> rows){
            this.rows=rows;
            for(int i=0;i<rows.size();i++){TestProfiles.Row row=rows.get(i);originalIndices.put(row,i);searchKeys.add((row.name+" "+row.protocol+" "+(row.profile==null?"":row.profile.description)).toLowerCase(java.util.Locale.ROOT));}
            rebuild("");
        }
        void filter(String query){
            rebuild(query);notifyDataSetChanged();
        }
        private void rebuild(String query){
            String needle=query.trim().toLowerCase(java.util.Locale.ROOT);
            TestPing.Batch batch=cachedPing();
            boolean valid=batch!=null&&batch.network.equals(displayNetwork);
            TestHttpsBatch.Batch https=cachedHttps();
            boolean httpsValid=https!=null&&https.network.equals(displayNetwork);
            positions.clear();
            for(int i:TestCatalogSort.positions(rows,effectiveSort(),row->{
                if(httpsMethod!=null){
                    Integer index=originalIndices.get(row);
                    TestHttpsBatch.Measurement m=httpsValid&&index!=null?https.lookup(index):null;
                    return m!=null&&m.result.ok?m.result.ms:-1;
                }
                TestPing.Measurement m=valid?batch.lookup(row):null;return m==null?-1:m.ms;
            }))if(needle.isEmpty()||searchKeys.get(i).contains(needle))positions.add(i);
        }
        int originalPosition(int position){return position>=0&&position<positions.size()?positions.get(position):-1;}
        int visiblePosition(int original){return positions.indexOf(original);}
        @Override public int getCount(){return positions.size();}
        @Override public TestProfiles.Row getItem(int position){int original=originalPosition(position);return original<0?null:rows.get(original);}
        @Override public long getItemId(int position){return originalPosition(position);}
        @Override public boolean hasStableIds(){return true;}
        @Override public View getView(int position,View convert,ViewGroup parent){
            RowHolder holder;
            if(convert==null){
                LinearLayout line=new LinearLayout(TestActivity.this);line.setGravity(Gravity.CENTER_VERTICAL);line.setPadding(dp(9),dp(7),dp(9),dp(7));
                LinearLayout texts=new LinearLayout(TestActivity.this);texts.setOrientation(LinearLayout.VERTICAL);
                TextView name=label("",15,FG);name.setPadding(0,0,0,0);name.setTypeface(Typeface.DEFAULT,Typeface.NORMAL);
                TextView subtitle=label("",11,MUTED);subtitle.setPadding(0,dp(2),0,0);
                texts.addView(name);texts.addView(subtitle);line.addView(texts,new LinearLayout.LayoutParams(0,-2,1));
                TextView latency=label("",12,MUTED);latency.setGravity(Gravity.END|Gravity.CENTER_VERTICAL);latency.setPadding(dp(5),0,0,0);line.addView(latency,new LinearLayout.LayoutParams(dp(91),-2));
                holder=new RowHolder(line,name,subtitle,latency);line.setTag(holder);convert=line;
            }else holder=(RowHolder)convert.getTag();
            TestProfiles.Row row=getItem(position);
            if(row==null)return convert;
            boolean marker=TestNetworkRows.marker(row.name)!=0;
            boolean chosen=originalPosition(position)==selectedProfile;
            holder.name.setText(row.name.isEmpty()?"Запись без названия":row.name);
            holder.name.setTextColor(marker?ACCENT:FG);
            holder.subtitle.setText(marker?"Раздел провайдера":row.profile!=null?row.profile.description:row.protocol+" · "+TestProfiles.reasonLabel(row.reason));
            holder.subtitle.setTextColor(row.profile==null&&!marker?0xffdba66c:MUTED);
            holder.line.setBackground(chosen?holder.outline:null);
            holder.latency.setText("");holder.latency.setTextColor(MUTED);
            TestPing.Batch cached=cachedPing();
            if(!marker&&httpsMethod!=null){
                TestHttpsBatch.Batch batch=cachedHttps();
                TestHttpsBatch.Measurement measured=batch!=null&&batch.network.equals(displayNetwork)?batch.lookup(originalPosition(position)):null;
                if(measured!=null){
                    holder.latency.setText(measured.result.ok?measured.result.ms+" мс · "+httpsMethod.name():"Нет ответа · "+httpsMethod.name());
                    holder.latency.setTextColor(measured.result.ok?ACCENT:0xffdba66c);
                }else if(TestHttpsBatch.serialized(row)==null)holder.latency.setText(httpsMethod.name()+" —");
            }else if(!marker&&cached!=null&&cached.network.equals(displayNetwork)){
                TestPing.Measurement measured=cached.lookup(row);
                if(measured!=null){
                    holder.latency.setText(measured.ms>0?measured.ms+" мс · TCP":"Нет ответа · TCP");
                    holder.latency.setTextColor(measured.ms<0?0xffdba66c:measured.ms<=120?0xff6ed8a3:measured.ms<=250?0xffddbc73:MUTED);
                }else if(row.profile!=null&&TestPing.endpoint(row)==null)holder.latency.setText("TCP —");
            }
            return convert;
        }
    }
    private final class RowHolder{
        final LinearLayout line;final TextView name,subtitle,latency;final android.graphics.drawable.GradientDrawable outline;
        RowHolder(LinearLayout line,TextView name,TextView subtitle,TextView latency){
            this.line=line;this.name=name;this.subtitle=subtitle;this.latency=latency;
            outline=new android.graphics.drawable.GradientDrawable();outline.setColor(0x111f2a39);outline.setCornerRadius(dp(7));outline.setStroke(dp(1),0xff657783);
        }
    }
    String pingDisplay(int position){
        if(position<0||position>=imported.rows.size())return "";
        TestProfiles.Row row=imported.rows.get(position);
        if(TestNetworkRows.marker(row.name)!=0)return row.name+" · Раздел провайдера";
        if(httpsMethod!=null){
            TestHttpsBatch.Batch b=cachedHttps();
            TestHttpsBatch.Measurement m=b!=null&&b.network.equals(displayNetwork)?b.lookup(position):null;
            return row+" · HTTPS "+httpsMethod.name()+" "+(m!=null?(m.result.ok?m.result.ms+" мс":"не подтверждён"):TestHttpsBatch.serialized(row)==null?"не применим":"не проверен");
        }
        TestPing.Batch cached=cachedPing();
        if(cached==null||!cached.network.equals(displayNetwork))return row.toString();
        TestPing.Measurement measured=cached.lookup(row);
        if(measured!=null)return row+" · TCP "+(measured.ms>0?measured.ms+" мс":"нет ответа");
        if(row.profile!=null&&TestPing.endpoint(row)==null)return row+" · TCP не применим";
        return row.toString();
    }
    private void showPingSummary(){
        mainHandler.removeCallbacks(expirePing);
        if(httpsMethod!=null){showHttpsSummary();return;}
        TestPing.Batch batch=cachedPing();
        if(batch==null||!batch.network.equals(displayNetwork)){
            pingInfo.setText("TCP напрямую (без VPN) — доступность порта.");return;
        }
        int fresh=0,ok=0;long nextExpiry=Long.MAX_VALUE;
        long now=SystemClock.elapsedRealtime();
        for(TestPing.Measurement m:batch.values.values())if(m.fresh()){fresh++;if(m.ms>0)ok++;nextExpiry=Math.min(nextExpiry,m.at+TestPing.FRESH_MS);}
        if(nextExpiry!=Long.MAX_VALUE)mainHandler.postDelayed(expirePing,Math.max(1,nextExpiry-now+1));
        if(fresh==0){
            pingInfo.setText(batch.eligible==0?"TCP не применим к этим записям.":"Нет свежего TCP-замера. Повторите проверку.");return;
        }
        pingInfo.setText("TCP: "+fresh+" из "+batch.eligible+" адресов · ответили "+ok+
            " · не применим к "+batch.unsupported+" записей"+(fresh<batch.eligible?" · повтор — оставшиеся":"")+"\nНапрямую (без VPN), не проверка интернета.");
    }
    private void choosePingMethod(){
        if(pingBusy()||importing||initializing)return;
        if(pingModeDialog!=null)pingModeDialog.dismiss();
        String[] options={"TCP — доступность порта","HTTPS GET — через сервер","HTTPS HEAD — через сервер"};
        pingModeDialog=new AlertDialog.Builder(this).setTitle("Метод проверки").setSingleChoiceItems(options,httpsMethod==null?0:httpsMethod.ordinal()+1,(d,which)->{
            httpsMethod=which==0?null:TestHttpsProbe.Method.values()[which-1];savePingMethod();d.dismiss();refreshState();refreshCatalogOrder();showPingSummary();
        }).setNegativeButton("Отмена",null).create();
        pingModeDialog.show();
    }
    private void showHttpsSummary(){
        TestHttpsBatch.Batch b=cachedHttps();
        if(b==null||!b.network.equals(displayNetwork)){
            pingInfo.setText(pingMethodName()+" через профиль (без TUN). Только поддерживаемые TCP-профили.");return;
        }
        int fresh=0,ok=0;long now=SystemClock.elapsedRealtime(),nextExpiry=Long.MAX_VALUE;
        for(TestHttpsBatch.Measurement m:b.values.values())if(m.fresh()){fresh++;if(m.result.ok)ok++;nextExpiry=Math.min(nextExpiry,m.at+TestPing.FRESH_MS);}
        if(nextExpiry!=Long.MAX_VALUE)mainHandler.postDelayed(expirePing,Math.max(1,nextExpiry-now+1));
        pingInfo.setText(pingMethodName()+": "+fresh+" из "+b.eligible+" профилей · ответили "+ok+
            " · не применим к "+b.unsupported+" записям"+(fresh<b.eligible?" · повтор — оставшиеся":""));
    }
    private void runHttpsCheck(){
        final TestProfiles.Result scope=imported;final String snapshot=currentSnapshot();
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        Network network=TestPing.physical(manager);
        if(snapshot==null||network==null||scope.rows.isEmpty())return;
        TestHttpsBatch.Check check=new TestHttpsBatch.Check(this,manager,network,httpsMethod,BuildConfig.DEBUG?httpsFixtureCertForTest:null);
        TestHttpsBatch.Batch previous=cachedHttps();
        httpsCheck=check;pingCancelled=false;
        refreshState();pingInfo.setText(pingMethodName()+" через профили выбранной подписки…");
        worker.execute(()->{
            TestHttpsBatch.Batch result=null;
            try{result=check.run(scope.rows,previous);}catch(Exception ignored){}
            final TestHttpsBatch.Batch batch=result;
            runOnUiThread(()->{
                if(isDestroyed()||httpsCheck!=check)return;
                boolean stopped=pingCancelled||batch==null||batch.cancelled||!check.valid();
                httpsCheck=null;pingCancelled=false;
                if(!stopped&&imported==scope&&java.util.Objects.equals(snapshot,currentSnapshot())&&httpsMethod==check.method)
                    TestHttpsBatch.remember(snapshot,batch);
                refreshState();refreshCatalogOrder();showPingSummary();
                if(stopped)pingInfo.setText("Проверка остановлена или недоступна. Старые измерения не изменены.");
            });
        });
    }
    private void checkPing(){
        if(pingBusy()){cancelPing();ping.setEnabled(false);pingInfo.setText("Остановка проверки…");return;}
        if(httpsMethod!=null){if(!importing&&!initializing&&!storageError&&!TestVpnService.hasTunnelingPolicy())runHttpsCheck();return;}
        if(importing||initializing||storageError||TestVpnService.hasTunnelingPolicy())return;
        final TestProfiles.Result scope=imported;
        final String snapshot=currentSnapshot();
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        Network network=TestPing.physical(cm);
        if(network==null||scope.rows.isEmpty())return;
        TestPing.Check check=new TestPing.Check(cm,network);
        pingCheck=check;pingCancelled=false;
        TestPing.Batch previous=TestPing.cached(snapshot);
        refreshState();pingInfo.setText("TCP-проверка выбранной подписки…");
        worker.execute(()->{
            long start=TestDiagnostics.now();
            TestDiagnostics.event("PING_START rows="+scope.rows.size());
            TestPing.Batch batch;
            try{batch=check.run(scope.rows,previous);}
            catch(Exception e){batch=null;}
            final TestPing.Batch result=batch;
            long answered=result==null?0:result.values.values().stream().filter(m->m.ms>=0).count();
            TestDiagnostics.elapsed(result==null?"PING_FAILED":("PING_FINISHED measured="+result.values.size()+" answered="+answered+" no_answer="+(result.values.size()-answered)+" eligible="+result.eligible+" cancelled="+(result.cancelled?1:0)),start);
            runOnUiThread(()->{
                if(isDestroyed()||pingCheck!=check)return;
                boolean stopped=pingCancelled||result==null||result.cancelled;
                pingCheck=null;pingCancelled=false;
                Network current=TestPing.physical(cm);
                if(!stopped&&network.equals(current)&&imported==scope&&java.util.Objects.equals(snapshot,currentSnapshot()))TestPing.remember(snapshot,result);
                refreshState();
                refreshCatalogOrder();
                showPingSummary();
                if(stopped)pingInfo.setText("Проверка остановлена или сеть изменилась. Старые измерения не изменены.");
            });
        });
    }
    private void loadProfiles(boolean refresh){
        if(importing||initializing||storageError||pingBusy())return;
        // Only explicit refresh is available during an established own VPN.
        // Capture intent before worker dispatch; a lost tunnel must never
        // change this refresh into a direct network request.
        final boolean vpnRefresh=refresh&&TestVpnService.active&&!TestVpnService.busy;
        if(!vpnRefresh&&TestVpnService.hasTunnelingPolicy())return;
        int selected=groupPicker.getSelectedItemPosition();
        TestSubscriptions.Group old=refresh&&selected>=0&&selected<groups.size()?groups.get(selected):null;
        if(refresh&&(old==null||old.url.isEmpty()))return;
        final android.net.Uri localFile=refresh?null:importFile;
        String body=old==null?input.getText().toString().trim():old.url;
        String label=old==null?groupName.getText().toString().trim():old.name;
        if(localFile==null&&body.isEmpty()){info.setText("Вставьте ссылку, конфигурацию или выберите файл.");return;}
        boolean firstHttps=body.regionMatches(true,0,"https://",0,8);
        String firstLine=body.split("\r?\n",2)[0];
        boolean explicitProxy=TestProfiles.explicitHttpsProxy(firstLine);
        if(firstHttps&&TestProfiles.credentialedHttps(firstLine)&&!explicitProxy){
            info.setText("Для HTTPS-прокси используйте явную ссылку https-proxy://. Адрес не загружен.");return;
        }
        if(firstHttps&&!explicitProxy&&body.contains("\n")){info.setText("Добавляйте каждую HTTPS-подписку отдельно.");return;}
        boolean isUrl=localFile==null&&firstHttps&&!explicitProxy&&!body.contains("\n");
        final ConnectivityManager networkManager=getSystemService(ConnectivityManager.class);
        final long vpnSession=vpnRefresh?TestVpnService.connectedAtElapsed:0;
        final Network initialNetwork=isUrl?(vpnRefresh?TestVpnService.ownVpn(networkManager):TestPing.physical(networkManager)):null;
        if(isUrl&&(initialNetwork==null||vpnRefresh&&vpnSession<=0)){info.setText(vpnRefresh?"Маршрут VPN не подтверждён. Предыдущий список сохранён.":"Прямая загрузка недоступна на текущей сети. Предыдущий список сохранён.");return;}
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);
        int target=refresh?selected:-1;
        if(isUrl&&!refresh)for(int i=0;i<next.size();i++)if(body.equals(next.get(i).url)){target=i;break;}
        if(target<0&&next.size()>=TestSubscriptions.MAX_GROUPS){info.setText("Лимит теста: 20 подписок.");return;}
        final int replace=target;
        final long expectedRevision=catalogRevision;
        final TestProfiles.Result previous=replace>=0?next.get(replace).result:null;
        final String previousSnapshot=replace>=0?next.get(replace).snapshotId:null;
        final RowState previousChoice=previous==null?null:previous==imported
                ?new RowState(selectedProfile,0,0):rowStates.get(previous);
        final boolean compare=isUrl&&!refresh&&compareFormats.isChecked();
        final String priorFormat=replace>=0?next.get(replace).format:"BASE";
        if(!refresh)compareFormats.setChecked(false);
        importing=true;info.setText(vpnRefresh?"Обновление через VPN…":refresh?"Обновление…":"Импорт…");refreshState();
        worker.execute(()->{
            long start=TestDiagnostics.now();
            TestDiagnostics.event((refresh?"REFRESH_START":"IMPORT_START")+" source="+(isUrl?"HTTPS":localFile!=null?"FILE":"PASTE"));
            String phase="FETCH";
            try(SubscriptionLease lease=isUrl?new SubscriptionLease(networkManager,initialNetwork,vpnSession):null) {
                String providerTitle="",providerFormat="PASTE";
                TestSubscriptions.ProviderInfo provider=TestSubscriptions.ProviderInfo.empty();
                TestProfiles.Result parsed;
                if(isUrl){
                    TestDiagnostics.event("SUBSCRIPTION_ROUTE mode="+(vpnRefresh?"VPN":"DIRECT"));
                    Selected response=compare?fetchBest(body,lease):fetchSelected(body,priorFormat,lease);
                    lease.requireCurrent();
                    providerTitle=response.title;providerFormat=response.format;parsed=response.parsed;provider=response.provider;
                }else{
                    String localBody=body;
                    if(localFile!=null){
                        phase="FILE";
                        localBody=TestLocalFile.read(getContentResolver(),localFile);
                        TestDiagnostics.event("FILE_READ_OK");
                    }
                    phase="PARSE";parsed=TestProfiles.parse(localBody);
                    TestProviderMetadata metadata=TestProviderMetadata.read(localBody,key->null,0);
                    providerTitle=metadata.title;provider=metadata.info;
                }
                phase="PARSE";
                TestDiagnostics.event("IMPORT_DETAIL "+parsed.report());
                if(parsed.profiles.isEmpty()&&!parsed.containsNamedRows()){phase="NO_SUPPORTED_PROFILES";throw new IOException();}
                if(replace>=0&&(parsed.losesLogicalRows(next.get(replace).result)||((parsed.skipped>0||parsed.capped||!providerFormat.equals(next.get(replace).format))&&parsed.profiles.size()<next.get(replace).result.profiles.size()))){
                    TestDiagnostics.elapsed("REFRESH_PRESERVED old="+next.get(replace).result.profiles.size()+" received="+parsed.profiles.size()+" previous="+next.get(replace).format+" incoming="+providerFormat,start);
                    runOnUiThread(()->{
                        if(isDestroyed())return;importing=false;
                        info.setText("Получен неполный список: "+parsed.profiles.size()+". Предыдущие серверы сохранены. Причины в журнале.");
                        refreshState();
                    });return;
                }
                int index=replace<0?next.size():replace;
                String fallback=replace>=0?next.get(replace).name:(isUrl?"Подписка ":"Список ")+(index+1);
                String title=TestSubscriptions.label(label,TestSubscriptions.label(providerTitle,fallback));
                TestSubscriptions.Group group=new TestSubscriptions.Group(title,isUrl?body:"",parsed,providerFormat,provider);
                if(replace>=0)group=group.withSort(next.get(replace).localSort);
                if(replace<0)next.add(group);else next.set(replace,group);
                int matched=previousChoice==null?-1:TestSelection.find(previous,previousChoice.selected,parsed);
                boolean selectionRemoved=previousChoice!=null&&previousChoice.selected>=0&&matched<0;
                if(lease!=null)lease.requireCurrent();
                phase="SAVE";
                long savedRevision=TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                TestPing.forget(previousSnapshot);TestHttpsBatch.forget(previousSnapshot);
                TestDiagnostics.elapsed("IMPORT_OK profiles="+parsed.profiles.size()+" skipped="+parsed.skipped+" groups="+next.size(),start);
                runOnUiThread(()->{
                    if(isDestroyed())return;importing=false;
                    if(previousChoice!=null)rowStates.put(parsed,new RowState(matched,Math.max(0,matched),0));
                    groups=next;catalogRevision=savedRevision;bindGroups(index);
                    input.setText("");groupName.setText("");
                    info.setText("Записей: "+parsed.rows.size()+" · доступно: "+parsed.profiles.size()+" · несовместимо: "+parsed.skipped+" · подписок: "+next.size()+(parsed.capped?" · список ограничен безопасным пределом "+TestProfiles.MAX_ROWS:"")+(parsed.skipped>0?"\nПричины указаны у записей.":"")+(selectionRemoved?"\nВыбранная запись изменилась или исчезла. Выберите сервер.":""));refreshState();
                });
            } catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            } catch(Exception e){
                TestDiagnostics.elapsed("IMPORT_FAILED phase="+phase+" category="+failureCategory(e),start);
                runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText(e instanceof TestLocalFile.InvalidFile?"Файл должен содержать конфигурацию UTF-8 до 4 МБ, а не ссылку HTTPS. Предыдущие подписки сохранены.":e instanceof FetchStatus&&((FetchStatus)e).restricted?restrictionMessage((FetchStatus)e):"Ошибка импорта или сохранения. Предыдущие подписки сохранены.");refreshState();});
            }
        });
    }
    private void confirmDelete(){
        int index=groupPicker.getSelectedItemPosition();if(index<0||index>=groups.size())return;
        TestSubscriptions.Group selected=groups.get(index);
        new AlertDialog.Builder(this).setTitle("Удалить выбранную подписку?").setMessage(selected.name)
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить",(dialog,which)->{
                if(index<groups.size()&&groups.get(index)==selected)deleteAt(index);
            }).show();
    }
    void deleteAt(int index){
        if(index<0||index>=groups.size()||importing||initializing||storageError||pingBusy())return;
        final long expectedRevision=catalogRevision;
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);String removedSnapshot=next.remove(index).snapshotId;
        importing=true;refreshState();
        worker.execute(()->{
            try{
                long savedRevision=TestSubscriptions.saveIfCurrent(this,next,expectedRevision);TestPing.forget(removedSnapshot);TestHttpsBatch.forget(removedSnapshot);TestDiagnostics.event("GROUP_DELETED groups="+next.size());
                runOnUiThread(()->{if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;bindGroups(Math.min(index,next.size()-1));info.setText("Подписок: "+groups.size());refreshState();});
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            }catch(Exception e){
                TestDiagnostics.event("GROUP_DELETE_FAILED");
                runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Не удалось удалить подписку.");refreshState();});
            }
        });
    }
    private void clearManualProbe(){
        TestManualProbe.Check previous=manualCheck;manualCheck=null;
        if(previous!=null)previous.cancel();
        manualResultSession=0;manualResultNetwork=null;probeStatus.setText("");
    }
    private void probeInternet(String method){
        if(!TestVpnService.active||manualCheck!=null)return;
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        TestManualProbe.Check check=TestManualProbe.begin(manager);
        if(check==null){probeStatus.setText("Защищённая HTTPS-проверка недоступна для текущего туннеля");return;}
        clearManualProbe();manualCheck=check;
        TestManualProbe.Task task=manualTaskForTest==null?TestManualProbe.defaultTask(method):manualTaskForTest;
        refreshState();if(manualCheck!=check)return;probeStatus.setText("Проверка интернета через VPN…");
        check.future=manualChecks.submit(()->{
            long start=TestDiagnostics.now();String display;
            TestDiagnostics.event("VPN_HTTPS_START method="+method);
            try{
                int code=task.run(check);
                if(!check.current(manager))throw new IllegalStateException();
                TestDiagnostics.elapsed("VPN_HTTPS_RESULT code="+code,start);
                display=code==204?"HTTPS доступен через VPN: "+(TestDiagnostics.now()-start)+" мс":"HTTPS ответ: "+code;
            }catch(Exception e){
                String category=check.cancelled.get()||e instanceof IllegalStateException?"VPN_CHANGED":failureCategory(e);
                TestDiagnostics.elapsed(("VPN_CHANGED".equals(category)?"VPN_HTTPS_CANCELLED":"VPN_HTTPS_FAILED")+" category="+category,start);
                display="HTTPS-проверка не прошла: "+category;
            }
            String result=display;
            runOnUiThread(()->{
                // Ignore old completions including a delayed callback after reconnect.
                if(isDestroyed()||manualCheck!=check)return;
                manualCheck=null;refreshState();
                if(check.current(manager)){
                    manualResultSession=check.session;manualResultNetwork=check.network;probeStatus.setText(result);
                }else probeStatus.setText("");
            });
        });
    }
    private static String failureCategory(Exception e){
        if(e instanceof FetchStatus)return ((FetchStatus)e).restricted?"PROVIDER_RESTRICTED_"+((FetchStatus)e).reason:"HTTP";
        if(e instanceof TestLocalFile.InvalidFile)return "INVALID_FILE";
        if(e instanceof java.net.UnknownHostException)return "DNS";
        if(e instanceof javax.net.ssl.SSLException)return "TLS";
        if(e instanceof java.net.SocketTimeoutException)return "TIMEOUT";
        if(e instanceof java.net.ConnectException)return "CONNECT";
        if(e instanceof SecurityException)return "PERMISSION";
        if(e instanceof org.json.JSONException)return "JSON";
        if(e instanceof IOException)return "IO";
        return "INVALID";
    }
    private void showLanSharing(){
        TestLanShare.Info info=TestVpnService.lanInfo();
        if(info!=null){showLanInfo(info);return;}
        if(lanStarting){Toast.makeText(this,"Раздача запускается…",Toast.LENGTH_SHORT).show();return;}
        if(!TestVpnService.lanAvailable()){
            new AlertDialog.Builder(this).setTitle("Раздача VPN · выключена")
                .setMessage("Сначала подключите VPN и дождитесь HTTPS-проверки. Раздача работает только через подтверждённый туннель с одним прокси-выходом, без цепочек и правил обхода. При остановке VPN или смене сети раздача отключается.")
                .setPositiveButton("Закрыть",null).show();return;
        }
        java.util.List<TestLanShare.Endpoint> endpoints=TestLanShare.endpoints(this);
        if(endpoints.isEmpty()){
            new AlertDialog.Builder(this).setTitle("Раздача VPN · выключена")
                .setMessage("Нет подходящего локального IPv4-адреса Wi-Fi или точки доступа. Подключите устройства к одной доверенной сети самостоятельно. Мобильный интерфейс не используется для входящих подключений.")
                .setPositiveButton("Закрыть",null).show();return;
        }
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setPadding(dp(20),dp(10),dp(20),dp(8));
        TextView warning=new TextView(this);warning.setText("Выберите локальный интерфейс. Только TCP через SOCKS5 или HTTP CONNECT с паролем. На втором телефоне нужно настроить прокси вручную. Это не прозрачная раздача всего телефона.\n\nЛогин и пароль передаются по локальной сети без шифрования: используйте только доверенный Wi-Fi/точку доступа. Не открывайте порт в интернет.");
        box.addView(warning,new LinearLayout.LayoutParams(-1,-2));
        Spinner choice=new Spinner(this,Spinner.MODE_DROPDOWN);
        java.util.ArrayList<String> labels=new java.util.ArrayList<>();for(TestLanShare.Endpoint e:endpoints)labels.add(e.label());
        ArrayAdapter<String> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,labels);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);choice.setAdapter(adapter);
        box.addView(choice,new LinearLayout.LayoutParams(-1,dp(52)));
        AlertDialog setup=new AlertDialog.Builder(this).setTitle("Раздача VPN · выключена").setView(box)
            .setNegativeButton("Отмена",null).setPositiveButton("Включить с паролем",(d,which)->{
                int index=choice.getSelectedItemPosition();
                if(index<0||index>=endpoints.size()||lanStarting)return;
                lanStarting=true;lanStartWanted.set(true);
                TestLanShare.Endpoint selected=endpoints.get(index);
                try{lanWorker.execute(()->{
                    boolean ok=lanStartWanted.get()&&TestVpnService.startLan(selected);
                    if(ok&&!lanStartWanted.get()){TestVpnService.stopLan();ok=false;}
                    final boolean started=ok;
                    runOnUiThread(()->{
                        if(isDestroyed())return;lanStarting=false;refreshState();
                        TestLanShare.Info live=TestVpnService.lanInfo();
                        if(started&&live!=null){if(visible)showLanInfo(live);}
                        else Toast.makeText(this,"Раздача не запущена: проверьте VPN и локальную сеть",Toast.LENGTH_LONG).show();
                    });
                });}catch(RejectedExecutionException ignored){lanStarting=false;}
            }).create();
        lanSetupDialog=setup;setup.setOnDismissListener(d->{if(lanSetupDialog==setup)lanSetupDialog=null;});
        setup.show();
    }
    // Package-private instrumentation accesses real displayed controls, not an
    // exported Intent or a direct server-start hook.
    AlertDialog lanSetupForFixture(){return lanSetupDialog;}
    AlertDialog lanInfoForFixture(){return lanInfoDialog;}
    private void showLanInfo(TestLanShare.Info info){
        if(lanInfoDialog!=null&&lanInfoDialog.isShowing())lanInfoDialog.dismiss();
        String message="На втором телефоне в настройках совместимого прокси-клиента:\n\n"
            +"SOCKS5 или HTTP CONNECT (TCP)\nАдрес: "+info.endpoint.address.getHostAddress()+"\nПорт: "+info.port+"\nЛогин: "+info.user+"\nПароль: "+info.password
            +"\n\nПароль действителен только до остановки. UDP не поддерживается. Только публичные адреса; локальные сети не проксируются. Не весь телефон автоматически использует прокси.\n\nИспользуйте доверенную Wi-Fi сеть: авторизация не шифруется.";
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Раздача VPN · включена").setMessage(message)
            .setNegativeButton("Отключить раздачу",(d,w)->{lanStartWanted.set(false);TestVpnService.stopLan();refreshState();})
            .setPositiveButton("Закрыть",null).create();
        if(dialog.getWindow()!=null)dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        lanInfoDialog=dialog;
        dialog.setOnDismissListener(d->{if(lanInfoDialog==dialog)lanInfoDialog=null;});
        dialog.show();
    }
    private AlertDialog networkSettingsDialog;
    private void showNetworkSettings(){
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(18),dp(8),dp(18),dp(8));
        CheckBox fragment=new CheckBox(this);fragment.setId(FRAGMENT_ID);
        fragment.setText("TLS-фрагментация");fragment.setChecked(TestVpnService.fragmentEnabled(this));
        content.addView(fragment);
        content.addView(label("Совместимые TLS-серверы: TCP, WS, gRPC, HTTPUpgrade (VLESS, VMess, Trojan); XHTTP (VLESS, явный режим TCP); VLESS TCP Vision/TLS и REALITY (Chrome). Изменение действует при следующем подключении.",13,MUTED));
        if(TestVpnService.active&&!TestVpnService.busy)
            content.addView(label(TestVpnService.fragmentActive()?"В текущем соединении: применяется":"В текущем соединении: не применяется",13,ACCENT));
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Настройки соединения").setView(content)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",(d,w)->{
                TestVpnService.setFragmentEnabled(this,fragment.isChecked());
            }).create();
        networkSettingsDialog=dialog;
        dialog.setOnDismissListener(d->{if(networkSettingsDialog==dialog)networkSettingsDialog=null;});
        dialog.show();
    }
    AlertDialog networkSettingsForFixture(){return networkSettingsDialog;}
    private void showLogs(){
        String snapshot=TestDiagnostics.snapshot();
        TextView log=label(snapshot,12,FG);log.setTextIsSelectable(true);
        ScrollView scroll=new ScrollView(this);scroll.addView(log);
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(12),0,dp(12),0);
        Button save=button("Сохранить TXT");content.addView(save);content.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Диагностика Vento Xray").setView(content)
            .setPositiveButton("Скопировать",(d,w)->{
                android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
                clipboard.setPrimaryClip(ClipData.newPlainText("Vento diagnostics",snapshot));
                Toast.makeText(this,"Журнал скопирован",Toast.LENGTH_SHORT).show();
            }).setNeutralButton("Очистить",(d,w)->TestDiagnostics.clear()).setNegativeButton("Закрыть",null).create();
        save.setOnClickListener(v->{dialog.dismiss();chooseLogDestination(snapshot);});
        dialog.show();
        if(dialog.getWindow()!=null)dialog.getWindow().setLayout(-1,Math.min(getResources().getDisplayMetrics().heightPixels*3/4,dp(620)));
    }
    private void chooseLogDestination(String snapshot){
        Intent picker=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("text/plain").putExtra(Intent.EXTRA_TITLE,"vento-diagnostics-"+TestDiagnostics.VERSION+".txt")
            .addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        pendingLogExport=snapshot;
        try{startActivityForResult(picker,EXPORT_LOG);}
        catch(ActivityNotFoundException e){pendingLogExport=null;Toast.makeText(this,"Нет системного сохранения файлов",Toast.LENGTH_SHORT).show();}
    }
    private void writeLog(android.net.Uri uri,String snapshot){
        logWriter.execute(()->{
            boolean ok=false;
            try{
                try(OutputStream stream=getContentResolver().openOutputStream(uri,"wt")){
                    if(stream==null)throw new IOException();
                    stream.write(snapshot.getBytes(StandardCharsets.UTF_8));stream.flush();
                }
                ok=true;
            }catch(Exception ignored){/* no filename, URI or exception contents in logs */}
            final boolean saved=ok;
            TestDiagnostics.event(saved?"LOG_EXPORT_OK":"LOG_EXPORT_FAILED");
            runOnUiThread(()->{if(!isDestroyed())Toast.makeText(this,saved?"Журнал сохранён":"Не удалось сохранить журнал",Toast.LENGTH_SHORT).show();});
        });
    }
    // Only the system picker result is simulated; the real URI writer is tested.
    void logResultForTest(String snapshot,android.net.Uri uri,boolean confirmed){
        pendingLogExport=snapshot;
        onActivityResult(EXPORT_LOG,confirmed?RESULT_OK:RESULT_CANCELED,new Intent().setData(uri));
    }
    private static final class Fetched {
        final String body,title;
        final TestSubscriptions.ProviderInfo provider;
        Fetched(String body,String title,TestSubscriptions.ProviderInfo provider){this.body=body;this.title=title;this.provider=provider;}
    }
    private static String noticeText(String header){
        if(header==null||header.length()>8192)return "";
        String value=header;
        if(value.regionMatches(true,0,"base64:",0,7)){
            try{value=new String(android.util.Base64.decode(value.substring(7),android.util.Base64.DEFAULT),StandardCharsets.UTF_8);}
            catch(IllegalArgumentException e){return "";}
        }
        value=value.replace("\r\n","\n").replace('\r','\n').replaceAll("[\\p{Cntrl}&&[^\n]]"," ").trim();
        if(value.length()>4096)return "";
        // Announcements are plain text. Never render pasted credentials/URLs as clickable links.
        return value.replaceAll("(?i)[a-z][a-z0-9+.-]*://\\S+","[ссылка]");
    }
    private String providerSummary(TestSubscriptions.ProviderInfo p){
        ArrayList<String> lines=new ArrayList<>(),account=new ArrayList<>(),update=new ArrayList<>();
        if(p.upload>=0&&p.download>=0&&p.upload<=Long.MAX_VALUE-p.download){
            String used=android.text.format.Formatter.formatFileSize(this,p.upload+p.download);
            account.add("Трафик: "+used+(p.total>0?" / "+android.text.format.Formatter.formatFileSize(this,p.total):""));
        }else if(p.total>0)account.add("Лимит: "+android.text.format.Formatter.formatFileSize(this,p.total));
        if(p.expire>0&&p.expire<=253402300799L)account.add("До: "+java.text.DateFormat.getDateInstance().format(new java.util.Date(p.expire*1000)));
        if(p.interval>0)update.add("Интервал: "+p.interval+" ч");
        if(p.received>0)update.add("Обновлено: "+java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,java.text.DateFormat.SHORT).format(new java.util.Date(p.received)));
        if(!account.isEmpty())lines.add(android.text.TextUtils.join(" · ",account));
        if(!update.isEmpty())lines.add(android.text.TextUtils.join(" · ",update));
        if(!p.description.isEmpty())lines.add(p.description);
        if(!p.notice.isEmpty())lines.add(p.notice);
        if(p.hasContacts())lines.add("Контакты провайдера");
        return android.text.TextUtils.join("\n",lines);
    }
    private void showProviderInfo(){
        if(currentGroup<0||currentGroup>=groups.size())return;
        TestSubscriptions.ProviderInfo p=groups.get(currentGroup).provider;
        AlertDialog.Builder dialog=new AlertDialog.Builder(this).setTitle("Информация провайдера")
            .setMessage(providerSummary(p)+(p.supportEmail.isEmpty()?"":"\nEmail поддержки: "+p.supportEmail)).setPositiveButton("Закрыть",null);
        if(p.hasContacts())dialog.setNeutralButton("Скопировать контакт",(d,w)->{
            ArrayList<String> labels=new ArrayList<>(),urls=new ArrayList<>();
            if(!p.supportUrl.isEmpty()){labels.add("Поддержка");urls.add(p.supportUrl);}
            if(!p.supportEmail.isEmpty()){labels.add("Email поддержки");urls.add(p.supportEmail);}
            if(!p.websiteUrl.isEmpty()){labels.add("Сайт");urls.add(p.websiteUrl);}
            if(!p.announceUrl.isEmpty()){labels.add("Объявление");urls.add(p.announceUrl);}
            new AlertDialog.Builder(this).setTitle("Выберите контакт")
                .setItems(labels.toArray(new String[0]),(choice,index)->{
                    android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
                    if(clipboard!=null){clipboard.setPrimaryClip(ClipData.newPlainText(labels.get(index),urls.get(index)));
                        Toast.makeText(this,"Контакт скопирован",Toast.LENGTH_SHORT).show();}
                }).setNegativeButton("Отмена",null).show();
        });
        dialog.show();
    }
    private static final class Selected {
        final TestProfiles.Result parsed;
        final String title,format;
        final TestSubscriptions.ProviderInfo provider;
        Selected(TestProfiles.Result parsed,String title,String format,TestSubscriptions.ProviderInfo provider){this.parsed=parsed;this.title=title;this.format=format;this.provider=provider;}
    }
    private static final class FetchStatus extends IOException {
        final int code;
        final boolean restricted;
        final String reason;
        FetchStatus(int code,boolean restricted,String reason){this.code=code;this.restricted=restricted;this.reason=reason;}
    }
    private static String alternateFormatUrl(String address,String suffix)throws Exception {
        URL url=new URL(address);
        String path=url.getPath();
        if(path==null||path.isEmpty()||"/".equals(path))return null;
        while(path.endsWith("/")&&path.length()>1)path=path.substring(0,path.length()-1);
        String last=path.substring(path.lastIndexOf('/')+1).toLowerCase(java.util.Locale.ROOT);
        if(java.util.Arrays.asList("json","v2ray-json","singbox","mihomo","clash","stash").contains(last))return null;
        return new URL(url.getProtocol(),url.getHost(),url.getPort(),path+"/"+suffix+(url.getQuery()==null?"":"?"+url.getQuery())).toString();
    }
    // Refresh only the exact previously accepted provider format. An unavailable
    // format never fans out to other endpoints or overwrites the saved list.
    private Selected fetchSelected(String address,String priorFormat,SubscriptionLease lease)throws Exception {
        String format="XRAY_JSON".equals(priorFormat)||"SINGBOX_JSON".equals(priorFormat)?priorFormat:"BASE";
        String request=address;
        if(!"BASE".equals(format)){
            request=alternateFormatUrl(address,"XRAY_JSON".equals(format)?"json":"singbox");
            if(request==null)throw new IOException("Stored format path unavailable");
        }
        TestDiagnostics.event("FORMAT_SINGLE source="+format);
        Fetched response=fetch(request,!"BASE".equals(format),lease);
        TestProfiles.Result parsed=TestProfiles.parse(response.body);
        TestDiagnostics.event("FORMAT_SELECTED source="+format+" accepted="+parsed.profiles.size());
        return new Selected(parsed,response.title,format,response.provider);
    }
    private Selected fetchBest(String address,SubscriptionLease lease)throws Exception {
        // Public format URL only: same provider, same subscription token, same Vento identity.
        // Never imitate Happ/INCY, manufacture hardware IDs, combine two responses, or retry denial.
        Fetched normal=fetch(address,false,lease);
        TestProfiles.Result base;
        try{base=TestProfiles.parse(normal.body);}
        catch(Exception e){base=new TestProfiles.Result();base.skip("","MALFORMED");}
        TestDiagnostics.event("FORMAT_BASE "+base.report());
        Selected winner=new Selected(base,normal.title,"BASE",normal.provider);String selected="BASE";
        for(String suffix:new String[]{"json","singbox"}){
            String alternate=alternateFormatUrl(address,suffix);
            if(alternate==null)break;
            String format="json".equals(suffix)?"XRAY_JSON":"SINGBOX_JSON";
            try{
                Fetched json=fetch(alternate,true,lease);
                TestProfiles.Result other=TestProfiles.parse(json.body);
                TestDiagnostics.event("FORMAT_"+format+" "+other.report());
                // Keep one coherent response; a format with fewer accepted entries is never preferred.
                // At a tie, keep the original format unless another coherent response has more named logical entries.
                if(other.preferredOver(winner.parsed)){
                    winner=new Selected(other,json.title.isEmpty()?normal.title:json.title,format,json.provider);selected=format;
                }
            }catch(FetchStatus e){
                TestDiagnostics.event("FORMAT_"+format+"_UNAVAILABLE code="+e.code+" restricted="+(e.restricted?1:0)+" reason="+e.reason);
                if(e.restricted)throw e;
                if(!(e.code==404||e.code==406)){
                    if(winner.parsed.profiles.isEmpty())throw e;
                    break;
                }
            }catch(Exception e){
                TestDiagnostics.event("FORMAT_"+format+"_FAILED category="+failureCategory(e));
                // No repeated network requests after a transport failure.
                if(e instanceof IOException){
                    if(winner.parsed.profiles.isEmpty())throw e;
                    break;
                }
            }
        }
        TestDiagnostics.event("FORMAT_SELECTED source="+selected+" accepted="+winner.parsed.profiles.size());
        return winner;
    }
    private static boolean deviceLimitNotice(String value){
        String n=value.toLowerCase(java.util.Locale.ROOT).replace('ё','е');
        boolean devices=n.contains("устройств")||n.contains("device");
        boolean limit=n.contains("лимит")||n.contains("максимальн")||n.contains("limit")||n.contains("maximum")||n.contains("max devices");
        boolean reached=n.contains("достиг")||n.contains("превыш")||n.contains("исчерпан")||n.contains("reached")||n.contains("exceeded")||n.contains("exhausted");
        return n.contains("too many devices")||(devices&&limit&&reached);
    }
    private static String restrictionMessage(FetchStatus failure){
        if("HWID_REQUIRED".equals(failure.reason))return "Провайдер требует идентификатор устройства. Подписки сохранены.";
        if("DEVICE_LIMIT".equals(failure.reason))return "Лимит устройств у провайдера достигнут. Управляйте устройствами в личном кабинете. Подписки сохранены.";
        return "Провайдер ограничил загрузку подписки. Причина в журнале. Старые подписки сохранены.";
    }
    // Android ID is scoped to signing key, user and device. Derive a stable per-origin
    // identifier; no IMEI, serial number, external client identity, or rotating IDs.
    static String providerHwid(Context context,URL origin)throws Exception {
        String androidId=android.provider.Settings.Secure.getString(context.getContentResolver(),android.provider.Settings.Secure.ANDROID_ID);
        if(androidId==null||androidId.isEmpty())throw new IOException("Device identity unavailable");
        int port=origin.getPort()==-1?443:origin.getPort();
        String scoped="vento-xraylab-device-v1\0"+origin.getHost().toLowerCase(java.util.Locale.ROOT)+":"+port+"\0"+androidId;
        byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(scoped.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex=new StringBuilder(64);
        for(byte b:digest){hex.append(Character.forDigit((b>>>4)&15,16));hex.append(Character.forDigit(b&15,16));}
        return hex.toString();
    }
    private static int effectivePort(URL url){return url.getPort()<0?443:url.getPort();}
    private static boolean flagged(String value){return value!=null&&("true".equalsIgnoreCase(value.trim())||"1".equals(value.trim()));}
    private Fetched fetch(String address,boolean jsonFormat,SubscriptionLease lease) throws Exception {
        URL original=new URL(address),current=original;
        if(!"https".equals(original.getProtocol()) || original.getUserInfo()!=null)throw new IOException();
        String hwid=providerHwid(this,original);
        for(int count=0;count<=3;count++){
            HttpsURLConnection conn=lease.open(current);
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(12000);conn.setReadTimeout(12000);
            conn.setRequestProperty("User-Agent","Vento-Xray-Test/"+TestDiagnostics.VERSION);conn.setRequestProperty("x-hwid",hwid);conn.setRequestProperty("x-device-os","Android");conn.setRequestProperty("x-ver-os",Build.VERSION.RELEASE);conn.setRequestProperty("Accept",jsonFormat?"application/json, text/plain;q=0.8, */*;q=0.1":"application/json, application/x-yaml, text/plain, */*;q=0.1");
            try {
                lease.requireCurrent();int code=conn.getResponseCode();lease.requireCurrent();TestDiagnostics.event("FETCH_HTTP code="+code+" hop="+count);
                if(flagged(conn.getHeaderField("x-hwid-max-devices-reached"))||flagged(conn.getHeaderField("x-hwid-limit")))
                    throw new FetchStatus(code,true,"DEVICE_LIMIT");
                if(flagged(conn.getHeaderField("x-hwid-not-supported")))throw new FetchStatus(code,true,"HWID_REQUIRED");
                for(String header:new String[]{"announce","sub-info-text","device-limit-message","x-device-limit-message"}){
                    String value=conn.getHeaderField(header);
                    if(value!=null&&(deviceLimitNotice(value)||deviceLimitNotice(noticeText(value))))throw new FetchStatus(code,true,"NOTICE_HEADER");
                }
                if(code>=300&&code<400){
                    String location=conn.getHeaderField("Location");if(location==null)throw new IOException();
                    URL next=new URL(current,location);
                    if(!"https".equals(next.getProtocol())||!original.getHost().equalsIgnoreCase(next.getHost())||next.getUserInfo()!=null||effectivePort(next)!=effectivePort(original))throw new IOException();
                    current=next;continue;
                }
                if(code!=200)throw new FetchStatus(code,code==401||code==403||code==429,"HTTP_"+code);
                try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[8192];int n;
                    while((n=in.read(buffer))!=-1){lease.requireCurrent();if(out.size()+n>TestProfiles.MAX_INPUT)throw new IOException();out.write(buffer,0,n);}
                    lease.requireCurrent();
                    TestDiagnostics.event("FETCH_BYTES count="+out.size());
                    String body=out.toString("UTF-8");
                    // Device-limit notices may be plain or Base64; do not make another request when denied.
                    if(body.length()<=8192){
                        String decoded=body;
                        if(!body.contains("://"))try{decoded=new String(android.util.Base64.decode(body.trim(),android.util.Base64.DEFAULT),StandardCharsets.UTF_8);}catch(IllegalArgumentException ignored){}
                        if(deviceLimitNotice(body)||deviceLimitNotice(decoded))throw new FetchStatus(code,true,"NOTICE_BODY");
                    }
                    TestProviderMetadata metadata=TestProviderMetadata.read(body,conn::getHeaderField,System.currentTimeMillis());
                    return new Fetched(body,metadata.title,metadata.info);
                }
            } finally {lease.release(conn);}
        }
        throw new IOException();
    }
    private void showAndroidProtection(){
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        boolean ready=TestVpnService.protectedReady(manager);
        String state=ready?"Системная блокировка и текущий TUN подтверждены. Это не проверка доступности Интернета.":TestVpnService.lockdownConfirmed()?"Системная блокировка включена, но текущий TUN не подтверждён.":"Системная блокировка не подтверждена. Без неё ранее открытые соединения могут идти мимо VPN даже после запуска TUN.";
        new AlertDialog.Builder(this).setTitle("Защита Android при обрыве")
            .setMessage(state+"\nПервую настройку рекомендуется выполнять при уже запущенном TUN, без чувствительных сетевых операций. Откройте настройки Vento Xray TEST и включите «Всегда включённый VPN» и «Блокировать соединения без VPN». Android может перезапустить VPN. До подтверждения обоих условий старые IPv6-сокеты могут передавать данные напрямую. Вернитесь в Vento и проверьте статус; при необходимости подключитесь снова. После перезагрузки до ручного выбора сервера интернет может быть заблокирован. Для обычной сети отключите блокировку в Android.")
            .setPositiveButton("Настройки Android",(d,w)->{
                try{startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));}
                catch(ActivityNotFoundException e){Toast.makeText(this,"Откройте настройки VPN вручную",Toast.LENGTH_SHORT).show();}
            }).setNegativeButton("Закрыть",null).show();
    }
    private void showLicenses(){
        String text="GPL-3.0 Vento test source. libXray MIT, Xray / REALITY MPL-2.0, juju/ratelimit LGPL-3.0 с исключением, SnakeYAML 2.4 Apache-2.0 (лицензия в APK).\n\n"
            +"Исходники: https://github.com/wolf8711/Vento/tree/experiment/xray-android-031-lan-core-watch\n"
            +"Xray: https://github.com/XTLS/Xray-core/tree/cb0b20ee851d\n"
            +"libXray: https://github.com/XTLS/libXray/tree/6088b4e52f1e65f3e708c4db1ab9998d23fe2d2e\n"
            +"Лицензии: https://github.com/wolf8711/Vento/blob/experiment/xray-android-031-lan-core-watch/docs/XRAY_ANDROID_FEASIBILITY_AUDIT.md";
        new AlertDialog.Builder(this).setTitle("О версии").setMessage(text).setPositiveButton("Закрыть",null).show();
    }
}

