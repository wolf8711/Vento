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
import org.vento.xraylab.TestSubscriptionFetch.Selected;
import org.vento.xraylab.TestSubscriptionFetch.FetchStatus;
import static org.vento.xraylab.TestSubscriptionFetch.failureCategory;

public final class TestActivity extends Activity {
    private static final int VPN_PERMISSION=45, OPEN_FILE=46, EXPORT_LOG=47;
    static final int REFRESH_ENABLED_ID=0x7000001b,REFRESH_INTERVAL_ID=0x7000001c, SOURCE_REFRESH_ID=0x7000001d, SOURCE_REFRESH_CHECK_ID=0x7000001e,SOURCE_REFRESH_MINIMUM_ID=0x7000001f,EXPIRY_ENABLED_ID=0x70000020,EXPIRY_LEAD_ID=0x70000021;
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
    private Button load, connect, updateGroup, deleteGroup, probe,probeHead,ping,auto,sourceRefresh;
    private AlertDialog sourceRefreshDialog;
    AlertDialog sourceRefreshDialogForFixture(){return sourceRefreshDialog;}
    private TextView pingInfo;
    private TestPing.Check pingCheck;
    private boolean pingCancelled;
    private TestHttpsBatch.Check httpsCheck;
    private String globalPingMethod="TCP"; // direct ICMP is display-only, never AUTO ranking
    private static final String PING_PREFERENCES="ping-settings",PING_METHOD="method";
    private String loadPingMethod(){
        try{
            String saved=getSharedPreferences(PING_PREFERENCES,MODE_PRIVATE).getString(PING_METHOD,"TCP");
            String valid=TestSubscriptions.Group.validPingMethod(saved);
            if(!valid.isEmpty())return valid;
        }catch(ClassCastException ignored){} // legacy/corrupt preference falls back to TCP
        return "TCP";
    }
    private void savePingMethod(){
        getSharedPreferences(PING_PREFERENCES,MODE_PRIVATE).edit().putString(PING_METHOD,globalPingMethod).apply();
    }
    private Button pingMode;
    private AlertDialog pingModeDialog,pingLimitsDialog,sourcePingDialog;
    AlertDialog sourcePingDialogForFixture(){return sourcePingDialog;}
    static final int PING_TCP_TIMEOUT_ID=0x7000002d,PING_HTTPS_TIMEOUT_ID=0x7000002e,PING_BUDGET_ID=0x7000002f;
    AlertDialog pingLimitsDialogForFixture(){return pingLimitsDialog;}
    String httpsFixtureCertForTest; // same-package disposable instrumentation only; no intent or subscription input
    AlertDialog pingModeDialogForFixture(){return pingModeDialog;}
    private boolean pingBusy(){return pingCheck!=null||httpsCheck!=null;}
    private String effectivePingChoice(){
        if(currentGroup>=0&&currentGroup<groups.size()){
            String value=groups.get(currentGroup).sourcePingMethod;
            if(!value.isEmpty())return value;
        }
        return globalPingMethod;
    }
    private TestHttpsProbe.Method effectivePingMethod(){
        String value=effectivePingChoice();
        if("GET".equals(value))return TestHttpsProbe.Method.GET;
        if("HEAD".equals(value))return TestHttpsProbe.Method.HEAD;
        return null;
    }
    private TestPing.Method directPingMethod(){return "ICMP".equals(effectivePingChoice())?TestPing.Method.ICMP:TestPing.Method.TCP;}
    private String pingMethodName(){TestHttpsProbe.Method effective=effectivePingMethod();return effective==null?directPingMethod().name():"HTTPS "+effective.name();}
    private TestHttpsBatch.Batch cachedHttps(){return TestHttpsBatch.cached(currentSnapshot(),effectivePingMethod());}
    private void cancelPing(){pingCancelled=true;if(pingCheck!=null)pingCheck.cancel();if(httpsCheck!=null)httpsCheck.cancel();}
    private void stopPingExplicitly(){pingCancelled=true;if(pingCheck!=null)pingCheck.cancelExplicit();if(httpsCheck!=null)httpsCheck.cancelExplicit();}

    // Only the exact immutable group snapshot can restore fresh TCP measurements.
    private String currentSnapshot(){
        return currentGroup>=0&&currentGroup<groups.size()&&groups.get(currentGroup).result==imported
            ?groups.get(currentGroup).snapshotId:null;
    }
    // AUTO consumes only a TCP sample, irrespective of display choices.
    private TestPing.Batch cachedPing(){return TestPing.cached(currentSnapshot());}
    private TestPing.Batch cachedDirectPing(){return TestPing.cached(currentSnapshot(),directPingMethod());}
    private Network displayNetwork;
    private ServerAdapter serverAdapter;
    private ConnectivityManager.NetworkCallback networkCallback;
    private final Handler mainHandler=new Handler(Looper.getMainLooper());
    private final Runnable sessionTick=()->{showSession();showProtectionState();};
    private final Runnable expiryTick=()->refreshExpiryDisplay();
    private void refreshExpiryDisplay(){
        mainHandler.removeCallbacks(expiryTick);
        if(!visible||isDestroyed()||providerInfo==null)return;
        if(currentGroup>=0&&currentGroup<groups.size()){
            String details=providerSummary(groups.get(currentGroup).provider);
            if(!details.contentEquals(providerInfo.getText()))providerInfo.setText(details);
            providerInfo.setVisibility(details.isEmpty()?View.GONE:View.VISIBLE);
        }
        mainHandler.postDelayed(expiryTick,60000);
    }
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
    private boolean importing,scheduledCatalogDirty;
    private final Runnable scheduledCatalogListener=()->mainHandler.post(()->{
        if(isDestroyed())return;scheduledCatalogDirty=true;refreshState();
    });
    private void maybeReloadScheduled(){
        if(!visible||!scheduledCatalogDirty||initializing||importing||pingBusy())return;
        if(catalogRevision==TestSubscriptions.currentRevision()){scheduledCatalogDirty=false;return;}
        scheduledCatalogDirty=false;initializing=true;restoreGroups(false);
    }
    private final BroadcastReceiver receiver=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){refreshState();}
    };
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        globalPingMethod=loadPingMethod();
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
        row.addView(deleteGroup,new LinearLayout.LayoutParams(0,dp(44),1));
        sourceRefresh=button("⚙");sourceRefresh.setId(SOURCE_REFRESH_ID);sourceRefresh.setContentDescription("Автообновление выбранной подписки");
        sourceRefresh.setOnClickListener(v->chooseSourceRefresh());row.addView(sourceRefresh,new LinearLayout.LayoutParams(dp(42),dp(44)));page.addView(row);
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
            if(!TestVpnService.active&&!TestVpnService.busy&&!importing&&!initializing&&!pingBusy()){
                int original=serverAdapter.originalPosition(position);
                if(original>=0&&original<imported.rows.size()&&imported.rows.get(original).selector!=null)chooseSelector(original);
                else selectProfile(original,false);
            }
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
    private AlertDialog selectorDialog;
    AlertDialog selectorForFixture(){return selectorDialog;}
    private void chooseSelector(int index){
        if(TestVpnService.active||TestVpnService.busy||importing||initializing||storageError||pingBusy()
            ||currentGroup<0||currentGroup>=groups.size()||index<0||index>=imported.rows.size())return;
        final TestSubscriptions.Group group=groups.get(currentGroup);final TestProfiles.Row row=imported.rows.get(index);
        if(row.selector==null||group.result!=imported)return;
        if(selectorDialog!=null&&selectorDialog.isShowing())return;
        String[] options=row.selector.names.toArray(new String[0]);final int[] choice={row.memberIndex};
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(row.name)
            .setSingleChoiceItems(options,choice[0],(d,w)->{
                choice[0]=w;((AlertDialog)d).getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
            }).setNegativeButton("Отмена",null).setPositiveButton("Выбрать",(d,w)->saveSelectorChoice(group,index,row,choice[0])).create();
        selectorDialog=dialog;dialog.setOnDismissListener(d->{if(selectorDialog==dialog)selectorDialog=null;});
        dialog.show();dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(choice[0]>=0);
    }
    private void saveSelectorChoice(TestSubscriptions.Group group,int rowIndex,TestProfiles.Row row,int choice){
        if(TestVpnService.active||TestVpnService.busy||importing||initializing||storageError||pingBusy()
            ||currentGroup<0||currentGroup>=groups.size()||groups.get(currentGroup)!=group||group.result!=imported
            ||rowIndex<0||rowIndex>=imported.rows.size()||imported.rows.get(rowIndex)!=row
            ||row.selector==null||choice<0||choice>=row.selector.names.size())return;
        if(choice==row.memberIndex){selectProfile(rowIndex,true);return;}
        final int groupIndex=currentGroup;final long expectedRevision=catalogRevision;
        final TestProfiles.Result replacement=group.result.withChoice(rowIndex,choice);
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);next.set(groupIndex,group.withResult(replacement));
        importing=true;refreshState();
        worker.execute(()->{
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(group.snapshotId);
            try{
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });
                TestPing.forget(group.snapshotId);TestHttpsBatch.forget(group.snapshotId);
                runOnUiThread(()->{
                    if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;
                    rowStates.put(replacement,new RowState(rowIndex,rowIndex,0));bindGroups(groupIndex);selectProfile(rowIndex,true);
                    info.setText("Сервер группы выбран.");refreshState();
                });
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);}
            catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Не удалось сохранить выбор группы.");refreshState();});}
            finally{TestRefreshOwnership.SHARED.finish(permit);}
        });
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
        synchronized(TestSelection.class){
            if(prefs.getInt("group",-1)==currentGroup&&prefs.getInt("row",-1)==selectedProfile
                    &&key.equals(prefs.getString("key",""))&&snapshot.equals(prefs.getString("snapshot","")))return;
            prefs.edit().putInt("group",currentGroup).putInt("row",selectedProfile)
                .putString("key",key).putString("snapshot",snapshot).apply();
        }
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
    @Override protected void onResume(){super.onResume();tileResumed=true;applyTile();refreshExpiryDisplay();}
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
        TestRefreshEvents.add(scheduledCatalogListener);
        if(catalogRevision>=0&&catalogRevision!=TestSubscriptions.currentRevision())scheduledCatalogDirty=true;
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
        visible=false;TestRefreshEvents.remove(scheduledCatalogListener);closeTraffic();
        clearManualProbe();
        if(pingBusy())cancelPing();
        if(networkCallback!=null){getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkCallback);networkCallback=null;}
        mainHandler.removeCallbacks(expirePing);mainHandler.removeCallbacks(sessionTick);mainHandler.removeCallbacks(expiryTick);
        unregisterReceiver(receiver);super.onStop();
    }
    @Override protected void onDestroy(){closeTraffic();mainHandler.removeCallbacks(expiryTick);lanStartWanted.set(false);lanWorker.shutdownNow();if(lanInfoDialog!=null)lanInfoDialog.dismiss();if(lanSetupDialog!=null)lanSetupDialog.dismiss();if(networkSettingsDialog!=null)networkSettingsDialog.dismiss();if(appRoutingDialog!=null)appRoutingDialog.dismiss();if(sourceRefreshDialog!=null)sourceRefreshDialog.dismiss();if(selectorDialog!=null)selectorDialog.dismiss();if(pingModeDialog!=null)pingModeDialog.dismiss();if(sourcePingDialog!=null)sourcePingDialog.dismiss();if(pingLimitsDialog!=null)pingLimitsDialog.dismiss();if(pingBusy())cancelPing();clearManualProbe();manualChecks.shutdownNow();logWriter.shutdownNow();pendingLogExport=null;worker.shutdownNow();super.onDestroy();}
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
        maybeReloadScheduled();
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
        sourceRefresh.setEnabled(!busy&&!importing&&!initializing&&!storageError&&!pingBusy()&&chosen&&!groups.get(index).url.isEmpty());
        TestHttpsProbe.Method effective=effectivePingMethod();
        ping.setText(!pingBusy()?(effective==null?"Пинг "+directPingMethod().name():"Пинг "+effective.name()):"Остановить пинг");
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
        final int oldIndex=currentGroup,oldRow=selectedProfile;
        final TestProfiles.Result oldRows=imported;
        final String oldKey=oldIndex>=0&&oldIndex<groups.size()?groupKey(groups.get(oldIndex)):"";
        final String oldSnapshot=oldIndex>=0&&oldIndex<groups.size()?groups.get(oldIndex).snapshotId:"";
        worker.execute(()->{
            long start=TestDiagnostics.now();
            try{
                TestSubscriptions.Snapshot snapshot=TestSubscriptions.snapshot(this);
                ArrayList<TestSubscriptions.Group> restored=snapshot.groups;
                final int mapped=oldIndex>=0&&oldIndex<restored.size()&&oldKey.equals(groupKey(restored.get(oldIndex)))
                    ?TestSelection.find(oldRows,oldRow,restored.get(oldIndex).result):-1;
                TestDiagnostics.elapsed("STORE_LOAD groups="+restored.size(),start);
                runOnUiThread(()->{
                    if(isDestroyed())return;
                    if(snapshot.revision!=TestSubscriptions.currentRevision()){
                        // A newer completion arrived during load. Do not publish an obsolete selection.
                        restoreGroups(conflict);return;
                    }
                    storageError=false;groups=restored;catalogRevision=snapshot.revision;
                    android.content.SharedPreferences prefs=getSharedPreferences("ui-selection",MODE_PRIVATE);
                    int saved=prefs.getInt("group",-1),savedRow=prefs.getInt("row",-1);
                    boolean valid=saved>=0&&saved<groups.size()&&groupKey(groups.get(saved)).equals(prefs.getString("key",""));
                    if(valid){
                        TestSubscriptions.Group group=groups.get(saved);
                        String savedSnapshot=prefs.getString("snapshot","");
                        // Historic clients stored only group/key/row. The key must
                        // already match, the legacy snapshot field must be absent
                        // (not stale or empty), and no schedule may be active.
                        // Bind the legacy row to the loaded snapshot exactly once.
                        boolean legacy=oldIndex<0&&!prefs.contains("snapshot")
                            &&!TestRefreshSchedule.read(this).enabled&&!TestRefreshSchedule.saving();
                        int resolved=group.snapshotId.equals(savedSnapshot)||legacy?savedRow
                            :saved==oldIndex&&savedRow==oldRow&&oldKey.equals(groupKey(group))
                                &&oldSnapshot.equals(savedSnapshot)?mapped:-1;
                        if(resolved<0||resolved>=group.result.rows.size())resolved=-1;
                        if(legacy&&resolved>=0)TestDiagnostics.event("STORE_SELECTION_LEGACY_MIGRATED");
                        else if(!legacy&&!group.snapshotId.equals(savedSnapshot)&&resolved<0)
                            TestDiagnostics.event("STORE_SELECTION_STALE_REJECTED");
                        rowStates.put(group.result,new RowState(resolved,Math.max(0,resolved),0));
                    }
                    // Restore before publishing prefs; no temporary selection of a wrong first row.
                    bindGroups(valid?saved:groups.size()-1);
                    initializing=false;
                    scheduledCatalogDirty=scheduledCatalogDirty&&catalogRevision!=TestSubscriptions.currentRevision();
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
    private void chooseSourceRefresh(){
        if(sourceRefresh==null||!sourceRefresh.isEnabled()||currentGroup<0||currentGroup>=groups.size())return;
        final TestSubscriptions.Group group=groups.get(currentGroup);
        if(group.url.isEmpty())return;
        CheckBox option=new CheckBox(this);option.setId(SOURCE_REFRESH_CHECK_ID);
        option.setText("Разрешить автообновление этой подписки");option.setChecked(group.autoRefresh);
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(20),dp(8),dp(20),dp(8));
        content.addView(option);
        content.addView(label("Не чаще чем",13,FG));
        Spinner minimum=new Spinner(this,Spinner.MODE_DROPDOWN);minimum.setId(SOURCE_REFRESH_MINIMUM_ID);
        ArrayAdapter<String> choices=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,
            new String[]{"Общее расписание","30 мин","1 час","2 часа","6 часов","12 часов","24 часа"});
        choices.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        minimum.setAdapter(choices);minimum.setSelection(TestRefreshTiming.sourceChoice(group.refreshMinimumMs));
        content.addView(minimum,new LinearLayout.LayoutParams(-1,dp(42)));
        content.addView(label("Общее расписание и интервал провайдера остаются минимальным ограничением. Ручное обновление доступно независимо.",12,MUTED));
        sourceRefreshDialog=new AlertDialog.Builder(this).setTitle("Автообновление подписки").setView(content)
            .setPositiveButton("Сохранить",(d,w)->saveSourceRefresh(group,option.isChecked(),TestRefreshTiming.SOURCE_MINIMUMS[Math.max(0,minimum.getSelectedItemPosition())])).setNegativeButton("Отмена",null).show();
    }
    private void saveSourceRefresh(TestSubscriptions.Group group,boolean enabled,long requestedMinimum){
        final long minimum=TestRefreshTiming.sourceMinimum(requestedMinimum);
        if(TestVpnService.busy||importing||initializing||storageError||pingBusy()||currentGroup<0||currentGroup>=groups.size()
                ||groups.get(currentGroup)!=group||group.url.isEmpty()||(group.autoRefresh==enabled&&group.refreshMinimumMs==minimum))return;
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);
        next.set(currentGroup,group.withRefreshSettings(enabled,minimum));
        final long expectedRevision=catalogRevision;
        importing=true;refreshState();
        worker.execute(()->{
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(group.snapshotId);
            try{
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });
                TestRefreshEvents.changed();
                runOnUiThread(()->{
                    if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;
                    info.setText(enabled?"Расписание подписки сохранено.":"Автообновление отключено для подписки.");refreshState();
                });
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);}
            catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Не удалось сохранить автообновление.");refreshState();});}
            finally{TestRefreshOwnership.SHARED.finish(permit);}
        });
    }
    private void saveSort(TestSubscriptions.Group group,String value){
        if(TestVpnService.active||TestVpnService.busy||importing||initializing||storageError||pingBusy()||currentGroup<0||currentGroup>=groups.size()||groups.get(currentGroup)!=group)return;
        if(group.localSort.equals(value))return;
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);
        next.set(currentGroup,group.withSort(value));
        final long expectedRevision=catalogRevision;
        importing=true;refreshState();
        worker.execute(()->{
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(group.snapshotId);
            try{
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });
                runOnUiThread(()->{
                    if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;refreshCatalogOrder();refreshState();
                });
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            }catch(Exception e){
                runOnUiThread(()->{
                    if(isDestroyed())return;importing=false;info.setText("Не удалось сохранить сортировку.");refreshState();
                });
            }finally{TestRefreshOwnership.SHARED.finish(permit);}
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
            TestPing.Batch batch=cachedDirectPing();
            boolean valid=batch!=null&&batch.network.equals(displayNetwork);
            TestHttpsBatch.Batch https=cachedHttps();
            boolean httpsValid=https!=null&&https.network.equals(displayNetwork);
            positions.clear();
            for(int i:TestCatalogSort.positions(rows,effectiveSort(),row->{
                if(effectivePingMethod()!=null){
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
            holder.subtitle.setText(marker?"Раздел провайдера":row.selector!=null?(row.memberIndex<0?"Выберите сервер группы":("Выбран: "+row.selector.names.get(row.memberIndex)))+" · "+row.selector.names.size()+" узлов":row.profile!=null?row.profile.description:row.protocol+" · "+TestProfiles.reasonLabel(row.reason));
            holder.subtitle.setTextColor(row.profile==null&&!marker?0xffdba66c:MUTED);
            holder.line.setBackground(chosen?holder.outline:null);
            holder.latency.setText("");holder.latency.setTextColor(MUTED);
            TestPing.Batch cached=cachedDirectPing();
            if(!marker&&effectivePingMethod()!=null){
                TestHttpsBatch.Batch batch=cachedHttps();
                TestHttpsBatch.Measurement measured=batch!=null&&batch.network.equals(displayNetwork)?batch.lookup(originalPosition(position)):null;
                if(measured!=null){
                    holder.latency.setText(measured.result.ok?measured.result.ms+" мс · "+effectivePingMethod().name():"Нет ответа · "+effectivePingMethod().name());
                    holder.latency.setTextColor(measured.result.ok?ACCENT:0xffdba66c);
                }else if(TestHttpsBatch.serialized(row)==null)holder.latency.setText(effectivePingMethod().name()+" —");
            }else if(!marker&&cached!=null&&cached.network.equals(displayNetwork)){
                TestPing.Measurement measured=cached.lookup(row);
                if(measured!=null){
                    holder.latency.setText(measured.ms>0?measured.ms+" мс · "+directPingMethod().name():"Нет ответа · "+directPingMethod().name());
                    holder.latency.setTextColor(measured.ms<0?0xffdba66c:measured.ms<=120?0xff6ed8a3:measured.ms<=250?0xffddbc73:MUTED);
                }else if(row.profile!=null&&TestPing.endpoint(row,directPingMethod())==null)holder.latency.setText(directPingMethod().name()+" —");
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
        if(effectivePingMethod()!=null){
            TestHttpsBatch.Batch b=cachedHttps();
            TestHttpsBatch.Measurement m=b!=null&&b.network.equals(displayNetwork)?b.lookup(position):null;
            return row+" · HTTPS "+effectivePingMethod().name()+" "+(m!=null?(m.result.ok?m.result.ms+" мс":"не подтверждён"):TestHttpsBatch.serialized(row)==null?"не применим":"не проверен");
        }
        TestPing.Batch cached=cachedDirectPing();
        if(cached==null||!cached.network.equals(displayNetwork))return row.toString();
        TestPing.Measurement measured=cached.lookup(row);
        if(measured!=null)return row+" · "+directPingMethod().name()+" "+(measured.ms>0?measured.ms+" мс":"нет ответа");
        if(row.profile!=null&&TestPing.endpoint(row,directPingMethod())==null)return row+" · "+directPingMethod().name()+" не применим";
        return row.toString();
    }
    private void showPingSummary(){
        mainHandler.removeCallbacks(expirePing);
        if(effectivePingMethod()!=null){showHttpsSummary();return;}
        TestPing.Batch batch=cachedDirectPing();
        if(batch==null||!batch.network.equals(displayNetwork)){
            pingInfo.setText(directPingMethod()==TestPing.Method.ICMP?"ICMP IPv4 напрямую (без VPN) — доступность IP, не туннеля.":"TCP напрямую (без VPN) — доступность порта.");return;
        }
        int fresh=0,ok=0;long nextExpiry=Long.MAX_VALUE;
        long now=SystemClock.elapsedRealtime();
        for(TestPing.Measurement m:batch.values.values())if(m.fresh()){fresh++;if(m.ms>0)ok++;nextExpiry=Math.min(nextExpiry,m.at+TestPing.FRESH_MS);}
        if(nextExpiry!=Long.MAX_VALUE)mainHandler.postDelayed(expirePing,Math.max(1,nextExpiry-now+1));
        if(fresh==0){
            pingInfo.setText(batch.eligible==0?directPingMethod().name()+" не применим к этим записям.":"Нет свежего "+directPingMethod().name()+"-замера. Повторите проверку.");return;
        }
        pingInfo.setText(directPingMethod().name()+": "+fresh+" из "+batch.eligible+" адресов · ответили "+ok+
            " · не применим к "+batch.unsupported+" записей"+(fresh<batch.eligible?" · повтор — оставшиеся":"")+"\nНапрямую (без VPN), не проверка интернета.");
    }
    private void choosePingMethod(){
        if(pingBusy()||importing||initializing)return;
        if(pingModeDialog!=null)pingModeDialog.dismiss();
        String[] keys={"TCP","GET","HEAD","ICMP"};
        String[] options={"TCP — доступность порта","HTTPS GET — через сервер","HTTPS HEAD — через сервер","ICMP IPv4 — доступность IP"};
        final TestSubscriptions.Group group=currentGroup>=0&&currentGroup<groups.size()?groups.get(currentGroup):null;
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setTitle("Общий метод проверки").setSingleChoiceItems(options,Math.max(0,java.util.Arrays.asList(keys).indexOf(globalPingMethod)),(d,which)->{
            globalPingMethod=keys[which];savePingMethod();d.dismiss();refreshState();refreshCatalogOrder();showPingSummary();
        }).setNeutralButton("Тайм-аут",(d,w)->showPingLimits()).setNegativeButton("Отмена",null);
        if(group!=null&&!group.url.isEmpty())builder.setPositiveButton("Для подписки",(d,w)->chooseSourcePing(group));
        pingModeDialog=builder.create();
        pingModeDialog.show();
    }
    private void chooseSourcePing(TestSubscriptions.Group group){
        if(group==null||group.url.isEmpty()||pingBusy()||importing||initializing||storageError
            ||TestVpnService.active||TestVpnService.busy||currentGroup<0||currentGroup>=groups.size()||groups.get(currentGroup)!=group)return;
        if(sourcePingDialog!=null)sourcePingDialog.dismiss();
        String[] values={"","TCP","GET","HEAD","ICMP"};
        String[] options={"Как в общих настройках","TCP — доступность порта","HTTPS GET — через сервер","HTTPS HEAD — через сервер","ICMP IPv4 — доступность IP"};
        int[] picked={Math.max(0,java.util.Arrays.asList(values).indexOf(group.sourcePingMethod))};
        sourcePingDialog=new AlertDialog.Builder(this).setTitle("Метод пинга подписки")
            .setSingleChoiceItems(options,picked[0],(d,which)->picked[0]=which)
            .setPositiveButton("Сохранить",(d,w)->saveSourcePing(group,values[picked[0]]))
            .setNegativeButton("Отмена",null).show();
    }
    private void saveSourcePing(TestSubscriptions.Group group,String value){
        if(TestVpnService.active||TestVpnService.busy||importing||initializing||storageError||pingBusy()
            ||currentGroup<0||currentGroup>=groups.size()||groups.get(currentGroup)!=group||group.url.isEmpty())return;
        if(!value.isEmpty()&&!TestSubscriptions.Group.validPingMethod(value).equals(value))return;
        if(group.sourcePingMethod.equals(value))return;
        ArrayList<TestSubscriptions.Group> next=new ArrayList<>(groups);
        next.set(currentGroup,group.withPingMethod(value));
        final long expectedRevision=catalogRevision;
        importing=true;refreshState();
        worker.execute(()->{
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(group.snapshotId);
            try{
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });
                runOnUiThread(()->{
                    if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;
                    refreshCatalogOrder();refreshState();showPingSummary();
                    info.setText("Метод пинга подписки сохранён.");
                });
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);}
            catch(Exception e){runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Не удалось сохранить метод пинга.");refreshState();});}
            finally{TestRefreshOwnership.SHARED.finish(permit);}
        });
    }
    private Spinner pingLimitChoice(LinearLayout body,String title,String[] choices,int selected,int id){
        TextView label=new TextView(this);label.setText(title);body.addView(label);
        Spinner spin=new Spinner(this);spin.setId(id);
        ArrayAdapter<String> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,choices);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spin.setAdapter(adapter);spin.setSelection(selected);body.addView(spin);
        return spin;
    }
    private void showPingLimits(){
        if(pingBusy()||importing||initializing||pingLimitsDialog!=null)return;
        final TestPingSettings expected=TestPingSettings.read(this);
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);
        int margin=(int)(20*getResources().getDisplayMetrics().density);body.setPadding(margin,0,margin,0);
        Spinner tcp=pingLimitChoice(body,"TCP / ICMP · на сервер",new String[]{"1 сек","2,5 сек","4 сек"},TestPingSettings.index(TestPingSettings.TCP,expected.tcpMs),PING_TCP_TIMEOUT_ID);
        Spinner https=pingLimitChoice(body,"HTTPS · тайм-аут запроса",new String[]{"1,5 сек","3 сек","6 сек"},TestPingSettings.index(TestPingSettings.HTTPS,expected.httpsMs),PING_HTTPS_TIMEOUT_ID);
        Spinner budget=pingLimitChoice(body,"Время запуска новых проверок",new String[]{"25 сек","60 сек","120 сек"},TestPingSettings.index(TestPingSettings.BUDGET,expected.budgetMs),PING_BUDGET_ID);
        final AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Время проверки").setView(body)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
        pingLimitsDialog=dialog;
        dialog.setOnDismissListener(d->{if(pingLimitsDialog==dialog)pingLimitsDialog=null;});
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(pingBusy()||importing||initializing)return;
            TestPingSettings desired=new TestPingSettings(TestPingSettings.TCP[tcp.getSelectedItemPosition()],
                TestPingSettings.HTTPS[https.getSelectedItemPosition()],TestPingSettings.BUDGET[budget.getSelectedItemPosition()]);
            dialog.setCancelable(false);dialog.setCanceledOnTouchOutside(false);
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(false);v.setEnabled(false);
            tcp.setEnabled(false);https.setEnabled(false);budget.setEnabled(false);
            worker.execute(()->{
                boolean ok=TestPingSettings.replace(this,expected,desired);
                runOnUiThread(()->{
                    if(isDestroyed()||pingLimitsDialog!=dialog)return;
                    dialog.dismiss();
                    refreshState();refreshCatalogOrder();showPingSummary();
                    if(!ok)Toast.makeText(this,"Не удалось сохранить. Откройте настройки заново.",Toast.LENGTH_SHORT).show();
                });
            });
        });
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
        TestHttpsBatch.Check check=new TestHttpsBatch.Check(this,manager,network,effectivePingMethod(),BuildConfig.DEBUG?httpsFixtureCertForTest:null,TestPingSettings.read(this));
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
                boolean exact=imported==scope&&java.util.Objects.equals(snapshot,currentSnapshot())&&effectivePingMethod()==check.method;
                boolean retain=stopped&&batch!=null&&exact&&check.explicitStillValid()&&(batch.partial||!batch.cancelled);
                httpsCheck=null;pingCancelled=false;
                if((!stopped&&exact)||retain)TestHttpsBatch.remember(snapshot,batch);
                refreshState();refreshCatalogOrder();showPingSummary();
                if(stopped)pingInfo.setText(retain?"Проверка остановлена. Завершённые замеры сохранены.":"Проверка остановлена или недоступна. Старые измерения не изменены.");
            });
        });
    }
    private void checkPing(){
        if(pingBusy()){stopPingExplicitly();ping.setEnabled(false);pingInfo.setText("Остановка проверки…");return;}
        if(effectivePingMethod()!=null){if(!importing&&!initializing&&!storageError&&!TestVpnService.hasTunnelingPolicy())runHttpsCheck();return;}
        if(importing||initializing||storageError||TestVpnService.hasTunnelingPolicy())return;
        final TestProfiles.Result scope=imported;
        final String snapshot=currentSnapshot();
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        Network network=TestPing.physical(cm);
        if(network==null||scope.rows.isEmpty())return;
        TestPing.Check check=new TestPing.Check(cm,network,TestPingSettings.read(this),directPingMethod());
        pingCheck=check;pingCancelled=false;
        TestPing.Batch previous=TestPing.cached(snapshot,check.method);
        refreshState();pingInfo.setText(check.method.name()+"-проверка выбранной подписки…");
        worker.execute(()->{
            long start=TestDiagnostics.now();
            TestDiagnostics.event("PING_START method="+check.method.name()+" rows="+scope.rows.size());
            TestPing.Batch batch;
            try{batch=check.run(scope.rows,previous);}
            catch(Exception e){batch=null;}
            final TestPing.Batch result=batch;
            long answered=result==null?0:result.values.values().stream().filter(m->m.ms>=0).count();
            TestDiagnostics.elapsed(result==null?"PING_FAILED":("PING_FINISHED measured="+result.values.size()+" answered="+answered+" no_answer="+(result.values.size()-answered)+" eligible="+result.eligible+" cancelled="+(result.cancelled?1:0)),start);
            runOnUiThread(()->{
                if(isDestroyed()||pingCheck!=check)return;
                boolean stopped=pingCancelled||result==null||result.cancelled;
                Network current=TestPing.physical(cm);
                boolean exact=network.equals(current)&&imported==scope&&java.util.Objects.equals(snapshot,currentSnapshot())&&effectivePingMethod()==null&&directPingMethod()==check.method;
                boolean retain=stopped&&result!=null&&exact&&check.explicitStillValid()&&(result.partial||!result.cancelled);
                pingCheck=null;pingCancelled=false;
                if((!stopped&&exact)||retain)TestPing.remember(snapshot,result);
                refreshState();
                refreshCatalogOrder();
                showPingSummary();
                if(stopped)pingInfo.setText(retain?"Проверка остановлена. Завершённые замеры сохранены.":"Проверка остановлена или сеть изменилась. Старые измерения не изменены.");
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
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(previousSnapshot);
            try(SubscriptionLease lease=isUrl?new SubscriptionLease(networkManager,initialNetwork,vpnSession):null) {
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                if(lease!=null&&!TestRefreshOwnership.SHARED.attach(permit,lease::retire))throw new IOException();
                TestRefreshOwnership.SHARED.requireCurrent(permit);
                String providerTitle="",providerFormat="PASTE";
                TestSubscriptions.ProviderInfo provider=TestSubscriptions.ProviderInfo.empty();
                TestProfiles.Result parsed;
                if(isUrl){
                    TestDiagnostics.event("SUBSCRIPTION_ROUTE mode="+(vpnRefresh?"VPN":"DIRECT"));
                    Selected response=compare?TestSubscriptionFetch.fetchBest(this,body,lease):TestSubscriptionFetch.fetchSelected(this,body,priorFormat,lease);
                    lease.requireCurrent();
                    providerTitle=response.title;providerFormat=response.format;parsed=response.parsed.preserveChoices(previous);provider=response.provider;
                }else{
                    String localBody=body;
                    if(localFile!=null){
                        phase="FILE";
                        localBody=TestLocalFile.read(getContentResolver(),localFile);
                        TestDiagnostics.event("FILE_READ_OK");
                    }
                    phase="PARSE";parsed=TestProfiles.parse(localBody).preserveChoices(previous);
                    TestProviderMetadata metadata=TestProviderMetadata.read(localBody,key->null,0);
                    providerTitle=metadata.title;provider=metadata.info;
                }
                phase="PARSE";
                TestDiagnostics.event("IMPORT_DETAIL "+parsed.report());
                if(!TestRefreshPolicy.hasDisplayableRows(parsed)){phase="NO_SUPPORTED_PROFILES";throw new IOException();}
                if(replace>=0&&TestRefreshPolicy.losesCatalog(parsed,providerFormat,next.get(replace))){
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
                if(replace>=0)group=group.withSort(next.get(replace).localSort).withRefreshSettings(next.get(replace).autoRefresh,next.get(replace).refreshMinimumMs).withPingMethod(next.get(replace).sourcePingMethod);
                if(replace<0)next.add(group);else next.set(replace,group);
                int matched=previousChoice==null?-1:TestSelection.find(previous,previousChoice.selected,parsed);
                boolean selectionRemoved=previousChoice!=null&&previousChoice.selected>=0&&matched<0;
                if(lease!=null)lease.requireCurrent();
                phase="SAVE";
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    if(lease!=null)lease.requireCurrent();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });
                TestPing.forget(previousSnapshot);TestHttpsBatch.forget(previousSnapshot);
                TestDiagnostics.elapsed("IMPORT_OK profiles="+parsed.profiles.size()+" skipped="+parsed.skipped+" groups="+next.size(),start);
                runOnUiThread(()->{
                    if(isDestroyed())return;importing=false;
                    if(previousChoice!=null)rowStates.put(parsed,new RowState(matched,Math.max(0,matched),0));
                    groups=next;catalogRevision=savedRevision;bindGroups(index);
                    input.setText("");groupName.setText("");
                    info.setText("Записей: "+parsed.rows.size()+" · доступно: "+parsed.profiles.size()+" · выбрать: "+parsed.pendingChoices()+" · несовместимо: "+parsed.skipped+" · подписок: "+next.size()+(parsed.capped?" · список ограничен безопасным пределом "+TestProfiles.MAX_ROWS:"")+(parsed.skipped>0?"\nПричины указаны у записей.":"")+(selectionRemoved?"\nВыбранная запись изменилась или исчезла. Выберите сервер.":""));refreshState();
                });
            } catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            } catch(Exception e){
                TestDiagnostics.elapsed("IMPORT_FAILED phase="+phase+" category="+failureCategory(e),start);
                runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText(e instanceof TestLocalFile.InvalidFile?"Файл должен содержать конфигурацию UTF-8 до 4 МБ, а не ссылку HTTPS. Предыдущие подписки сохранены.":e instanceof FetchStatus&&((FetchStatus)e).restricted?restrictionMessage((FetchStatus)e):"Ошибка импорта или сохранения. Предыдущие подписки сохранены.");refreshState();});
            }finally{TestRefreshOwnership.SHARED.finish(permit);}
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
            TestRefreshOwnership.Permit permit=TestRefreshOwnership.SHARED.beginManual(removedSnapshot);
            try{
                if(permit==null)throw new TestSubscriptions.StaleWriteException();
                long savedRevision=TestRefreshOwnership.SHARED.commit(permit,()->{
                    if(Thread.currentThread().isInterrupted())throw new IOException();
                    return TestSubscriptions.saveIfCurrent(this,next,expectedRevision);
                });TestPing.forget(removedSnapshot);TestHttpsBatch.forget(removedSnapshot);TestDiagnostics.event("GROUP_DELETED groups="+next.size());
                runOnUiThread(()->{if(isDestroyed())return;groups=next;catalogRevision=savedRevision;importing=false;bindGroups(Math.min(index,next.size()-1));info.setText("Подписок: "+groups.size());refreshState();});
            }catch(TestSubscriptions.StaleWriteException e){runOnUiThread(this::reloadAfterCatalogConflict);
            }catch(Exception e){
                TestDiagnostics.event("GROUP_DELETE_FAILED");
                runOnUiThread(()->{if(isDestroyed())return;importing=false;info.setText("Не удалось удалить подписку.");refreshState();});
            }finally{TestRefreshOwnership.SHARED.finish(permit);}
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
    static final int TRAFFIC_ID=0x70000022,TRAFFIC_TEXT_ID=0x70000023,TRAFFIC_HISTORY_RECORD_ID=0x70000024,TRAFFIC_HISTORY_CLEAR_ID=0x70000025,TRAFFIC_HISTORY_TEXT_ID=0x70000026;
    static final int TRAFFIC_ARCHIVE_SAVE_ID=0x70000027,TRAFFIC_ARCHIVE_DELETE_ID=0x70000028,TRAFFIC_ARCHIVE_TEXT_ID=0x70000029;
    private static final ExecutorService trafficArchiveWorker=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"vento-history-archive");t.setDaemon(true);return t;});
    private AlertDialog trafficDialog;
    private Runnable trafficTick;
    private void closeTraffic(){
        if(trafficTick!=null){mainHandler.removeCallbacks(trafficTick);trafficTick=null;}
        if(trafficDialog!=null){AlertDialog old=trafficDialog;trafficDialog=null;old.dismiss();}
    }
    private void showTraffic(){
        closeTraffic();
        LinearLayout panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(18),dp(10),dp(18),dp(10));
        TextView measured=label("Статистика недоступна",16,FG);measured.setId(TRAFFIC_TEXT_ID);panel.addView(measured);
        panel.addView(label("Измеренные данные TUN за текущее подключение, включая TLS. Не расход по тарифу и не проверка интернета.",12,MUTED));
        panel.addView(label("История измеренных интервалов",15,FG));
        panel.addView(label("Только по кнопке. Записывает наблюдаемый интервал текущего VPN, не весь сеанс. При разрыве запись прекращается. Без сохранения история остаётся только в памяти.",12,MUTED));
        LinearLayout actions=new LinearLayout(this);
        Button record=button("Начать запись");record.setId(TRAFFIC_HISTORY_RECORD_ID);
        Button clear=button("Очистить память");clear.setId(TRAFFIC_HISTORY_CLEAR_ID);
        actions.addView(record,new LinearLayout.LayoutParams(0,-2,1));
        actions.addView(clear,new LinearLayout.LayoutParams(0,-2,1));panel.addView(actions);
        TextView history=label("",13,FG);history.setId(TRAFFIC_HISTORY_TEXT_ID);
        ScrollView historyScroll=new ScrollView(this);historyScroll.addView(history);
        panel.addView(historyScroll,new LinearLayout.LayoutParams(-1,dp(110)));
        Runnable displayHistory=()->{
            boolean recording=TestVpnService.trafficHistoryRecording();
            record.setText(recording?"Остановить запись":"Начать запись");
            record.setEnabled(recording||TestVpnService.active&&!TestVpnService.busy);
            java.util.List<TestTraffic.Interval> saved=TestVpnService.trafficHistory();
            TestTraffic.Interval observed=TestVpnService.trafficHistoryObserved();
            StringBuilder output=new StringBuilder("Интервалы: ").append(saved.size()).append("/30");
            if(recording)output.append("\nЗапись: ").append(observed==null?"ожидание измерения":TestTraffic.intervalLabel(observed));
            for(int i=saved.size()-1;i>=0;i--)output.append("\n").append(TestTraffic.intervalLabel(saved.get(i)));
            history.setText(output.toString());clear.setEnabled(recording||!saved.isEmpty());
        };
        record.setOnClickListener(v->{
            if(TestVpnService.trafficHistoryRecording())TestVpnService.stopTrafficHistory();
            else if(!TestVpnService.startTrafficHistory())Toast.makeText(this,"Измерения сейчас недоступны",Toast.LENGTH_SHORT).show();
            displayHistory.run();
        });
        clear.setOnClickListener(v->{TestVpnService.clearTrafficHistory();displayHistory.run();});
        panel.addView(label("Локальный защищённый архив",15,FG));
        panel.addView(label("По кнопке сохраняются только завершённые интервалы. Архив заменяется новой копией, без серверов и времени суток. После перезапуска запись не продолжается.",12,MUTED));
        LinearLayout archiveActions=new LinearLayout(this);
        Button saveArchive=button("Сохранить копию");saveArchive.setId(TRAFFIC_ARCHIVE_SAVE_ID);
        Button deleteArchive=button("Удалить копию");deleteArchive.setId(TRAFFIC_ARCHIVE_DELETE_ID);
        archiveActions.addView(saveArchive,new LinearLayout.LayoutParams(0,-2,1));
        archiveActions.addView(deleteArchive,new LinearLayout.LayoutParams(0,-2,1));panel.addView(archiveActions);
        TextView archive=label("Чтение архива…",13,FG);archive.setId(TRAFFIC_ARCHIVE_TEXT_ID);
        ScrollView archiveScroll=new ScrollView(this);archiveScroll.addView(archive);archiveScroll.setNestedScrollingEnabled(true);
        panel.addView(archiveScroll,new LinearLayout.LayoutParams(-1,dp(100)));
        saveArchive.setEnabled(false);deleteArchive.setEnabled(false);
        final boolean[] archiveBusy={true},archiveReadable={false};
        final AlertDialog[] archiveOwner={null};
        Context archiveContext=getApplicationContext();
        Runnable archiveButtons=()->saveArchive.setEnabled(!archiveBusy[0]&&archiveReadable[0]&&!TestVpnService.trafficHistory().isEmpty());
        java.util.function.Consumer<Integer> archiveAction=operation->{
            // Capture only a detached completed snapshot; serialized disk work cannot affect a live VPN.
            java.util.List<TestTraffic.Interval> snapshot=operation==1?TestVpnService.trafficHistory():java.util.Collections.emptyList();
            if(operation==1&&snapshot.isEmpty())return;
            archiveBusy[0]=true;saveArchive.setEnabled(false);deleteArchive.setEnabled(false);
            archive.setText(operation==1?"Сохранение…":operation==2?"Удаление…":"Чтение архива…");
            trafficArchiveWorker.execute(()->{
                String result;boolean readable=false;
                try{
                    if(operation==1)TestHistoryStore.save(archiveContext,snapshot);
                    if(operation==2)TestHistoryStore.clear(archiveContext);
                    java.util.List<TestHistoryCodec.Entry> saved=TestHistoryStore.read(archiveContext);
                    StringBuilder out=new StringBuilder("Сохранено: ").append(saved.size()).append("/30");
                    for(int i=saved.size()-1;i>=0;i--){TestHistoryCodec.Entry e=saved.get(i);out.append("\n").append(java.lang.String.format(java.util.Locale.ROOT,"%.1f с · ↑ %s · ↓ %s",e.elapsedMs/1000.0,TestTraffic.bytes(e.up),TestTraffic.bytes(e.down)));}
                    result=out.toString();readable=true;
                }catch(Exception unavailable){result="Архив недоступен. Удалите копию для восстановления или повторите удаление.";}
                final String message=result;final boolean ok=readable;
                mainHandler.post(()->{
                    if(trafficDialog!=archiveOwner[0]||trafficDialog==null||!trafficDialog.isShowing()||isDestroyed())return;
                    archiveBusy[0]=false;archiveReadable[0]=ok;archive.setText(message);archiveButtons.run();deleteArchive.setEnabled(true);
                });
            });
        };
        saveArchive.setOnClickListener(v->{if(!archiveBusy[0]&&archiveReadable[0])archiveAction.accept(1);});
        deleteArchive.setOnClickListener(v->{if(!archiveBusy[0])archiveAction.accept(2);});
        ScrollView viewport=new ScrollView(this);viewport.addView(panel);
        historyScroll.setNestedScrollingEnabled(true);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Статистика трафика").setView(viewport).setPositiveButton("Закрыть",null).create();
        trafficDialog=dialog;archiveOwner[0]=dialog;
        Runnable tick=new Runnable(){
            private TestTraffic.Sample previous;
            @Override public void run(){
                if(trafficDialog!=dialog||!dialog.isShowing()||!visible||isDestroyed())return;
                TestTraffic.Sample current=TestVpnService.trafficSample();
                measured.setText(TestTraffic.display(current,TestTraffic.between(previous,current)));
                previous=current;displayHistory.run();archiveButtons.run();mainHandler.postDelayed(this,1000);
            }
        };
        trafficTick=tick;
        dialog.setOnDismissListener(d->{if(trafficDialog==dialog){mainHandler.removeCallbacks(tick);trafficTick=null;trafficDialog=null;}});
        dialog.show();archiveAction.accept(0);tick.run();
    }
    AlertDialog trafficForFixture(){return trafficDialog;}
    private AlertDialog networkSettingsDialog, appRoutingDialog;
    static final int APP_ROUTING_ID=0x7000002a, APP_ROUTING_MODE_ID=0x7000002b, APP_ROUTING_LIST_ID=0x7000002c;
    private static String appRoutingTitle(TestAppRouting.Policy p){
        if(p.mode==TestAppRouting.Mode.ALL)return "Все приложения";
        return (p.mode==TestAppRouting.Mode.INCLUDE?"Только выбранные":"Кроме выбранных")+" · "+p.packages.size();
    }
    private void showAppRouting(Button owner){
        if(appRoutingDialog!=null)return;
        final TestAppRouting.Policy initial;
        try{initial=TestAppRouting.read(this);}
        catch(RuntimeException e){
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Маршрутизация приложений")
                .setMessage("Сохранённый список повреждён. Сбросить его только по вашему выбору?")
                .setNegativeButton("Отмена",null).setPositiveButton("Все приложения",null).create();
            appRoutingDialog=dialog;
            dialog.setOnDismissListener(d->{if(appRoutingDialog==dialog)appRoutingDialog=null;});
            dialog.show();
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                try{
                    TestAppRouting.ResetResult result=TestAppRouting.resetInvalid(this);
                    if(result==TestAppRouting.ResetResult.RESET){
                        owner.setText("Приложения · Все приложения");dialog.dismiss();
                    }else if(result==TestAppRouting.ResetResult.VALID_POLICY){
                        owner.setText("Приложения · "+appRoutingTitle(TestAppRouting.read(this)));
                        Toast.makeText(this,"Список уже изменён. Откройте настройки заново.",Toast.LENGTH_SHORT).show();
                        dialog.dismiss();
                    }else Toast.makeText(this,"Не удалось сохранить",Toast.LENGTH_SHORT).show();
                }catch(RuntimeException failure){
                    Toast.makeText(this,"Не удалось сохранить",Toast.LENGTH_SHORT).show();
                }
            });
            return;
        }
        owner.setEnabled(false);
        worker.execute(()->{
            final java.util.TreeMap<String,String> labels=new java.util.TreeMap<>();
            android.content.pm.PackageManager pm=getPackageManager();
            try{
                // Android supplies a visibility-filtered list. The launcher
                // query in the manifest exposes ordinary launchable apps; add
                // other already-visible packages and saved identities.
                for(android.content.pm.ApplicationInfo app:pm.getInstalledApplications(0))
                    labels.put(app.packageName,String.valueOf(pm.getApplicationLabel(app)));
                Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
                for(android.content.pm.ResolveInfo row:pm.queryIntentActivities(launcher,0)){
                    if(row.activityInfo==null)continue;
                    String name=row.activityInfo.packageName;
                    labels.put(name,String.valueOf(row.loadLabel(pm)));
                }
                labels.put(getPackageName(),"Vento");
                for(String name:initial.packages)if(!labels.containsKey(name)){
                    try{labels.put(name,String.valueOf(pm.getApplicationLabel(pm.getApplicationInfo(name,0))));}
                    catch(android.content.pm.PackageManager.NameNotFoundException e){labels.put(name,"Недоступно · сохранено");}
                }
            }catch(RuntimeException e){
                runOnUiThread(()->{if(!isDestroyed()){owner.setEnabled(true);Toast.makeText(this,"Не удалось получить список",Toast.LENGTH_SHORT).show();}});return;
            }
            runOnUiThread(()->{
                if(isDestroyed()||!owner.isAttachedToWindow())return;
                owner.setEnabled(true);
                if(appRoutingDialog!=null)return;
                java.util.ArrayList<String> names=new java.util.ArrayList<>(labels.keySet());
                names.sort((a,b)->{int cmp=labels.get(a).compareToIgnoreCase(labels.get(b));return cmp==0?a.compareTo(b):cmp;});
                java.util.ArrayList<String> rows=new java.util.ArrayList<>();
                for(String name:names)rows.add(labels.get(name)+"\n"+name);
                LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(16),dp(8),dp(16),dp(8));
                Spinner mode=new Spinner(this);mode.setId(APP_ROUTING_MODE_ID);
                ArrayAdapter<String> modes=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,
                    new String[]{"Все приложения","Только выбранные через VPN","Исключить выбранные из VPN"});
                modes.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
                mode.setAdapter(modes);mode.setSelection(initial.mode.ordinal());content.addView(mode);
                content.addView(label("Показаны приложения, доступные Vento в Android. Изменения действуют при следующем подключении. Если Vento исключён, проверка HTTPS и обновление через VPN недоступны.",13,MUTED));
                ListView list=new ListView(this);list.setId(APP_ROUTING_LIST_ID);list.setChoiceMode(ListView.CHOICE_MODE_MULTIPLE);
                list.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_list_item_multiple_choice,rows));
                for(int i=0;i<names.size();i++)list.setItemChecked(i,initial.packages.contains(names.get(i)));
                list.setEnabled(initial.mode!=TestAppRouting.Mode.ALL);
                mode.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
                    public void onItemSelected(AdapterView<?> v,View row,int pos,long id){list.setEnabled(pos!=0);list.setAlpha(pos==0?0.45f:1f);}
                    public void onNothingSelected(AdapterView<?> v){}
                });
                content.addView(list,new LinearLayout.LayoutParams(-1,dp(300)));
                AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Маршрутизация приложений").setView(content)
                    .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null).create();
                appRoutingDialog=dialog;
                dialog.setOnDismissListener(d->{if(appRoutingDialog==dialog)appRoutingDialog=null;});
                dialog.show();
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                    try{
                        TestAppRouting.Mode chosen=TestAppRouting.Mode.values()[mode.getSelectedItemPosition()];
                        java.util.TreeSet<String> selected=new java.util.TreeSet<>();
                        if(chosen!=TestAppRouting.Mode.ALL)for(int i=0;i<names.size();i++)
                            if(list.isItemChecked(i))selected.add(names.get(i));
                        TestAppRouting.Policy next=new TestAppRouting.Policy(chosen,selected);
                        next.resolve(this);
                        if(!TestAppRouting.replaceIfCurrent(this,initial,next))throw new IllegalStateException("Список уже изменён или не сохранён");
                        owner.setText("Приложения · "+appRoutingTitle(next));dialog.dismiss();
                    }catch(android.content.pm.PackageManager.NameNotFoundException|RuntimeException e){
                        Toast.makeText(this,"Не удалось сохранить: проверьте список приложений (приложения с общим UID и недоступные записи нельзя выбирать).",Toast.LENGTH_LONG).show();
                    }
                });
            });
        });
    }
    private void showNetworkSettings(){
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(18),dp(8),dp(18),dp(8));
        Button appRouting=button("Приложения");appRouting.setId(APP_ROUTING_ID);
        try{appRouting.setText("Приложения · "+appRoutingTitle(TestAppRouting.read(this)));}
        catch(RuntimeException e){appRouting.setText("Приложения · Ошибка сохранённого списка");}
        appRouting.setOnClickListener(v->showAppRouting(appRouting));content.addView(appRouting);
        Button traffic=button("Статистика трафика");traffic.setId(TRAFFIC_ID);traffic.setOnClickListener(v->showTraffic());content.addView(traffic);
        CheckBox fragment=new CheckBox(this);fragment.setId(FRAGMENT_ID);
        fragment.setText("TLS-фрагментация");fragment.setChecked(TestVpnService.fragmentEnabled(this));
        content.addView(fragment);
        content.addView(label("Совместимые TLS-серверы: TCP, WS, gRPC, HTTPUpgrade (VLESS, VMess, Trojan); XHTTP (VLESS, явный режим TCP); VLESS TCP Vision/TLS и REALITY (Chrome). Изменение действует при следующем подключении.",13,MUTED));
        if(TestVpnService.active&&!TestVpnService.busy)
            content.addView(label(TestVpnService.fragmentActive()?"В текущем соединении: применяется":"В текущем соединении: не применяется",13,ACCENT));
        TestRefreshSchedule.Config initialSchedule=TestRefreshSchedule.read(this);
        CheckBox scheduled=new CheckBox(this);scheduled.setId(REFRESH_ENABLED_ID);
        scheduled.setText("Автообновление подписок");scheduled.setChecked(initialSchedule.enabled);scheduled.setEnabled(!TestRefreshSchedule.saving());content.addView(scheduled);
        Spinner interval=new Spinner(this);interval.setId(REFRESH_INTERVAL_ID);
        ArrayAdapter<String> periods=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,new String[]{"30 минут","1 час","2 часа","6 часов","12 часов","24 часа"});
        periods.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        interval.setAdapter(periods);interval.setSelection(TestRefreshSchedule.choice(initialSchedule.interval));interval.setEnabled(initialSchedule.enabled&&!TestRefreshSchedule.saving());
        scheduled.setOnCheckedChangeListener((view,checked)->interval.setEnabled(checked));content.addView(interval);
        content.addView(label("Только через проверенный активный VPN. Интервал провайдера может быть дольше. Без VPN обновление пропускается.",13,MUTED));
        TestExpirySchedule.Config initialExpiry=TestExpirySchedule.read(this);
        CheckBox expiry=new CheckBox(this);expiry.setId(EXPIRY_ENABLED_ID);
        expiry.setText("Уведомлять об истечении подписок");expiry.setChecked(initialExpiry.enabled);
        expiry.setEnabled(!TestExpirySchedule.saving());content.addView(expiry);
        Spinner lead=new Spinner(this);lead.setId(EXPIRY_LEAD_ID);
        ArrayAdapter<String> leadChoices=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,
            new String[]{"За 1 день","За 3 дня","За 5 дней","За 7 дней","За 14 дней"});
        leadChoices.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        lead.setAdapter(leadChoices);lead.setSelection(TestExpiry.choice(initialExpiry.days));lead.setEnabled(initialExpiry.enabled&&!TestExpirySchedule.saving());
        expiry.setOnCheckedChangeListener((view,checked)->lead.setEnabled(checked));content.addView(lead);
        content.addView(label("Проверяет только уже сохранённые сроки. Интернет и VPN не требуются.",13,MUTED));
        NotificationManager expiryNotifications=getSystemService(NotificationManager.class);
        if(expiryNotifications==null||!expiryNotifications.areNotificationsEnabled()){
            content.addView(label("Android не разрешает уведомления.",12,MUTED));
            Button permission=button("Разрешения Android");
            permission.setOnClickListener(v->{
                try{startActivity(new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,getPackageName()));}
                catch(ActivityNotFoundException ignored){}
            });
            content.addView(permission);
        }
        ScrollView settingsScroll=new ScrollView(this);settingsScroll.addView(content);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Настройки соединения").setView(settingsScroll)
            .setNegativeButton("Отмена",null).setPositiveButton("Сохранить",(d,w)->{
                TestVpnService.setFragmentEnabled(this,fragment.isChecked());
                boolean expiryEnabled=expiry.isChecked();
                int expiryDays=TestExpiry.LEADS[Math.max(0,lead.getSelectedItemPosition())];
                if(expiryEnabled!=initialExpiry.enabled||expiryDays!=initialExpiry.days){
                    java.lang.ref.WeakReference<TestActivity> activity=new java.lang.ref.WeakReference<>(this);
                    if(!TestExpirySchedule.configureAsync(getApplicationContext(),expiryEnabled,expiryDays,saved->{
                        TestActivity host=activity.get();
                        if(host!=null)host.runOnUiThread(()->{
                            if(host.isDestroyed())return;
                            NotificationManager manager=host.getSystemService(NotificationManager.class);
                            String message=!saved?"Не удалось настроить напоминания":expiryEnabled&&(manager==null||!manager.areNotificationsEnabled())
                                ?"Настройка сохранена. Разрешите уведомления в Android.":"Напоминания сохранены";
                            Toast.makeText(host,message,Toast.LENGTH_SHORT).show();
                        });
                    }))Toast.makeText(this,"Настройка напоминаний ещё сохраняется",Toast.LENGTH_SHORT).show();
                }
                boolean enabled=scheduled.isChecked();
                long chosen=TestRefreshSchedule.INTERVALS[Math.max(0,interval.getSelectedItemPosition())];
                if(enabled!=initialSchedule.enabled||chosen!=initialSchedule.interval){
                    java.lang.ref.WeakReference<TestActivity> activity=new java.lang.ref.WeakReference<>(this);
                    if(!TestRefreshSchedule.configureAsync(getApplicationContext(),enabled,chosen,saved->{
                        TestActivity host=activity.get();
                        if(host!=null)host.runOnUiThread(()->{if(!host.isDestroyed())Toast.makeText(host,saved?"Настройка автообновления сохранена":"Не удалось настроить автообновление",Toast.LENGTH_SHORT).show();});
                    }))Toast.makeText(this,"Изменение автообновления ещё сохраняется",Toast.LENGTH_SHORT).show();
                }
            }).create();
        networkSettingsDialog=dialog;
        dialog.setOnDismissListener(d->{if(networkSettingsDialog==dialog)networkSettingsDialog=null;});
        dialog.show();
    }
    AlertDialog networkSettingsForFixture(){return networkSettingsDialog;}
    AlertDialog appRoutingForFixture(){return appRoutingDialog;}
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
    private String providerSummary(TestSubscriptions.ProviderInfo p){
        ArrayList<String> lines=new ArrayList<>(),account=new ArrayList<>(),update=new ArrayList<>();
        if(p.upload>=0&&p.download>=0&&p.upload<=Long.MAX_VALUE-p.download){
            String used=android.text.format.Formatter.formatFileSize(this,p.upload+p.download);
            account.add("Трафик: "+used+(p.total>0?" / "+android.text.format.Formatter.formatFileSize(this,p.total):""));
        }else if(p.total>0)account.add("Лимит: "+android.text.format.Formatter.formatFileSize(this,p.total));
        String expiry=TestExpiry.label(p.expire,System.currentTimeMillis());
        if(!expiry.isEmpty())account.add(expiry+" · До: "+java.text.DateFormat.getDateInstance().format(new java.util.Date(p.expire*1000)));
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
    private static String restrictionMessage(FetchStatus failure){
        if("HWID_REQUIRED".equals(failure.reason))return "Провайдер требует идентификатор устройства. Подписки сохранены.";
        if("DEVICE_LIMIT".equals(failure.reason))return "Лимит устройств у провайдера достигнут. Управляйте устройствами в личном кабинете. Подписки сохранены.";
        return "Провайдер ограничил загрузку подписки. Причина в журнале. Старые подписки сохранены.";
    }
    // Existing instrumentation calls retain the exact per-origin implementation.
    static String providerHwid(Context context,URL origin)throws Exception {
        return TestSubscriptionFetch.providerHwid(context,origin);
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

