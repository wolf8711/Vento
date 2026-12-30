// Standalone disposable Windows API fixture; not Vento product code.
// Scoped dynamic permit filters for this unique executable and loopback port.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <objbase.h>
#include <cstdio>
#include <cstddef>
#include <stdexcept>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"ole32.lib")
static void check(DWORD value, const char* operation) {
    if(value != ERROR_SUCCESS) { std::fprintf(stderr,"%s failed 0x%08lx\n",operation,value); throw std::runtime_error(operation); }
}
static void require(bool yes, const char* operation) {
    if(!yes) { std::fprintf(stderr,"FAIL %s\n",operation); throw std::runtime_error(operation); }
    std::printf("PASS %s\n",operation);
}
struct Engine { HANDLE value=nullptr; ~Engine(){if(value) FwpmEngineClose0(value);} };
struct Blob { FWP_BYTE_BLOB* value=nullptr; ~Blob(){if(value)FwpmFreeMemory0(reinterpret_cast<void**>(&value));} };
struct Readback { FWPM_FILTER0* value=nullptr; ~Readback(){if(value)FwpmFreeMemory0(reinterpret_cast<void**>(&value));} };
static GUID guid(){GUID k{}; if(FAILED(CoCreateGuid(&k)))throw std::runtime_error("CoCreateGuid"); return k;}
static bool matches(const FWPM_FILTER0& f, UINT64 id, const GUID& key, const GUID& layer, const GUID& sublayer) {
    return f.filterId==id && IsEqualGUID(f.filterKey,key) && IsEqualGUID(f.layerKey,layer) &&
        IsEqualGUID(f.subLayerKey,sublayer) && f.action.type==FWP_ACTION_PERMIT && f.numFilterConditions==3;
}
int wmain() {
 try {
    // Native SDK layout witness. No product code is included here.
#define SIZE(T) std::printf("ABI size %s %zu\n", #T, sizeof(T))
#define OFFSET(T,F) std::printf("ABI offset %s.%s %zu\n", #T, #F, offsetof(T,F))
    SIZE(FWPM_FILTER0); OFFSET(FWPM_FILTER0,filterKey); OFFSET(FWPM_FILTER0,displayData); OFFSET(FWPM_FILTER0,flags);
    OFFSET(FWPM_FILTER0,providerKey); OFFSET(FWPM_FILTER0,providerData); OFFSET(FWPM_FILTER0,layerKey);
    OFFSET(FWPM_FILTER0,subLayerKey); OFFSET(FWPM_FILTER0,weight); OFFSET(FWPM_FILTER0,numFilterConditions);
    OFFSET(FWPM_FILTER0,filterCondition); OFFSET(FWPM_FILTER0,action); OFFSET(FWPM_FILTER0,providerContextKey);
    OFFSET(FWPM_FILTER0,reserved); OFFSET(FWPM_FILTER0,filterId); OFFSET(FWPM_FILTER0,effectiveWeight);
    SIZE(FWPM_ACTION0); OFFSET(FWPM_ACTION0,type); OFFSET(FWPM_ACTION0,filterType);
    SIZE(FWP_BYTE_BLOB); OFFSET(FWP_BYTE_BLOB,data);
    SIZE(FWP_VALUE0); OFFSET(FWP_VALUE0,type); OFFSET(FWP_VALUE0,uint64);
    SIZE(FWPM_FILTER_CONDITION0); OFFSET(FWPM_FILTER_CONDITION0,fieldKey); OFFSET(FWPM_FILTER_CONDITION0,matchType); OFFSET(FWPM_FILTER_CONDITION0,conditionValue);
    SIZE(FWPM_SESSION0); OFFSET(FWPM_SESSION0,sessionKey); OFFSET(FWPM_SESSION0,displayData); OFFSET(FWPM_SESSION0,flags); OFFSET(FWPM_SESSION0,txnWaitTimeoutInMSec); OFFSET(FWPM_SESSION0,processId); OFFSET(FWPM_SESSION0,sid); OFFSET(FWPM_SESSION0,username); OFFSET(FWPM_SESSION0,kernelMode);
    SIZE(FWPM_SUBLAYER0); OFFSET(FWPM_SUBLAYER0,subLayerKey); OFFSET(FWPM_SUBLAYER0,displayData); OFFSET(FWPM_SUBLAYER0,flags); OFFSET(FWPM_SUBLAYER0,providerKey); OFFSET(FWPM_SUBLAYER0,providerData); OFFSET(FWPM_SUBLAYER0,weight);
#undef SIZE
#undef OFFSET
    Engine owner, observer;
    FWPM_SESSION0 session{}; session.flags=FWPM_SESSION_FLAG_DYNAMIC; session.sessionKey=guid();
    wchar_t sessionName[]=L"Disposable inventory API test"; session.displayData.name=sessionName;
    check(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&owner.value),"open dynamic owner");
    check(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&observer.value),"open observer");
    wchar_t exe[MAX_PATH]{}; DWORD len=GetModuleFileNameW(nullptr,exe,MAX_PATH);
    require(len>0 && len<MAX_PATH,"fixture app pathname");
    Blob app;check(FwpmGetAppIdFromFileName0(exe,&app.value),"app id");
    FWPM_SUBLAYER0 sub{};sub.subLayerKey=guid();wchar_t subName[]=L"Disposable narrowly scoped inventory API test";sub.displayData.name=subName;sub.weight=1;
    check(FwpmTransactionBegin0(owner.value,0),"transaction begin");
    check(FwpmSubLayerAdd0(owner.value,&sub,nullptr),"add sublayer");
    UINT64 ids[2]{};GUID keys[2]{guid(),guid()};
    GUID layers[2]{FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6};
    FWP_BYTE_ARRAY16 loop6{};loop6.byteArray16[15]=1;
    wchar_t filterName[]=L"Disposable inventory API test, own app loopback only";
    for(int i=0;i<2;++i){
        FWPM_FILTER_CONDITION0 scope[3]{};
        scope[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;scope[0].matchType=FWP_MATCH_EQUAL;
        scope[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;scope[0].conditionValue.byteBlob=app.value;
        scope[1].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;scope[1].matchType=FWP_MATCH_EQUAL;
        scope[1].conditionValue.type=FWP_UINT16;scope[1].conditionValue.uint16=38123;
        scope[2].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;scope[2].matchType=FWP_MATCH_EQUAL;
        if(i==0){scope[2].conditionValue.type=FWP_UINT32;scope[2].conditionValue.uint32=0x7f000001;}
        else{scope[2].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;scope[2].conditionValue.byteArray16=&loop6;}
        FWPM_FILTER0 f{};f.filterKey=keys[i];f.displayData.name=filterName;f.layerKey=layers[i];f.subLayerKey=sub.subLayerKey;
        f.weight.type=FWP_EMPTY;f.action.type=FWP_ACTION_PERMIT;f.numFilterConditions=3;f.filterCondition=scope;
        check(FwpmFilterAdd0(owner.value,&f,nullptr,&ids[i]),"add scoped filter");
        require(ids[i]!=0,"nonzero committed candidate id");
    }
    check(FwpmTransactionCommit0(owner.value),"transaction commit");
    require(ids[0]!=ids[1],"distinct filter ids");
    for(int i=0;i<2;++i){
        Readback read;check(FwpmFilterGetById0(owner.value,ids[i],&read.value),"owned ID readback");
        require(read.value && matches(*read.value,ids[i],keys[i],layers[i],sub.subLayerKey),i==0?"IPv4 exact ID/key/layer/sublayer/action/count":"IPv6 exact ID/key/layer/sublayer/action/count");
        require(!matches(*read.value,ids[i],keys[1-i],layers[i],sub.subLayerKey),"wrong key rejected");
        Readback seen;check(FwpmFilterGetById0(observer.value,ids[i],&seen.value),"cross-engine readback");
        require(seen.value && matches(*seen.value,ids[i],keys[i],layers[i],sub.subLayerKey),"observer same committed record");
    }
    check(FwpmFilterDeleteById0(owner.value,ids[0]),"delete one owned record");
    { Readback missing;require(FwpmFilterGetById0(owner.value,ids[0],&missing.value)==FWP_E_FILTER_NOT_FOUND && !missing.value,"deleted ID rejected"); }
    { Readback other;check(FwpmFilterGetById0(owner.value,ids[1],&other.value),"sibling record");require(other.value && matches(*other.value,ids[1],keys[1],layers[1],sub.subLayerKey),"sibling remains independently present"); }
    check(FwpmEngineClose0(owner.value),"close dynamic owner");owner.value=nullptr;
    for(int i=0;i<2;++i){Readback gone;require(FwpmFilterGetById0(observer.value,ids[i],&gone.value)==FWP_E_FILTER_NOT_FOUND && !gone.value,"dynamic owner close removes ID");}
    std::puts("NATIVE_WFP_INVENTORY_API_PASS (standalone, not product route enforcement)");return 0;
 }catch(const std::exception&){return 1;}
}
