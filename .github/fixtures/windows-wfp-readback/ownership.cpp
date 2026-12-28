// Isolated SDK/reader validation. Only dynamic objects for the fixture's own
// executable and reserved IP/TCP port. No interface/route/DNS changes or traffic.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <rpc.h>
#include <sddl.h>
#include <cstdio>
#include <cstddef>
#include <cstring>
#include <stdexcept>
#include <vector>
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Rpcrt4.lib")
#pragma comment(lib,"Advapi32.lib")

static_assert(sizeof(FWPM_PROVIDER0)==64);
static_assert(sizeof(FWPM_SUBLAYER0)==72);
static_assert(sizeof(FWPM_FILTER0)==200);
static_assert(sizeof(FWPM_FILTER_CONDITION0)==40);
static_assert(sizeof(FWPM_FILTER_ENUM_TEMPLATE0)==72);
static_assert(offsetof(FWPM_FILTER0,rawContext)==152);
static_assert(offsetof(FWPM_FILTER0,effectiveWeight)==184);
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0,providerKey)==40);
static_assert(offsetof(FWPM_CALLOUT0,providerKey)==40);
static_assert(FWPM_PROVIDER_FLAG_DISABLED==0x10 && FWPM_FILTER_FLAG_DISABLED==0x20 && FWPM_FILTER_FLAG_INDEXED==0x40);
static_assert(FWPM_TXN_READ_ONLY==1 && FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED==0x10 && FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME==8);
static void check(bool b,const char* why,DWORD err=0) {
  if(!b){std::printf("FAIL %s code=%08lx\n",why,err);throw std::runtime_error(why);}
}
static void ok(DWORD r,const char* what){check(r==0,what,r);}
static GUID guid(){GUID k{};auto r=UuidCreate(&k);check(r==RPC_S_OK||r==RPC_S_UUID_LOCAL_ONLY,"GUID",r);return k;}
static bool eq(const GUID&a,const GUID&b){return IsEqualGUID(a,b)!=0;}
struct Engine{
  HANDLE h=nullptr;
  Engine(bool dyn){FWPM_SESSION0 s{};s.txnWaitTimeoutInMSec=2000;s.flags=dyn?FWPM_SESSION_FLAG_DYNAMIC:0;ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&s,&h),"open");}
  ~Engine(){if(h)FwpmEngineClose0(h);}
};
struct Tx{
  HANDLE h;bool alive=true;
  Tx(HANDLE en,UINT32 flags):h(en){ok(FwpmTransactionBegin0(h,flags),"transaction");}
  void commit(){ok(FwpmTransactionCommit0(h),"commit");alive=false;}
  void abort(){ok(FwpmTransactionAbort0(h),"abort");alive=false;}
  ~Tx(){if(alive)FwpmTransactionAbort0(h);}
};
template<class T> struct Mem{T* p=nullptr;~Mem(){if(p)FwpmFreeMemory0(reinterpret_cast<void**>(&p));}};
struct Enumeration{
  HANDLE h,e=nullptr;
  DWORD (*destroy)(HANDLE,HANDLE);
  Enumeration(HANDLE en,DWORD(*d)(HANDLE,HANDLE)):h(en),destroy(d){}
  void close(){ok(destroy(h,e),"enum close");e=nullptr;}
  ~Enumeration(){if(e)destroy(h,e);}
};
static const wchar_t* name=L"Vento isolated native read-only ABI QA";
static FWP_BYTE_BLOB marker{4,reinterpret_cast<UINT8*>(const_cast<char*>("QA01"))};
static void addLayer(HANDLE h,GUID key,GUID* provider){
  FWPM_SUBLAYER0 s{};s.subLayerKey=key;s.displayData.name=const_cast<wchar_t*>(name);s.providerKey=provider;s.providerData=marker;s.weight=0x7ffe;
  ok(FwpmSubLayerAdd0(h,&s,nullptr),"add scoped layer");
}
static void addFilter(HANDLE h,GUID key,GUID layer,GUID* provider,FWP_BYTE_BLOB* app,UINT8 weight){
  FWPM_FILTER_CONDITION0 c[4]{};
  for(auto&v:c)v.matchType=FWP_MATCH_EQUAL;
  c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=app;
  c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_UINT32;c[1].conditionValue.uint32=0xc612dd64;
  c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=38927;
  c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=6;
  FWPM_FILTER0 f{};f.filterKey=key;f.displayData.name=const_cast<wchar_t*>(name);f.providerKey=provider;f.providerData=marker;f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.subLayerKey=layer;
  f.weight.type=FWP_UINT8;f.weight.uint8=weight;f.numFilterConditions=4;f.filterCondition=c;f.action.type=FWP_ACTION_BLOCK;
  ok(FwpmFilterAdd0(h,&f,nullptr,nullptr),"add fixture filter");
}
using SecFn=DWORD (WINAPI*)(HANDLE,const GUID*,SECURITY_INFORMATION,PSID*,PSID*,PACL*,PACL*,PSECURITY_DESCRIPTOR*);
static void verifySD(HANDLE h,const GUID&k,SecFn get){
  Mem<void> sd;
  ok(get(h,&k,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd.p),"get SD inside readonly transaction");
  check(sd.p&&IsValidSecurityDescriptor(sd.p),"valid SD");
  PSID owner=nullptr,group=nullptr;BOOL def=FALSE,present=FALSE;PACL acl=nullptr;
  check(GetSecurityDescriptorOwner(sd.p,&owner,&def)&&owner&&IsValidSid(owner),"SD owner");
  check(GetSecurityDescriptorGroup(sd.p,&group,&def)&&group&&IsValidSid(group),"SD group");
  check(GetSecurityDescriptorDacl(sd.p,&present,&acl,&def)&&present&&acl&&IsValidAcl(acl),"SD non-null DACL");
}
static unsigned readRefs(HANDLE h,GUID provider,GUID layer,const std::vector<GUID>&known,bool expectExtras){
  Tx tx(h,FWPM_TXN_READ_ONLY);
  std::vector<GUID> layers;
  {Enumeration en(h,FwpmLayerDestroyEnumHandle0);ok(FwpmLayerCreateEnumHandle0(h,nullptr,&en.e),"layer enum");
   for(;;){Mem<FWPM_LAYER0*> rows;UINT32 n=0;ok(FwpmLayerEnum0(h,en.e,128,&rows.p,&n),"layer page");check(n<=128&&layers.size()+n<=512,"layer bounds");
    for(UINT32 i=0;i<n;i++){check(rows.p&&rows.p[i],"layer row");layers.push_back(rows.p[i]->layerKey);}if(n<128)break;}en.close();}
  check(!layers.empty(),"layer inventory");
  unsigned count=0,unexpected=0,total=0;
  bool haveALE=false;
  for(const GUID&lk:layers){
    if(eq(lk,FWPM_LAYER_ALE_AUTH_CONNECT_V4))haveALE=true;
    FWPM_FILTER_ENUM_TEMPLATE0 f{};f.layerKey=lk;f.flags=FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED|FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;f.actionMask=0xffffffff;
    Enumeration en(h,FwpmFilterDestroyEnumHandle0);ok(FwpmFilterCreateEnumHandle0(h,&f,&en.e),"filter enum");
    for(;;){Mem<FWPM_FILTER0*> rows;UINT32 n=0;ok(FwpmFilterEnum0(h,en.e,128,&rows.p,&n),"filter page");total+=n;check(n<=128&&total<=131072,"filter bounds");
      for(UINT32 i=0;i<n;i++){
        check(rows.p&&rows.p[i],"filter row");auto*p=rows.p[i];if(!(p->providerKey&&eq(*p->providerKey,provider))&&!eq(p->subLayerKey,layer))continue;
        count++;bool found=false;for(auto&k:known)if(eq(k,p->filterKey))found=true;if(!found)unexpected++;
        check(eq(p->layerKey,lk)&&p->providerData.size==marker.size&&p->providerData.data&&memcmp(p->providerData.data,marker.data,marker.size)==0,"exact marker/layer");
        check(p->action.type==FWP_ACTION_BLOCK&&eq(p->action.filterType,GUID{})&&p->rawContext==0&&p->reserved==nullptr&&p->filterId,"exact native action context");
        check(p->weight.type==FWP_UINT8&&p->effectiveWeight.type==FWP_UINT64&&p->effectiveWeight.uint64&&(*p->effectiveWeight.uint64>>60)==p->weight.uint8,"effective weight range");
        verifySD(h,p->filterKey,FwpmFilterGetSecurityInfoByKey0);
        Mem<FWPM_FILTER0> byKey;ok(FwpmFilterGetByKey0(h,&p->filterKey,&byKey.p),"lookup inside readonly transaction");
        check(byKey.p&&byKey.p->filterId==p->filterId,"lookup+enumeration agree");
      }
      if(n<128)break;
    }en.close();
  }
  check(haveALE,"ALE layer present");
  check(count==known.size()+(expectExtras?2:0)&&unexpected==(expectExtras?2:0),"unexpected reference discrimination");
  if(count){verifySD(h,provider,FwpmProviderGetSecurityInfoByKey0);verifySD(h,layer,FwpmSubLayerGetSecurityInfoByKey0);}
  tx.abort();
  std::printf("READBACK refs=%u unexpected=%u\n",count,unexpected);
  return count;
}
int wmain(){
  try{
    std::puts("SDK_ABI_OK");
    GUID provider=guid(),layer=guid(),otherLayer=guid(),base=guid(),extraProvider=guid(),extraLayer=guid();
    Engine observer(false);
    check(readRefs(observer.h,provider,layer,{},false)==0,"empty scope");
    {
      Engine writable(true);
      wchar_t exe[32768]{};DWORD n=GetModuleFileNameW(nullptr,exe,32768);check(n&&n<32768,"own fixture path");
      Mem<FWP_BYTE_BLOB> app;ok(FwpmGetAppIdFromFileName0(exe,&app.p),"own app ID");
      {Tx tx(writable.h,0);FWPM_PROVIDER0 p{};p.providerKey=provider;p.displayData.name=const_cast<wchar_t*>(name);p.providerData=marker;ok(FwpmProviderAdd0(writable.h,&p,nullptr),"provider");
       addLayer(writable.h,layer,&provider);addLayer(writable.h,otherLayer,nullptr);addFilter(writable.h,base,layer,&provider,app.p,8);tx.commit();}
      check(readRefs(observer.h,provider,layer,{base},false)==1,"single exact");
      {Tx tx(writable.h,0);addFilter(writable.h,extraProvider,otherLayer,&provider,app.p,8);addFilter(writable.h,extraLayer,layer,nullptr,app.p,15);tx.commit();}
      check(readRefs(observer.h,provider,layer,{base},true)==3,"two unexpected references");
    }
    check(readRefs(observer.h,provider,layer,{},false)==0,"dynamic cleanup");
    Mem<FWPM_PROVIDER0> p;check(FwpmProviderGetByKey0(observer.h,&provider,&p.p)==FWP_E_PROVIDER_NOT_FOUND,"provider cleanup");
    Mem<FWPM_SUBLAYER0> s;check(FwpmSubLayerGetByKey0(observer.h,&layer,&s.p)==FWP_E_SUBLAYER_NOT_FOUND,"sublayer cleanup");
    std::puts("ALL_READONLY_FIXTURE_CHECKS_PASS");return 0;
  }catch(const std::exception&){return 3;}
}
