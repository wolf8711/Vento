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
#include <cwchar>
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
static void addFilter(HANDLE h,GUID key,GUID layer,GUID* provider,FWP_BYTE_BLOB* app,UINT8 weight,PSECURITY_DESCRIPTOR sd=nullptr){
  FWPM_FILTER_CONDITION0 c[4]{};
  for(auto&v:c)v.matchType=FWP_MATCH_EQUAL;
  c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=app;
  c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_UINT32;c[1].conditionValue.uint32=0xc612dd64;
  c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=38927;
  c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=6;
  FWPM_FILTER0 f{};f.filterKey=key;f.displayData.name=const_cast<wchar_t*>(name);f.providerKey=provider;f.providerData=marker;f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.subLayerKey=layer;
  f.weight.type=FWP_UINT8;f.weight.uint8=weight;f.numFilterConditions=4;f.filterCondition=c;f.action.type=FWP_ACTION_BLOCK;
  ok(FwpmFilterAdd0(h,&f,sd,nullptr),"add fixture filter");
}
using SecFn=DWORD (WINAPI*)(HANDLE,const GUID*,SECURITY_INFORMATION,PSID*,PSID*,PACL*,PACL*,PSECURITY_DESCRIPTOR*);
static std::wstring canonicalSD(PSECURITY_DESCRIPTOR sd){
  LPWSTR text=nullptr;
  check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,
    OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&text,nullptr),"canonical SD",GetLastError());
  std::wstring result(text);LocalFree(text);return result;
}
static void compareSDMetadata(PSECURITY_DESCRIPTOR expected,PSECURITY_DESCRIPTOR actual){
  PSID eOwner=nullptr,aOwner=nullptr,eGroup=nullptr,aGroup=nullptr;BOOL def=FALSE;
  check(GetSecurityDescriptorOwner(expected,&eOwner,&def)&&GetSecurityDescriptorOwner(actual,&aOwner,&def),"owner metadata");
  check(GetSecurityDescriptorGroup(expected,&eGroup,&def)&&GetSecurityDescriptorGroup(actual,&aGroup,&def),"group metadata");
  SECURITY_DESCRIPTOR_CONTROL ec=0,ac=0;DWORD rev=0;
  check(GetSecurityDescriptorControl(expected,&ec,&rev)&&GetSecurityDescriptorControl(actual,&ac,&rev),"control metadata");
  PACL ea=nullptr,aa=nullptr;BOOL present=FALSE;
  check(GetSecurityDescriptorDacl(expected,&present,&ea,&def)&&present&&ea&&GetSecurityDescriptorDacl(actual,&present,&aa,&def)&&present&&aa,"DACL metadata");
  ACL_SIZE_INFORMATION ei{},ai{};
  check(GetAclInformation(ea,&ei,sizeof(ei),AclSizeInformation)&&GetAclInformation(aa,&ai,sizeof(ai),AclSizeInformation),"ACL metadata");
  std::printf("SD_META owner_equal=%d group_equal=%d control_expected=%04x control_actual=%04x ace_expected=%lu ace_actual=%lu\n",
    EqualSid(eOwner,aOwner)!=0,EqualSid(eGroup,aGroup)!=0,(unsigned)ec,(unsigned)ac,ei.AceCount,ai.AceCount);
  for(DWORD i=0;i<ei.AceCount&&i<ai.AceCount&&i<16;i++){
    void* ep=nullptr;void* ap=nullptr;check(GetAce(ea,i,&ep)&&GetAce(aa,i,&ap),"ACE metadata");
    auto* eh=reinterpret_cast<ACE_HEADER*>(ep);auto* ah=reinterpret_cast<ACE_HEADER*>(ap);
    if(eh->AceType==ACCESS_ALLOWED_ACE_TYPE&&ah->AceType==ACCESS_ALLOWED_ACE_TYPE){
      auto* ev=reinterpret_cast<ACCESS_ALLOWED_ACE*>(ep);auto* av=reinterpret_cast<ACCESS_ALLOWED_ACE*>(ap);
      std::printf("ACE_META index=%lu flags_expected=%02x flags_actual=%02x mask_expected=%08lx mask_actual=%08lx sid_equal=%d\n",
        i,(unsigned)eh->AceFlags,(unsigned)ah->AceFlags,ev->Mask,av->Mask,EqualSid(&ev->SidStart,&av->SidStart)!=0);
    }else std::printf("ACE_META index=%lu type_expected=%u type_actual=%u\n",i,(unsigned)eh->AceType,(unsigned)ah->AceType);
  }
}
// Permit only BFE's documented 0x0400 normalization of an otherwise
// identical protected explicit DACL. No observed ACL is rewritten.
struct DescriptorFingerprint {
  std::wstring raw,normalized;
  SECURITY_DESCRIPTOR_CONTROL rawControl=0,normalizedControl=0;
};
static bool explicitProtected(PSECURITY_DESCRIPTOR sd,SECURITY_DESCRIPTOR_CONTROL &control) {
  DWORD rev=0;BOOL def=FALSE,present=FALSE;PSID owner=nullptr,group=nullptr;PACL acl=nullptr;
  const SECURITY_DESCRIPTOR_CONTROL required=SE_SELF_RELATIVE|SE_DACL_PROTECTED|SE_DACL_PRESENT;
  if(!sd||!IsValidSecurityDescriptor(sd)||!GetSecurityDescriptorControl(sd,&control,&rev)||rev!=1||
     (control!=required&&control!=(required|SE_DACL_AUTO_INHERITED)))return false;
  if(!GetSecurityDescriptorOwner(sd,&owner,&def)||def||!owner||!IsValidSid(owner)||
     !GetSecurityDescriptorGroup(sd,&group,&def)||def||!group||!IsValidSid(group)||
     !GetSecurityDescriptorDacl(sd,&present,&acl,&def)||!present||def||!acl||!IsValidAcl(acl))return false;
  ACL_SIZE_INFORMATION info{};
  if(!GetAclInformation(acl,&info,sizeof(info),AclSizeInformation)||info.AceCount==0||info.AceCount>64)return false;
  for(DWORD i=0;i<info.AceCount;++i){
    void* ap=nullptr;if(!GetAce(acl,i,&ap)||!ap)return false;
    auto* a=reinterpret_cast<ACE_HEADER*>(ap);
    if(a->AceFlags!=0||(a->AceType!=ACCESS_ALLOWED_ACE_TYPE&&a->AceType!=ACCESS_DENIED_ACE_TYPE))return false;
  }
  return true;
}
static DescriptorFingerprint fingerprint(PSECURITY_DESCRIPTOR intended) {
  DescriptorFingerprint f;
  check(explicitProtected(intended,f.rawControl),"trusted explicit protected SD");
  f.raw=canonicalSD(intended);
  DWORD sdSize=0,daclSize=0,saclSize=0,ownerSize=0,groupSize=0;
  check(!MakeAbsoluteSD(intended,nullptr,&sdSize,nullptr,&daclSize,nullptr,&saclSize,nullptr,&ownerSize,nullptr,&groupSize)
    &&GetLastError()==ERROR_INSUFFICIENT_BUFFER,"absolute SD size");
  std::vector<BYTE> abs(sdSize),da(daclSize),sa(saclSize),ow(ownerSize),gr(groupSize);
  auto* absolute=reinterpret_cast<PSECURITY_DESCRIPTOR>(abs.data());
  check(MakeAbsoluteSD(intended,absolute,&sdSize,reinterpret_cast<PACL>(da.data()),&daclSize,
    reinterpret_cast<PACL>(sa.data()),&saclSize,ow.data(),&ownerSize,gr.data(),&groupSize),"absolute SD");
  check(SetSecurityDescriptorControl(absolute,SE_DACL_AUTO_INHERITED,SE_DACL_AUTO_INHERITED),"normalize precisely one control flag",GetLastError());
  DWORD relativeSize=0;
  check(!MakeSelfRelativeSD(absolute,nullptr,&relativeSize)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER,"relative SD size");
  std::vector<BYTE> rel(relativeSize);auto* normalized=reinterpret_cast<PSECURITY_DESCRIPTOR>(rel.data());
  check(MakeSelfRelativeSD(absolute,normalized,&relativeSize),"relative SD");
  check(explicitProtected(normalized,f.normalizedControl)&&f.normalizedControl==(f.rawControl|SE_DACL_AUTO_INHERITED),
    "exact normalized control");
  f.normalized=canonicalSD(normalized);
  return f;
}
static bool matchesFingerprint(PSECURITY_DESCRIPTOR sd,const DescriptorFingerprint& f){
  SECURITY_DESCRIPTOR_CONTROL c=0;
  if(!explicitProtected(sd,c))return false;
  auto s=canonicalSD(sd);
  return (c==f.rawControl&&s==f.raw)||(c==f.normalizedControl&&s==f.normalized);
}
static bool verifyProtectedSD(HANDLE h,const GUID&k,SecFn get,const DescriptorFingerprint& f,PSECURITY_DESCRIPTOR intended){
  Mem<void> sd;
  ok(get(h,&k,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd.p),"get exact protected SD");
  compareSDMetadata(intended,sd.p);
  const bool same=matchesFingerprint(sd.p,f);
  std::printf("SD_CANONICAL_MATCH=%d\n",same);
  return same;
}
static void verifySyntheticDescriptor(const std::wstring& spec,const DescriptorFingerprint& f,bool expect){
  PSECURITY_DESCRIPTOR sd=nullptr;
  check(ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(),SDDL_REVISION_1,&sd,nullptr)!=0,"synthetic SD");
  bool accepted=matchesFingerprint(sd,f);
  LocalFree(sd);check(accepted==expect,"strict descriptor positive/negative comparison");
}
static std::wstring tokenSid(HANDLE token,TOKEN_INFORMATION_CLASS cls){
  DWORD n=0;GetTokenInformation(token,cls,nullptr,0,&n);
  check(n>0&&n<65536,"token SID bounds");
  std::vector<BYTE> bytes(n);
  check(GetTokenInformation(token,cls,bytes.data(),n,&n)!=0,"token SID",GetLastError());
  PSID sid=cls==TokenUser?reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid:
    reinterpret_cast<TOKEN_PRIMARY_GROUP*>(bytes.data())->PrimaryGroup;
  LPWSTR text=nullptr;check(IsValidSid(sid)&&ConvertSidToStringSidW(sid,&text),"SID text",GetLastError());
  std::wstring out(text);LocalFree(text);return out;
}
static void verifySD(HANDLE h,const GUID&k,SecFn get){
  Mem<void> sd;
  ok(get(h,&k,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd.p),"get SD inside readonly transaction");
  check(sd.p&&IsValidSecurityDescriptor(sd.p),"valid SD");
  PSID owner=nullptr,group=nullptr;BOOL def=FALSE,present=FALSE;PACL acl=nullptr;
  check(GetSecurityDescriptorOwner(sd.p,&owner,&def)&&owner&&IsValidSid(owner),"SD owner");
  check(GetSecurityDescriptorGroup(sd.p,&group,&def)&&group&&IsValidSid(group),"SD group");
  check(GetSecurityDescriptorDacl(sd.p,&present,&acl,&def)&&present&&acl&&IsValidAcl(acl),"SD non-null DACL");
}
static unsigned countScopeReferences(HANDLE h,const GUID& provider,const GUID& expectedLayer,unsigned expectExtras) {
  Tx tx(h,FWPM_TXN_READ_ONLY);
  unsigned extra=0,total=0;
  {
    Enumeration en(h,FwpmSubLayerDestroyEnumHandle0);
    ok(FwpmSubLayerCreateEnumHandle0(h,nullptr,&en.e),"sublayer enum");
    for(;;){Mem<FWPM_SUBLAYER0*> rows;UINT32 n=0;ok(FwpmSubLayerEnum0(h,en.e,128,&rows.p,&n),"sublayer page");
      total+=n;check(n<=128&&total<=131072,"sublayer bounds");
      for(UINT32 i=0;i<n;i++){check(rows.p&&rows.p[i],"sublayer row");auto*p=rows.p[i];
        if(p->providerKey&&eq(*p->providerKey,provider)&&!eq(p->subLayerKey,expectedLayer))extra++;}
      if(n<128)break;}en.close();
  }
  {
    Enumeration en(h,FwpmCalloutDestroyEnumHandle0);
    ok(FwpmCalloutCreateEnumHandle0(h,nullptr,&en.e),"callout enum");
    for(;;){Mem<FWPM_CALLOUT0*> rows;UINT32 n=0;ok(FwpmCalloutEnum0(h,en.e,128,&rows.p,&n),"callout page");
      total+=n;check(n<=128&&total<=131072,"callout bounds");
      for(UINT32 i=0;i<n;i++){check(rows.p&&rows.p[i],"callout row");auto*p=rows.p[i];if(p->providerKey&&eq(*p->providerKey,provider))extra++;}
      if(n<128)break;}en.close();
  }
  {
    Enumeration en(h,FwpmProviderContextDestroyEnumHandle0);
    ok(FwpmProviderContextCreateEnumHandle0(h,nullptr,&en.e),"context enum");
    for(;;){Mem<FWPM_PROVIDER_CONTEXT0*> rows;UINT32 n=0;ok(FwpmProviderContextEnum0(h,en.e,128,&rows.p,&n),"context page");
      total+=n;check(n<=128&&total<=131072,"context bounds");
      for(UINT32 i=0;i<n;i++){check(rows.p&&rows.p[i],"context row");auto*p=rows.p[i];if(p->providerKey&&eq(*p->providerKey,provider))extra++;}
      if(n<128)break;}en.close();
  }
  check(extra==expectExtras,"non-filter reference discrimination");
  tx.abort();
  std::printf("OWNERSHIP_REFS extra=%u\n",extra);
  return extra;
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
    // Separate dynamic namespace to prove exact protected DACL readback.
    GUID secureProvider=guid(),secureLayer=guid(),sibling=guid();
    HANDLE token=nullptr;check(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)!=0,"current token",GetLastError());
    auto owner=tokenSid(token,TokenUser),group=tokenSid(token,TokenPrimaryGroup);CloseHandle(token);
    // FWPM_GENERIC_ALL is explicit WFP access (not a file ACL).
    wchar_t rights[32]{};swprintf_s(rights,L"0x%08lx",(unsigned long)FWPM_GENERIC_ALL);
    std::wstring rule=std::wstring(L"(A;;")+rights+L";;;"+owner+L")";
    std::wstring spec=L"O:"+owner+L"G:"+group+L"D:P"+rule;
    PSECURITY_DESCRIPTOR sd=nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(),SDDL_REVISION_1,&sd,nullptr)!=0,"create protected SD",GetLastError());
    auto canonical=fingerprint(sd);bool providerSD=false,layerSD=false;
    const auto fixedPrefix=L"O:"+owner+L"G:"+group+L"D:";
    verifySyntheticDescriptor(spec,canonical,true);
    verifySyntheticDescriptor(fixedPrefix+L"PAI"+rule,canonical,true);
    verifySyntheticDescriptor(fixedPrefix+L"AI"+rule,canonical,false);
    verifySyntheticDescriptor(fixedPrefix+L"PAI(A;;0x1;;;"+owner+L")",canonical,false);
    verifySyntheticDescriptor(fixedPrefix+L"PAI(A;ID;"+std::wstring(rights)+L";;;"+owner+L")",canonical,false);
    verifySyntheticDescriptor(fixedPrefix+L"PAI"+rule+L"(A;;0x1;;;WD)",canonical,false);
    std::puts("SD_EXACT_NORMALIZATION_NEGATIVES_PASS");
    {
      Engine writable(true);
      {Tx tx(writable.h,0);FWPM_PROVIDER0 sp{};sp.providerKey=secureProvider;sp.displayData.name=const_cast<wchar_t*>(name);sp.providerData=marker;
        ok(FwpmProviderAdd0(writable.h,&sp,sd),"protected provider");
        FWPM_SUBLAYER0 sl{};sl.subLayerKey=secureLayer;sl.displayData.name=const_cast<wchar_t*>(name);sl.providerKey=&secureProvider;sl.providerData=marker;sl.weight=0x7ffe;
        ok(FwpmSubLayerAdd0(writable.h,&sl,sd),"protected sublayer");tx.commit();}
      {Tx tx(observer.h,FWPM_TXN_READ_ONLY);
        providerSD=verifyProtectedSD(observer.h,secureProvider,FwpmProviderGetSecurityInfoByKey0,canonical,sd);
        layerSD=verifyProtectedSD(observer.h,secureLayer,FwpmSubLayerGetSecurityInfoByKey0,canonical,sd);
        tx.abort();}
      countScopeReferences(observer.h,secureProvider,secureLayer,0);
      {Tx tx(writable.h,0);FWPM_SUBLAYER0 sl{};sl.subLayerKey=sibling;sl.displayData.name=const_cast<wchar_t*>(name);sl.providerKey=&secureProvider;sl.providerData=marker;sl.weight=0x7ffd;
        ok(FwpmSubLayerAdd0(writable.h,&sl,sd),"protected sibling sublayer");tx.commit();}
      countScopeReferences(observer.h,secureProvider,secureLayer,1);
    }
    // A native WFP enumeration is access-filtered. Deliberately create a
    // sibling with read access denied to THIS fixture identity, then restore
    // exact access and observe it reappear. Dynamic objects only; no traffic,
    // service, system ACL or unrelated filter is modified.
    GUID hiddenProvider=guid(),hiddenLayer=guid(),hiddenSibling=guid();
    const auto hideRule=std::wstring(L"(D;;")+[] {
        wchar_t value[32]{};swprintf_s(value,L"0x%08lx",(unsigned long)FWPM_ACTRL_READ);
        return std::wstring(value);
    }()+L";;;"+owner+L")";
    PSECURITY_DESCRIPTOR hiddenSD=nullptr;
    auto hideSpec=fixedPrefix+L"P"+hideRule+rule;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(hideSpec.c_str(),SDDL_REVISION_1,&hiddenSD,nullptr)!=0,"hidden sibling descriptor",GetLastError());
    {
      Engine writable(true);
      {Tx tx(writable.h,0);FWPM_PROVIDER0 p{};p.providerKey=hiddenProvider;p.displayData.name=const_cast<wchar_t*>(name);p.providerData=marker;
       ok(FwpmProviderAdd0(writable.h,&p,sd),"visibility provider");
       addLayer(writable.h,hiddenLayer,&hiddenProvider);
       FWPM_SUBLAYER0 sub{};sub.subLayerKey=hiddenSibling;sub.displayData.name=const_cast<wchar_t*>(name);sub.providerKey=&hiddenProvider;sub.providerData=marker;sub.weight=0x7ffd;
       ok(FwpmSubLayerAdd0(writable.h,&sub,hiddenSD),"hidden sibling added");tx.commit();}
      // Direct lookup versus successful enum: both are access-controlled.
      {Mem<FWPM_SUBLAYER0> row;DWORD r=FwpmSubLayerGetByKey0(observer.h,&hiddenSibling,&row.p);
       std::printf("HIDDEN_KEY_LOOKUP code=%08lx\n",r);check(r==ERROR_ACCESS_DENIED,"hidden known key refused",r);}
      countScopeReferences(observer.h,hiddenProvider,hiddenLayer,0);
      // The hidden dependency must block provider deletion even inside a
      // write transaction whose enumeration cannot see it. Never touch that
      // hidden key for deletion: the BFE dependency constraint is the oracle.
      {Tx tx(writable.h,0);ok(FwpmSubLayerDeleteByKey0(writable.h,&hiddenLayer),"stage owned sublayer while dependency hidden");
       DWORD r=FwpmProviderDeleteByKey0(writable.h,&hiddenProvider);
       std::printf("HIDDEN_DEPENDENCY_DELETE code=%08lx\n",r);
       check(r==FWP_E_IN_USE,"hidden reference blocks provider delete",r);tx.abort();}
      {Mem<FWPM_SUBLAYER0> row;ok(FwpmSubLayerGetByKey0(observer.h,&hiddenLayer,&row.p),"aborted hidden-dependency delete restored");}
      {Mem<FWPM_PROVIDER0> row;ok(FwpmProviderGetByKey0(observer.h,&hiddenProvider,&row.p),"aborted provider preserved");}
      {Mem<FWPM_SUBLAYER0> row;check(FwpmSubLayerGetByKey0(observer.h,&hiddenSibling,&row.p)==ERROR_ACCESS_DENIED,"hidden ACL preserved on abort");}
      countScopeReferences(observer.h,hiddenProvider,hiddenLayer,0);
      std::puts("HIDDEN_DEPENDENCY_ROLLBACK_PASS");
      // The exact fixture owner has WRITE_DAC and can restore its own
      // sibling's original ACL. The now-visible committed reference proves the
      // earlier successful enumeration did not establish completeness.
      BOOL present=FALSE,defaulted=FALSE;PACL acl=nullptr;
      check(GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted)&&present&&acl,"restore sibling DACL");
      ok(FwpmSubLayerSetSecurityInfoByKey0(writable.h,&hiddenSibling,DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr),"restore exact sibling read access");
      countScopeReferences(observer.h,hiddenProvider,hiddenLayer,1);
      std::puts("ACL_HIDDEN_REFERENCE_PROVED");
      // A late failure after a successful deletion must abort all changes.
      {Tx tx(writable.h,0);ok(FwpmSubLayerDeleteByKey0(writable.h,&hiddenLayer),"stage owned sublayer delete");
       DWORD r=FwpmProviderDeleteByKey0(writable.h,&hiddenProvider);
       check(r==FWP_E_IN_USE,"provider still referenced",r);tx.abort();}
      {Mem<FWPM_SUBLAYER0> row;ok(FwpmSubLayerGetByKey0(observer.h,&hiddenLayer,&row.p),"aborted delete restored");}
      countScopeReferences(observer.h,hiddenProvider,hiddenLayer,1);
      // An insertion collision after a new provider is added cannot leave
      // that provider or damage the existing sibling.
      GUID candidate=guid();
      {Tx tx(writable.h,0);FWPM_PROVIDER0 p{};p.providerKey=candidate;p.displayData.name=const_cast<wchar_t*>(name);p.providerData=marker;
       ok(FwpmProviderAdd0(writable.h,&p,sd),"staged new provider");
       FWPM_SUBLAYER0 sub{};sub.subLayerKey=hiddenSibling;sub.displayData.name=const_cast<wchar_t*>(name);sub.providerKey=&candidate;sub.providerData=marker;sub.weight=0x7ffd;
       DWORD r=FwpmSubLayerAdd0(writable.h,&sub,sd);
       check(r==FWP_E_ALREADY_EXISTS,"late key collision",r);tx.abort();}
      {Mem<FWPM_PROVIDER0> row;check(FwpmProviderGetByKey0(observer.h,&candidate,&row.p)==FWP_E_PROVIDER_NOT_FOUND,"aborted candidate absent");}
      countScopeReferences(observer.h,hiddenProvider,hiddenLayer,1);
      std::puts("ATOMIC_LATE_FAILURE_ROLLBACK_PASS");
    }
    // Two different hidden filter references: one to our sublayer only,
    // one to our provider through a separate fixture sublayer. Each must
    // prevent deleting the respective dependency, without a cascade.
    for (bool toProvider : {false,true}) {
      GUID scopedProvider=guid(),scopedLayer=guid(),foreignFixtureLayer=guid(),ownedFilter=guid(),hiddenFilter=guid();
      {
        Engine writable(true);
        wchar_t exe[32768]{};DWORD len=GetModuleFileNameW(nullptr,exe,32768);check(len&&len<32768,"own fixture path");
        Mem<FWP_BYTE_BLOB> app;ok(FwpmGetAppIdFromFileName0(exe,&app.p),"own app ID for hidden filters");
        {Tx tx(writable.h,0);FWPM_PROVIDER0 sp{};sp.providerKey=scopedProvider;sp.displayData.name=const_cast<wchar_t*>(name);sp.providerData=marker;
         ok(FwpmProviderAdd0(writable.h,&sp,sd),"fixture dependency provider");
         addLayer(writable.h,scopedLayer,&scopedProvider);addLayer(writable.h,foreignFixtureLayer,nullptr);
         addFilter(writable.h,ownedFilter,scopedLayer,&scopedProvider,app.p,8,sd);
         addFilter(writable.h,hiddenFilter,toProvider?foreignFixtureLayer:scopedLayer,
            toProvider?&scopedProvider:nullptr,app.p,15,hiddenSD);tx.commit();}
        check(readRefs(observer.h,scopedProvider,scopedLayer,{ownedFilter},false)==1,"hidden filter omitted from enum");
        {Mem<FWPM_FILTER0> row;check(FwpmFilterGetByKey0(observer.h,&hiddenFilter,&row.p)==ERROR_ACCESS_DENIED,"hidden filter exact lookup denied");}
        UINT64 id=0;
        {Mem<FWPM_FILTER0> row;ok(FwpmFilterGetByKey0(observer.h,&ownedFilter,&row.p),"owned filter before");id=row.p->filterId;}
        {Tx tx(writable.h,0);ok(FwpmFilterDeleteByKey0(writable.h,&ownedFilter),"stage exact own filter delete");
         DWORD r=FwpmSubLayerDeleteByKey0(writable.h,&scopedLayer);
         if(toProvider){ok(r,"own sublayer deletion without hidden sublayer reference");r=FwpmProviderDeleteByKey0(writable.h,&scopedProvider);}
         std::printf("HIDDEN_FILTER_DEPENDENCY target=%s code=%08lx\n",toProvider?"provider":"sublayer",r);
         check(r==FWP_E_IN_USE,"hidden filter dependency blocks deletion",r);tx.abort();}
        {Mem<FWPM_FILTER0> row;ok(FwpmFilterGetByKey0(observer.h,&ownedFilter,&row.p),"aborted own filter restored");check(row.p->filterId==id,"same filter after rollback");}
        {Mem<FWPM_SUBLAYER0> row;ok(FwpmSubLayerGetByKey0(observer.h,&scopedLayer,&row.p),"aborted own layer restored");}
        {Mem<FWPM_PROVIDER0> row;ok(FwpmProviderGetByKey0(observer.h,&scopedProvider,&row.p),"aborted own provider restored");}
        {Mem<FWPM_FILTER0> row;check(FwpmFilterGetByKey0(observer.h,&hiddenFilter,&row.p)==ERROR_ACCESS_DENIED,"hidden filter ACL preserved after abort");}
        check(readRefs(observer.h,scopedProvider,scopedLayer,{ownedFilter},false)==1,"exact visible owned filter restored");
        // Restore only the fixture-created filter ACL before dynamic cleanup.
        BOOL present=FALSE,defaulted=FALSE;PACL acl=nullptr;
        check(GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted)&&present&&acl,"restore hidden filter DACL");
        ok(FwpmFilterSetSecurityInfoByKey0(writable.h,&hiddenFilter,DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr),"restore fixture hidden filter read access");
        {Mem<FWPM_FILTER0> row;ok(FwpmFilterGetByKey0(observer.h,&hiddenFilter,&row.p),"hidden dependency preserved");}
      }
      check(readRefs(observer.h,scopedProvider,scopedLayer,{},false)==0,"hidden filter dependency fixture cleanup");
      std::puts(toProvider?"HIDDEN_PROVIDER_FILTER_ROLLBACK_PASS":"HIDDEN_SUBLAYER_FILTER_ROLLBACK_PASS");
    }
    // Non-filter dependencies are equally important: a general provider
    // context and a management-only (unregistered, unreferenced) callout.
    // Test only ephemeral GUIDs; no kernel driver or active callout/filter.
    for (bool context : {false,true}) {
      GUID scopedProvider=guid(),scopedLayer=guid(),hiddenObject=guid();
      {
        Engine writable(true);
        {Tx tx(writable.h,0);FWPM_PROVIDER0 p{};p.providerKey=scopedProvider;
         p.displayData.name=const_cast<wchar_t*>(name);p.providerData=marker;
         ok(FwpmProviderAdd0(writable.h,&p,sd),"non-filter fixture provider");
         addLayer(writable.h,scopedLayer,&scopedProvider);
         if(context){
           FWPM_PROVIDER_CONTEXT0 row{};row.providerContextKey=hiddenObject;
           row.displayData.name=const_cast<wchar_t*>(name);row.providerKey=&scopedProvider;
           row.providerData=marker;row.type=FWPM_GENERAL_CONTEXT;row.dataBuffer=&marker;
           ok(FwpmProviderContextAdd0(writable.h,&row,hiddenSD,nullptr),"hidden general context");
         }else{
           FWPM_CALLOUT0 row{};row.calloutKey=hiddenObject;row.displayData.name=const_cast<wchar_t*>(name);
           row.providerKey=&scopedProvider;row.providerData=marker;row.applicableLayer=FWPM_LAYER_ALE_AUTH_CONNECT_V4;
           ok(FwpmCalloutAdd0(writable.h,&row,hiddenSD,nullptr),"hidden management callout");
         }
         tx.commit();}
        if(context){Mem<FWPM_PROVIDER_CONTEXT0> row;check(FwpmProviderContextGetByKey0(observer.h,&hiddenObject,&row.p)==ERROR_ACCESS_DENIED,"hidden context lookup denied");}
        else {Mem<FWPM_CALLOUT0> row;check(FwpmCalloutGetByKey0(observer.h,&hiddenObject,&row.p)==ERROR_ACCESS_DENIED,"hidden callout lookup denied");}
        countScopeReferences(observer.h,scopedProvider,scopedLayer,0);
        {Tx tx(writable.h,0);ok(FwpmSubLayerDeleteByKey0(writable.h,&scopedLayer),"stage owned sublayer delete");
         DWORD r=FwpmProviderDeleteByKey0(writable.h,&scopedProvider);
         std::printf("HIDDEN_NONFILTER_DEPENDENCY target=%s code=%08lx\n",context?"context":"callout",r);
         check(r==FWP_E_IN_USE,"hidden non-filter dependency blocks delete",r);tx.abort();}
        {Mem<FWPM_SUBLAYER0> row;ok(FwpmSubLayerGetByKey0(observer.h,&scopedLayer,&row.p),"aborted owned layer restored");}
        {Mem<FWPM_PROVIDER0> row;ok(FwpmProviderGetByKey0(observer.h,&scopedProvider,&row.p),"aborted own provider restored");}
        BOOL present=FALSE,defaulted=FALSE;PACL acl=nullptr;
        check(GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted)&&present&&acl,"restore hidden non-filter DACL");
        if(context){Mem<FWPM_PROVIDER_CONTEXT0> row;
          check(FwpmProviderContextGetByKey0(observer.h,&hiddenObject,&row.p)==ERROR_ACCESS_DENIED,"context ACL preserved");
          ok(FwpmProviderContextSetSecurityInfoByKey0(writable.h,&hiddenObject,DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr),"restore context access");
          ok(FwpmProviderContextGetByKey0(observer.h,&hiddenObject,&row.p),"context preserved");
          check(row.p->providerKey&&eq(*row.p->providerKey,scopedProvider)&&row.p->type==FWPM_GENERAL_CONTEXT,"context reference preserved");
        }else{Mem<FWPM_CALLOUT0> row;
          check(FwpmCalloutGetByKey0(observer.h,&hiddenObject,&row.p)==ERROR_ACCESS_DENIED,"callout ACL preserved");
          ok(FwpmCalloutSetSecurityInfoByKey0(writable.h,&hiddenObject,DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr),"restore callout access");
          ok(FwpmCalloutGetByKey0(observer.h,&hiddenObject,&row.p),"callout preserved");
          check(row.p->providerKey&&eq(*row.p->providerKey,scopedProvider)&&eq(row.p->applicableLayer,FWPM_LAYER_ALE_AUTH_CONNECT_V4),"callout reference preserved");
        }
        countScopeReferences(observer.h,scopedProvider,scopedLayer,1);
      }
      countScopeReferences(observer.h,scopedProvider,scopedLayer,0);
      std::puts(context?"HIDDEN_CONTEXT_ROLLBACK_PASS":"HIDDEN_CALLOUT_ROLLBACK_PASS");
    }
    // Positive atomic OFF transaction: only own exact keys, no references.
    {
      GUID scopedProvider=guid(),scopedLayer=guid(),ownedFilter=guid();
      Engine writable(true);
      wchar_t exe[32768]{};DWORD len=GetModuleFileNameW(nullptr,exe,32768);check(len&&len<32768,"own fixture path");
      Mem<FWP_BYTE_BLOB> app;ok(FwpmGetAppIdFromFileName0(exe,&app.p),"own app ID for positive OFF");
      {Tx tx(writable.h,0);FWPM_PROVIDER0 p{};p.providerKey=scopedProvider;p.displayData.name=const_cast<wchar_t*>(name);p.providerData=marker;
       ok(FwpmProviderAdd0(writable.h,&p,sd),"OFF provider");addLayer(writable.h,scopedLayer,&scopedProvider);
       addFilter(writable.h,ownedFilter,scopedLayer,&scopedProvider,app.p,8,sd);tx.commit();}
      check(readRefs(observer.h,scopedProvider,scopedLayer,{ownedFilter},false)==1,"OFF exact initial scope");
      {Tx tx(writable.h,0);ok(FwpmFilterDeleteByKey0(writable.h,&ownedFilter),"OFF delete own filter");
       ok(FwpmSubLayerDeleteByKey0(writable.h,&scopedLayer),"OFF delete own layer");
       ok(FwpmProviderDeleteByKey0(writable.h,&scopedProvider),"OFF delete own provider");tx.commit();}
      check(readRefs(observer.h,scopedProvider,scopedLayer,{},false)==0,"OFF no references after commit");
      {Mem<FWPM_FILTER0> row;check(FwpmFilterGetByKey0(observer.h,&ownedFilter,&row.p)==FWP_E_FILTER_NOT_FOUND,"OFF filter absent");}
      {Mem<FWPM_SUBLAYER0> row;check(FwpmSubLayerGetByKey0(observer.h,&scopedLayer,&row.p)==FWP_E_SUBLAYER_NOT_FOUND,"OFF layer absent");}
      {Mem<FWPM_PROVIDER0> row;check(FwpmProviderGetByKey0(observer.h,&scopedProvider,&row.p)==FWP_E_PROVIDER_NOT_FOUND,"OFF provider absent");}
      std::puts("ATOMIC_EXACT_OFF_COMMIT_PASS");
    }
    LocalFree(hiddenSD);
    countScopeReferences(observer.h,hiddenProvider,hiddenLayer,0);
    LocalFree(sd);
    countScopeReferences(observer.h,secureProvider,secureLayer,0);
    check(providerSD&&layerSD,"canonical owner group DACL match");
    std::puts("ALL_READONLY_FIXTURE_CHECKS_PASS");return 0;
  }catch(const std::exception&){return 3;}
}

