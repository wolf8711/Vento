// Isolated WFP persistent transaction fixture. No global firewall, routes, network adapter,
// DNS, or external traffic changes. Filters target one copied fixture EXE,
// 127.0.0.1 TCP, exactly two own ephemeral echo-listener ports.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <rpc.h>
#include <sddl.h>
#include <cstdio>
#include <cwctype>
#include <cwchar>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Rpcrt4.lib")
#pragma comment(lib,"Advapi32.lib")
namespace fs=std::filesystem;
static int err(const char* operation,DWORD code){std::printf("%s error=0x%08lx\n",operation,code);return 3;}
static bool validPort(const wchar_t* s,unsigned short& port){
  wchar_t* end=nullptr;unsigned long p=wcstoul(s,&end,10);
  if(!s[0]||*end||p<1024||p>65535)return false;
  port=static_cast<unsigned short>(p);return true;
}
static bool ready(const wchar_t* name,const std::string& value){
  std::ofstream out{fs::path(name),std::ios::trunc};out<<value<<std::endl;return out.good();
}
static sockaddr_storage endpoint(int family,unsigned short port){
  sockaddr_storage addr{};
  if(family==AF_INET6){
    auto* a=reinterpret_cast<sockaddr_in6*>(&addr);a->sin6_family=AF_INET6;
    a->sin6_addr=in6addr_loopback;a->sin6_port=htons(port);
  }else{
    auto* a=reinterpret_cast<sockaddr_in*>(&addr);a->sin_family=AF_INET;
    a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);a->sin_port=htons(port);
  }
  return addr;
}
static int addressSize(int family){return family==AF_INET6?sizeof(sockaddr_in6):sizeof(sockaddr_in);}
static bool parseScope(const wchar_t* f,const wchar_t* p,int& family,int& protocol){
  std::wstring fs=f,ps=p;
  if(fs==L"4")family=AF_INET;else if(fs==L"6")family=AF_INET6;else return false;
  if(ps==L"tcp")protocol=IPPROTO_TCP;else if(ps==L"udp")protocol=IPPROTO_UDP;else return false;
  return true;
}
static int server(const wchar_t* file,int family,int protocol){
  const bool udp=protocol==IPPROTO_UDP;
  SOCKET s=socket(family,udp?SOCK_DGRAM:SOCK_STREAM,protocol);
  if(s==INVALID_SOCKET)return err("socket",WSAGetLastError());
  auto target=endpoint(family,0);
  if(bind(s,reinterpret_cast<sockaddr*>(&target),addressSize(family))==SOCKET_ERROR||
    (!udp&&listen(s,8)==SOCKET_ERROR)){int e=WSAGetLastError();closesocket(s);return err("listen",e);}
  int n=sizeof(target);if(getsockname(s,reinterpret_cast<sockaddr*>(&target),&n)==SOCKET_ERROR)return err("getsockname",WSAGetLastError());
  unsigned short port=family==AF_INET6?ntohs(reinterpret_cast<sockaddr_in6*>(&target)->sin6_port):ntohs(reinterpret_cast<sockaddr_in*>(&target)->sin_port);
  if(!ready(file,std::to_string(port)))return 3;
  while(true){
    if(udp){
      char b[64];sockaddr_storage peer{};int plen=sizeof(peer);
      int r=recvfrom(s,b,sizeof(b),0,reinterpret_cast<sockaddr*>(&peer),&plen);
      if(r==SOCKET_ERROR)return err("recvfrom",WSAGetLastError());
      if(r==32){std::printf("ECHO %.*s\n",r,b);std::fflush(stdout);
        if(sendto(s,b,r,0,reinterpret_cast<sockaddr*>(&peer),plen)!=r)return err("sendto",WSAGetLastError());}
      continue;
    }
    SOCKET c=accept(s,nullptr,nullptr);if(c==INVALID_SOCKET)return err("accept",WSAGetLastError());
    DWORD timeout=3000;setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
    char b[32];int got=0;
    while(got<32){int r=recv(c,b+got,32-got,0);if(r<=0)break;got+=r;}
    if(got==32){std::printf("ECHO %.*s\n",got,b);std::fflush(stdout);
      int sent=0;while(sent<got){int r=send(c,b+sent,got-sent,0);if(r<=0)break;sent+=r;}}
    closesocket(c);
  }
}
static int blockedOrError(const char* operation,int e){
  if(e==WSAEACCES){std::puts("WFP_BLOCKED");return 2;}return err(operation,e);
}
static int client(unsigned short port,const wchar_t* raw,int family,int protocol){
  std::string nonce;
  for(const wchar_t* p=raw;*p;++p){if(!iswalnum(*p)||*p>127||nonce.size()>=48)return 3;nonce.push_back(static_cast<char>(*p));}
  if(nonce.size()!=32)return 3;
  const bool udp=protocol==IPPROTO_UDP;
  SOCKET s=socket(family,udp?SOCK_DGRAM:SOCK_STREAM,protocol);if(s==INVALID_SOCKET)return err("socket",WSAGetLastError());
  u_long nonblock=1;ioctlsocket(s,FIONBIO,&nonblock);
  auto target=endpoint(family,port);
  int result=connect(s,reinterpret_cast<sockaddr*>(&target),addressSize(family)),e=0;
  if(result==SOCKET_ERROR){
    e=WSAGetLastError();
    if(e==WSAEWOULDBLOCK){
      fd_set write,except;FD_ZERO(&write);FD_ZERO(&except);FD_SET(s,&write);FD_SET(s,&except);
      timeval tv{4,0};int r=select(0,nullptr,&write,&except,&tv);
      if(r<=0){closesocket(s);return err("connect timeout",r==0?WSAETIMEDOUT:WSAGetLastError());}
      int size=sizeof(e);if(getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&size)==SOCKET_ERROR)e=WSAGetLastError();
    }
  }
  if(e){closesocket(s);return blockedOrError("connect",e);}
  nonblock=0;ioctlsocket(s,FIONBIO,&nonblock);
  DWORD timeout=3000;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
  setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
  if(send(s,nonce.data(),static_cast<int>(nonce.size()),0)!=static_cast<int>(nonce.size())){
    e=WSAGetLastError();closesocket(s);return blockedOrError("send",e);
  }
  unsigned short localPort=0;
  if(udp){sockaddr_storage local{};int n=sizeof(local);
    if(getsockname(s,reinterpret_cast<sockaddr*>(&local),&n)==SOCKET_ERROR){closesocket(s);return 3;}
    localPort=family==AF_INET6?ntohs(reinterpret_cast<sockaddr_in6*>(&local)->sin6_port):ntohs(reinterpret_cast<sockaddr_in*>(&local)->sin_port);
  }
  std::string reply;char b[64];
  while(reply.size()<nonce.size()){
    int r=recv(s,b,sizeof(b),0);
    if(r<=0){e=WSAGetLastError();closesocket(s);
      // Datagram rejection may be silent to the socket. The test MUST
      // correlate this exact local port with an independent WFP drop event.
      if(udp&&e==WSAETIMEDOUT&&localPort){std::printf("UDP_NO_ECHO localPort=%u\n",localPort);return 4;}
      return blockedOrError("recv",e);}
    reply.append(b,r);if(udp)break;
  }
  closesocket(s);if(reply!=nonce)return 3;std::puts("ECHO_OK");return 0;
}
static bool parseGuid(const wchar_t* s,GUID& g){
  return UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(s)),&g)==RPC_S_OK;
}
static const wchar_t* marker=L"Vento isolated WFP transaction QA";
struct Scope{GUID provider{},layer{},a{},b{};unsigned short pa=0,pb=0;};
static bool parseScopeTxn(wchar_t**argv,Scope& s){
  return parseGuid(argv[2],s.provider)&&parseGuid(argv[3],s.layer)&&parseGuid(argv[4],s.a)&&parseGuid(argv[5],s.b)&&
    validPort(argv[6],s.pa)&&validPort(argv[7],s.pb)&&s.pa!=s.pb&&
    !IsEqualGUID(s.a,s.b)&&!IsEqualGUID(s.provider,s.layer)&&!IsEqualGUID(s.provider,s.a)&&!IsEqualGUID(s.provider,s.b)&&
    !IsEqualGUID(s.layer,s.a)&&!IsEqualGUID(s.layer,s.b);
}
static bool named(const FWPM_DISPLAY_DATA0& d){return d.name&&wcscmp(d.name,marker)==0;}
static bool sameBlob(const FWP_BYTE_BLOB* a,const FWP_BYTE_BLOB* b){
  return a&&b&&a->size==b->size&&a->size&&a->data&&b->data&&memcmp(a->data,b->data,a->size)==0;
}
static DWORD fixtureAppId(FWP_BYTE_BLOB** value){
  wchar_t self[32768];DWORD n=GetModuleFileNameW(nullptr,self,32768);if(n==0||n>=32768)return ERROR_INVALID_NAME;
  auto path=fs::path(self).parent_path()/L"scope-a.exe";if(!fs::is_regular_file(path))return ERROR_FILE_NOT_FOUND;
  return FwpmGetAppIdFromFileName0(path.c_str(),value);
}
// Each of the four conditions must be present exactly once and equal to the
// own fixture; a look-alike, wrong app, address, protocol or port is rejected.
static bool exactFilter(const FWPM_FILTER0* f,const Scope& s,const GUID& key,unsigned short port,const FWP_BYTE_BLOB* app){
  if(!f)return false;
  // BFE may add the documented INDEXED metadata bit on readback. It
  // is an optimization, not a change of action, scope or persistence.
  // Never ignore DISABLED, BOOTTIME or any other flag.
  const UINT32 flags=f->flags & ~static_cast<UINT32>(FWPM_FILTER_FLAG_INDEXED);
  if(!named(f->displayData)||!IsEqualGUID(f->filterKey,key)||!f->providerKey||!IsEqualGUID(*f->providerKey,s.provider)||
     !IsEqualGUID(f->subLayerKey,s.layer)||!IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4)||
     flags!=FWPM_FILTER_FLAG_PERSISTENT||f->action.type!=FWP_ACTION_BLOCK||f->numFilterConditions!=4||!f->filterCondition){
    std::printf("FILTER_METADATA_MISMATCH name=%d key=%d provider=%d sublayer=%d layer=%d flags=0x%08lx expected=0x%08lx action=0x%08lx conds=%u\n",
      named(f->displayData),IsEqualGUID(f->filterKey,key),f->providerKey&&IsEqualGUID(*f->providerKey,s.provider),
      IsEqualGUID(f->subLayerKey,s.layer),IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4),
      f->flags,(DWORD)FWPM_FILTER_FLAG_PERSISTENT,(DWORD)f->action.type,f->numFilterConditions);
    return false;
  }
  unsigned seen=0;
  for(UINT32 i=0;i<f->numFilterConditions;i++){
    auto& c=f->filterCondition[i];auto& v=c.conditionValue;unsigned bit=0;
    if(c.matchType!=FWP_MATCH_EQUAL)return false;
    if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_ALE_APP_ID)&&v.type==FWP_BYTE_BLOB_TYPE&&sameBlob(v.byteBlob,app))bit=1;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_ADDRESS)&&v.type==FWP_UINT32&&v.uint32==INADDR_LOOPBACK)bit=2;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_PORT)&&v.type==FWP_UINT16&&v.uint16==port)bit=4;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_PROTOCOL)&&v.type==FWP_UINT8&&v.uint8==IPPROTO_TCP)bit=8;
    if(!bit||(seen&bit)){
      std::printf("FILTER_CONDITION_MISMATCH ordinal=%u type=%u match=%u expectedPort=%u appCondition=%d appMatches=%d addrCondition=%d portCondition=%d protocolCondition=%d\n",
        i,(unsigned)v.type,(unsigned)c.matchType,port,IsEqualGUID(c.fieldKey,FWPM_CONDITION_ALE_APP_ID),
        v.type==FWP_BYTE_BLOB_TYPE&&sameBlob(v.byteBlob,app),IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_ADDRESS),
        IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_PORT),IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_PROTOCOL));
      return false;
    }seen|=bit;
  }
  return seen==15;
}
struct Presence{bool provider=false,layer=false,a=false,b=false;};
static DWORD checkOwned(HANDLE h,const Scope& s,const FWP_BYTE_BLOB* app,Presence& p){
  FWPM_PROVIDER0* provider=nullptr;DWORD code=FwpmProviderGetByKey0(h,&s.provider,&provider);
  if(code==ERROR_SUCCESS){
    p.provider=true;bool exact=named(provider->displayData)&&IsEqualGUID(provider->providerKey,s.provider)&&
      provider->flags==FWPM_PROVIDER_FLAG_PERSISTENT;
    if(!exact)std::printf("PROVIDER_METADATA_MISMATCH name=%d key=%d flags=0x%08lx expected=0x%08lx\n",
      named(provider->displayData),IsEqualGUID(provider->providerKey,s.provider),provider->flags,(DWORD)FWPM_PROVIDER_FLAG_PERSISTENT);
    FwpmFreeMemory0(reinterpret_cast<void**>(&provider));if(!exact)return ERROR_INVALID_DATA;
  }else if(code!=FWP_E_PROVIDER_NOT_FOUND)return code;
  FWPM_SUBLAYER0* layer=nullptr;code=FwpmSubLayerGetByKey0(h,&s.layer,&layer);
  if(code==ERROR_SUCCESS){
    p.layer=true;bool exact=named(layer->displayData)&&IsEqualGUID(layer->subLayerKey,s.layer)&&layer->providerKey&&
      IsEqualGUID(*layer->providerKey,s.provider)&&layer->flags==FWPM_SUBLAYER_FLAG_PERSISTENT;
    if(!exact)std::printf("SUBLAYER_METADATA_MISMATCH name=%d key=%d provider=%d flags=0x%08lx expected=0x%08lx\n",
      named(layer->displayData),IsEqualGUID(layer->subLayerKey,s.layer),layer->providerKey&&IsEqualGUID(*layer->providerKey,s.provider),
      layer->flags,(DWORD)FWPM_SUBLAYER_FLAG_PERSISTENT);
    FwpmFreeMemory0(reinterpret_cast<void**>(&layer));if(!exact)return ERROR_INVALID_DATA;
  }else if(code!=FWP_E_SUBLAYER_NOT_FOUND)return code;
  for(int i=0;i<2;i++){
    const GUID& g=i?s.b:s.a;FWPM_FILTER0* f=nullptr;code=FwpmFilterGetByKey0(h,&g,&f);
    if(code==ERROR_SUCCESS){
      if(i)p.b=true;else p.a=true;
      bool exact=exactFilter(f,s,g,i?s.pb:s.pa,app);FwpmFreeMemory0(reinterpret_cast<void**>(&f));
      if(!exact)return ERROR_INVALID_DATA;
    }else if(code!=FWP_E_FILTER_NOT_FOUND)return code;
  }
  return ERROR_SUCCESS;
}
static DWORD insertOwned(HANDLE h,const Scope& s,FWP_BYTE_BLOB* app){
  FWPM_PROVIDER0 p{};p.providerKey=s.provider;p.displayData.name=const_cast<wchar_t*>(marker);p.flags=FWPM_PROVIDER_FLAG_PERSISTENT;
  DWORD c=FwpmProviderAdd0(h,&p,nullptr);if(c!=ERROR_SUCCESS)return c;
  FWPM_SUBLAYER0 sub{};sub.subLayerKey=s.layer;sub.providerKey=const_cast<GUID*>(&s.provider);sub.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;
  sub.displayData.name=const_cast<wchar_t*>(marker);sub.weight=0x100;
  c=FwpmSubLayerAdd0(h,&sub,nullptr);if(c!=ERROR_SUCCESS)return c;
  for(int i=0;i<2;i++){
    FWPM_FILTER_CONDITION0 conditions[4]{};
    conditions[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;conditions[0].matchType=FWP_MATCH_EQUAL;
    conditions[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;conditions[0].conditionValue.byteBlob=app;
    conditions[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;conditions[1].matchType=FWP_MATCH_EQUAL;
    conditions[1].conditionValue.type=FWP_UINT32;conditions[1].conditionValue.uint32=INADDR_LOOPBACK;
    conditions[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;conditions[2].matchType=FWP_MATCH_EQUAL;
    conditions[2].conditionValue.type=FWP_UINT16;conditions[2].conditionValue.uint16=i?s.pb:s.pa;
    conditions[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;conditions[3].matchType=FWP_MATCH_EQUAL;
    conditions[3].conditionValue.type=FWP_UINT8;conditions[3].conditionValue.uint8=IPPROTO_TCP;
    FWPM_FILTER0 f{};f.filterKey=i?s.b:s.a;f.providerKey=const_cast<GUID*>(&s.provider);
    f.displayData.name=const_cast<wchar_t*>(marker);f.flags=FWPM_FILTER_FLAG_PERSISTENT;
    f.subLayerKey=s.layer;f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.weight.type=FWP_UINT8;f.weight.uint8=15;
    f.numFilterConditions=4;f.filterCondition=conditions;f.action.type=FWP_ACTION_BLOCK;
    UINT64 id=0;c=FwpmFilterAdd0(h,&f,nullptr,&id);if(c!=ERROR_SUCCESS)return c;
    std::printf("STAGED_FILTER %d id=%llu\n",i,id);std::fflush(stdout);
  }
  return ERROR_SUCCESS;
}
static bool anyPresent(const Presence& p){return p.provider||p.layer||p.a||p.b;}
static bool allPresent(const Presence& p){return p.provider&&p.layer&&p.a&&p.b;}
static int transact(const Scope& s,const std::wstring& mode,const wchar_t* readyFile){
  HANDLE h=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&h);
  if(code!=ERROR_SUCCESS)return err("open",code);
  FWP_BYTE_BLOB* app=nullptr;code=fixtureAppId(&app);
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(h);return err("app",code);}
  code=FwpmTransactionBegin0(h,0);if(code!=ERROR_SUCCESS){FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmEngineClose0(h);return err("begin",code);}
  Presence p;code=checkOwned(h,s,app,p);
  if(code==ERROR_SUCCESS&&anyPresent(p))code=ERROR_ALREADY_EXISTS;
  if(code==ERROR_SUCCESS)code=insertOwned(h,s,app);
  if(code!=ERROR_SUCCESS){FwpmTransactionAbort0(h);FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmEngineClose0(h);return err("stage",code);}
  if(mode==L"crash-before"){
    if(!ready(readyFile,"1")){FwpmTransactionAbort0(h);FwpmEngineClose0(h);return 3;}
    Sleep(INFINITE);return 3; // test kills before commit: entire transaction must vanish
  }
  if(mode==L"abort")code=FwpmTransactionAbort0(h);
  else if(mode==L"commit")code=FwpmTransactionCommit0(h);
  else{FwpmTransactionAbort0(h);code=ERROR_INVALID_PARAMETER;}
  FwpmFreeMemory0(reinterpret_cast<void**>(&app));
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(h);return err("finish",code);}
  if(mode==L"commit"){
    if(!ready(readyFile,"1")){FwpmEngineClose0(h);return 3;}
    Sleep(INFINITE);return 3; // test kills: committed full bundle must persist
  }
  FwpmEngineClose0(h);return 0;
}
static int inspectOrOff(const Scope& s,const std::wstring& mode,const wchar_t* readyFile=nullptr){
  HANDLE h=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&h);
  if(code!=ERROR_SUCCESS)return err("open",code);
  FWP_BYTE_BLOB* app=nullptr;code=fixtureAppId(&app);
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(h);return err("app",code);}
  bool off=mode==L"off"||mode==L"off-abort"||mode==L"off-crash";code=FwpmTransactionBegin0(h,off?0:FWPM_TXN_READ_ONLY);
  if(code!=ERROR_SUCCESS){FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmEngineClose0(h);return err("begin inspection",code);}
  Presence p;code=checkOwned(h,s,app,p);
  if(code==ERROR_SUCCESS){
    if(mode==L"present"&&!allPresent(p))code=ERROR_NOT_FOUND;
    if(mode==L"absent"&&anyPresent(p))code=ERROR_ALREADY_EXISTS;
    if(off&&mode!=L"off"&&!allPresent(p))code=ERROR_NOT_FOUND;
    if(off&&code==ERROR_SUCCESS){
      if(p.a)code=FwpmFilterDeleteByKey0(h,&s.a);
      if(code==ERROR_SUCCESS&&p.b)code=FwpmFilterDeleteByKey0(h,&s.b);
      if(code==ERROR_SUCCESS&&p.layer)code=FwpmSubLayerDeleteByKey0(h,&s.layer);
      if(code==ERROR_SUCCESS&&p.provider)code=FwpmProviderDeleteByKey0(h,&s.provider);
    }
  }
  if(code==ERROR_SUCCESS&&mode==L"off-crash"){
    if(!ready(readyFile,"1")){FwpmTransactionAbort0(h);FwpmEngineClose0(h);return 3;}
    std::puts("OFF_DELETIONS_STAGED");std::fflush(stdout);
    Sleep(INFINITE);return 3; // owner killed before commit; live rules must remain
  }
  if(code==ERROR_SUCCESS){
    if(mode==L"off-abort")code=FwpmTransactionAbort0(h);
    else code=FwpmTransactionCommit0(h);
  } else FwpmTransactionAbort0(h);
  FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmEngineClose0(h);
  if(code!=ERROR_SUCCESS)return err("verify exact ownership / OFF",code);
  std::puts(mode==L"off-abort"?"OWNED_OFF_ABORTED":off?"OWNED_BUNDLE_REMOVED":"OWNED_BUNDLE_STATE_OK");return 0;
}
// A dynamic sibling references this fixture's persistent provider, but its
// exact key is access-hidden to the current identity. No traffic rule added.
// Closing/killing this owner removes ONLY its own dynamic object.
static int hiddenDependency(const Scope& s,const GUID& sibling,const wchar_t* readyFile){
  if(IsEqualGUID(sibling,s.provider)||IsEqualGUID(sibling,s.layer)||IsEqualGUID(sibling,s.a)||IsEqualGUID(sibling,s.b))return 3;
  HANDLE token=nullptr;DWORD len=0;
  if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return err("token",GetLastError());
  GetTokenInformation(token,TokenUser,nullptr,0,&len);
  if(!len){CloseHandle(token);return 3;}
  std::vector<BYTE> bytes(len);
  if(!GetTokenInformation(token,TokenUser,bytes.data(),len,&len)){CloseHandle(token);return 3;}
  CloseHandle(token);
  LPWSTR sid=nullptr;
  if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid,&sid))return 3;
  wchar_t readMask[32]{},allMask[32]{};
  swprintf_s(readMask,L"0x%08lx",(unsigned long)FWPM_ACTRL_READ);
  swprintf_s(allMask,L"0x%08lx",(unsigned long)FWPM_GENERIC_ALL);
  std::wstring spec=std::wstring(L"O:")+sid+L"D:P(D;;"+readMask+L";;;"+sid+L")(A;;"+allMask+L";;;"+sid+L")";
  LocalFree(sid);
  PSECURITY_DESCRIPTOR sd=nullptr;
  if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(),SDDL_REVISION_1,&sd,nullptr))return err("hidden ACL",GetLastError());
  FWPM_SESSION0 session{};session.flags=FWPM_SESSION_FLAG_DYNAMIC;session.txnWaitTimeoutInMSec=2000;
  HANDLE h=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&h);
  if(code!=ERROR_SUCCESS){LocalFree(sd);return err("dependency open",code);}
  FWP_BYTE_BLOB* app=nullptr;
  code=fixtureAppId(&app);
  Presence p;
  if(code==ERROR_SUCCESS)code=checkOwned(h,s,app,p);
  if(app)FwpmFreeMemory0(reinterpret_cast<void**>(&app));
  if(code==ERROR_SUCCESS&&!allPresent(p))code=ERROR_NOT_FOUND;
  if(code==ERROR_SUCCESS){
    FWPM_SUBLAYER0 sub{};sub.subLayerKey=sibling;sub.providerKey=const_cast<GUID*>(&s.provider);
    sub.displayData.name=const_cast<wchar_t*>(L"Vento isolated hidden dependency QA");sub.weight=0x101;
    code=FwpmSubLayerAdd0(h,&sub,sd);
  }
  LocalFree(sd);
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(h);return err("add dependency",code);}
  FWPM_SUBLAYER0* row=nullptr;code=FwpmSubLayerGetByKey0(h,&sibling,&row);
  if(row)FwpmFreeMemory0(reinterpret_cast<void**>(&row));
  if(code!=ERROR_ACCESS_DENIED){FwpmEngineClose0(h);return err("expected hidden key lookup denied",code);}
  std::puts("PERSISTENT_HIDDEN_DEPENDENCY_READY");std::fflush(stdout);
  if(!ready(readyFile,"1")){FwpmEngineClose0(h);return 3;}
  Sleep(INFINITE);return 3;
}
int wmain(int argc,wchar_t**argv){
  if(argc<2)return 3;std::wstring op=argv[1];
  if(op==L"server"&&argc==5){int f,p;if(!parseScope(argv[3],argv[4],f,p)||f!=AF_INET||p!=IPPROTO_TCP)return 3;WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;return server(argv[2],f,p);}
  if(op==L"client"&&argc==6){unsigned short port;int f,p;if(!validPort(argv[2],port)||!parseScope(argv[4],argv[5],f,p)||f!=AF_INET||p!=IPPROTO_TCP)return 3;WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;int r=client(port,argv[3],f,p);WSACleanup();return r;}
  Scope s;if(argc<8||!parseScopeTxn(argv,s))return 3;
  if(op==L"txn"&&argc==10){std::wstring mode=argv[8];if(mode!=L"abort"&&mode!=L"commit"&&mode!=L"crash-before")return 3;return transact(s,mode,argv[9]);}
  if(op==L"verify"&&argc==9){std::wstring mode=argv[8];if(mode!=L"present"&&mode!=L"absent")return 3;return inspectOrOff(s,mode);}
  if(op==L"off"&&argc==8)return inspectOrOff(s,L"off");
  if(op==L"off-abort"&&argc==8)return inspectOrOff(s,L"off-abort");
  if(op==L"off-crash"&&argc==9)return inspectOrOff(s,L"off-crash",argv[8]);
  if(op==L"dependency"&&argc==10){GUID sibling{};if(!parseGuid(argv[8],sibling))return 3;return hiddenDependency(s,sibling,argv[9]);}
  return 3;
}
