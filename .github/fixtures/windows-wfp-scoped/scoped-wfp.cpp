// Isolated WFP lifetime fixture. No global firewall, routes, network adapter,
// DNS, or external traffic changes. Filters target one copied fixture EXE,
// 127.0.0.1 or ::1, TCP or UDP, and its own ephemeral echo-listener port.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <rpc.h>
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
static int addFilter(const GUID& id,unsigned short port,bool persistent,const wchar_t* readyFile,int family,int protocol){
  // The target path is derived from this fixture's own directory, never
  // arbitrary input. The unique test copy cannot be a system executable.
  wchar_t self[32768];DWORD n=GetModuleFileNameW(nullptr,self,32768);if(n==0||n>=32768)return 3;
  fs::path target=fs::path(self).parent_path()/L"scope-a.exe";
  if(!fs::is_regular_file(target))return 3;
  FWPM_SESSION0 session{};session.flags=persistent?0:FWPM_SESSION_FLAG_DYNAMIC;
  HANDLE engine=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&engine);
  if(code!=ERROR_SUCCESS)return err("FwpmEngineOpen0",code);
  FWP_BYTE_BLOB* appId=nullptr;code=FwpmGetAppIdFromFileName0(target.c_str(),&appId);
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(engine);return err("FwpmGetAppId",code);}
  FWPM_FILTER_CONDITION0 conditions[4]{};
  conditions[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;conditions[0].matchType=FWP_MATCH_EQUAL;
  conditions[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;conditions[0].conditionValue.byteBlob=appId;
  conditions[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;conditions[1].matchType=FWP_MATCH_EQUAL;
  FWP_BYTE_ARRAY16 loop6{};
  if(family==AF_INET6){
    loop6.byteArray16[15]=1;conditions[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;
    conditions[1].conditionValue.byteArray16=&loop6;
  }else{conditions[1].conditionValue.type=FWP_UINT32;conditions[1].conditionValue.uint32=INADDR_LOOPBACK;}
  conditions[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;conditions[2].matchType=FWP_MATCH_EQUAL;
  conditions[2].conditionValue.type=FWP_UINT16;conditions[2].conditionValue.uint16=port;
  conditions[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;conditions[3].matchType=FWP_MATCH_EQUAL;
  conditions[3].conditionValue.type=FWP_UINT8;conditions[3].conditionValue.uint8=static_cast<UINT8>(protocol);
  FWPM_FILTER0 filter{};filter.filterKey=id;
  filter.displayData.name=const_cast<wchar_t*>(L"Scoped loopback QA fixture");
  filter.flags=persistent?FWPM_FILTER_FLAG_PERSISTENT:0;
  filter.layerKey=family==AF_INET6?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_ALE_AUTH_CONNECT_V4;filter.subLayerKey=FWPM_SUBLAYER_UNIVERSAL;
  filter.weight.type=FWP_UINT8;filter.weight.uint8=15;
  filter.numFilterConditions=4;filter.filterCondition=conditions;filter.action.type=FWP_ACTION_BLOCK;
  UINT64 filterId=0;code=FwpmFilterAdd0(engine,&filter,nullptr,&filterId);
  FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(engine);return err("FwpmFilterAdd0",code);}
  if(!ready(readyFile,std::to_string(filterId))){FwpmFilterDeleteByKey0(engine,&id);FwpmEngineClose0(engine);return 3;}
  std::printf("FILTER_ADDED id=%llu persistent=%d\n",filterId,persistent);std::fflush(stdout);
  Sleep(INFINITE);return 3;
}
static int lookup(const GUID& id,bool remove){
  HANDLE engine=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine);
  if(code!=ERROR_SUCCESS)return err("FwpmEngineOpen0",code);
  FWPM_FILTER0* filter=nullptr;
  code=FwpmFilterGetByKey0(engine,&id,&filter);
  if(code==FWP_E_FILTER_NOT_FOUND){FwpmEngineClose0(engine);return 1;}
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(engine);return err("FwpmFilterGetByKey0",code);}
  // Cleanup only filters created by this fixture: exact GUID plus exact
  // marker and scope; never a supplied arbitrary system filter.
  bool scoped=filter->displayData.name&&wcscmp(filter->displayData.name,L"Scoped loopback QA fixture")==0
    && (IsEqualGUID(filter->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4)||IsEqualGUID(filter->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V6))
    && filter->numFilterConditions==4&&filter->action.type==FWP_ACTION_BLOCK;
  FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  if(!scoped){FwpmEngineClose0(engine);return 3;}
  if(remove)code=FwpmFilterDeleteByKey0(engine,&id);
  FwpmEngineClose0(engine);
  if(code!=ERROR_SUCCESS)return err("FwpmFilterDeleteByKey0",code);
  return 0;
}
static int dropWitness(UINT64 filterId,unsigned short port,unsigned short localPort,int family,int protocol){
  wchar_t self[32768];DWORD n=GetModuleFileNameW(nullptr,self,32768);if(n==0||n>=32768)return 3;
  fs::path target=fs::path(self).parent_path()/L"scope-a.exe";
  HANDLE engine=nullptr;DWORD code=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine);
  if(code!=ERROR_SUCCESS)return err("FwpmEngineOpen0",code);
  FWP_VALUE0* collect=nullptr;code=FwpmEngineGetOption0(engine,FWPM_ENGINE_COLLECT_NET_EVENTS,&collect);
  if(code!=ERROR_SUCCESS||!collect||collect->type!=FWP_UINT32||!collect->uint32){
    FwpmFreeMemory0(reinterpret_cast<void**>(&collect));FwpmEngineClose0(engine);
    std::puts("WFP_NET_EVENTS_NOT_AVAILABLE");return 3;
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&collect));
  FWP_BYTE_BLOB* appId=nullptr;code=FwpmGetAppIdFromFileName0(target.c_str(),&appId);
  if(code!=ERROR_SUCCESS){FwpmEngineClose0(engine);return err("FwpmGetAppId",code);}
  FWPM_FILTER_CONDITION0 conditions[5]{};
  conditions[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;conditions[0].matchType=FWP_MATCH_EQUAL;
  conditions[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;conditions[0].conditionValue.byteBlob=appId;
  conditions[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;conditions[1].matchType=FWP_MATCH_EQUAL;
  FWP_BYTE_ARRAY16 loop6{};
  if(family==AF_INET6){loop6.byteArray16[15]=1;conditions[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;conditions[1].conditionValue.byteArray16=&loop6;}
  else{conditions[1].conditionValue.type=FWP_UINT32;conditions[1].conditionValue.uint32=INADDR_LOOPBACK;}
  conditions[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;conditions[2].matchType=FWP_MATCH_EQUAL;
  conditions[2].conditionValue.type=FWP_UINT16;conditions[2].conditionValue.uint16=port;
  conditions[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;conditions[3].matchType=FWP_MATCH_EQUAL;
  conditions[3].conditionValue.type=FWP_UINT8;conditions[3].conditionValue.uint8=static_cast<UINT8>(protocol);
  conditions[4].fieldKey=FWPM_CONDITION_IP_LOCAL_PORT;conditions[4].matchType=FWP_MATCH_EQUAL;
  conditions[4].conditionValue.type=FWP_UINT16;conditions[4].conditionValue.uint16=localPort;
  FWPM_NET_EVENT_ENUM_TEMPLATE0 query{};GetSystemTimeAsFileTime(&query.endTime);
  ULARGE_INTEGER t{};t.LowPart=query.endTime.dwLowDateTime;t.HighPart=query.endTime.dwHighDateTime;
  t.QuadPart-=30ull*10000000ull;query.startTime.dwLowDateTime=t.LowPart;query.startTime.dwHighDateTime=t.HighPart;
  query.numFilterConditions=5;query.filterCondition=conditions;
  HANDLE handle=nullptr;code=FwpmNetEventCreateEnumHandle0(engine,&query,&handle);
  unsigned matched=0;
  if(code==ERROR_SUCCESS){
    for(;;){
      FWPM_NET_EVENT0** events=nullptr;UINT32 count=0;code=FwpmNetEventEnum0(engine,handle,128,&events,&count);
      if(code!=ERROR_SUCCESS){FwpmFreeMemory0(reinterpret_cast<void**>(&events));break;}
      for(UINT32 i=0;i<count;i++){
        auto* e=events[i];
        if(e&&e->type==FWPM_NET_EVENT_TYPE_CLASSIFY_DROP&&e->classifyDrop&&e->classifyDrop->filterId==filterId)matched++;
      }
      FwpmFreeMemory0(reinterpret_cast<void**>(&events));if(count<128)break;
    }
    FwpmNetEventDestroyEnumHandle0(engine,handle);
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&appId));FwpmEngineClose0(engine);
  if(code!=ERROR_SUCCESS)return err("FwpmNetEventEnum",code);
  if(!matched){std::puts("NO_EXACT_DROP_EVENT");return 1;}
  std::printf("WFP_DROP_VERIFIED filterId=%llu localPort=%u count=%u\n",filterId,localPort,matched);return 0;
}
int wmain(int argc,wchar_t**argv){
  if(argc<2)return 3;std::wstring op=argv[1];
  if(op==L"server"&&argc==5){int f,p;if(!parseScope(argv[3],argv[4],f,p))return 3;WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;return server(argv[2],f,p);}
  if(op==L"client"&&argc==6){unsigned short port;int f,p;if(!validPort(argv[2],port)||!parseScope(argv[4],argv[5],f,p))return 3;WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;int r=client(port,argv[3],f,p);WSACleanup();return r;}
  if(op==L"drop"&&argc==7){
    wchar_t* end=nullptr;UINT64 filterId=wcstoull(argv[2],&end,10);unsigned short port,localPort;int family,protocol;
    if(!filterId||*end||!validPort(argv[3],port)||!validPort(argv[4],localPort)||!parseScope(argv[5],argv[6],family,protocol))return 3;
    return dropWitness(filterId,port,localPort,family,protocol);
  }
  GUID id{};if(argc<3||!parseGuid(argv[2],id))return 3;
  if(op==L"query"&&argc==3)return lookup(id,false);
  if(op==L"cleanup"&&argc==3)return lookup(id,true);
  if(op==L"owner"&&argc==8){unsigned short port;int f,p;if(!validPort(argv[3],port)||!parseScope(argv[6],argv[7],f,p))return 3;std::wstring mode=argv[4];if(mode!=L"dynamic"&&mode!=L"persistent")return 3;return addFilter(id,port,mode==L"persistent",argv[5],f,p);}
  return 3;
}
