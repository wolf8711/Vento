// Isolated WFP lifetime fixture. No global firewall, routes, network adapter,
// DNS, or external traffic changes. Filters target one copied fixture EXE,
// 127.0.0.1, TCP, and its own ephemeral echo-listener port.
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
static int server(const wchar_t* file){
  SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
  if(s==INVALID_SOCKET)return err("socket",WSAGetLastError());
  sockaddr_in target{};target.sin_family=AF_INET;target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(bind(s,reinterpret_cast<sockaddr*>(&target),sizeof(target))==SOCKET_ERROR||
    listen(s,8)==SOCKET_ERROR){int e=WSAGetLastError();closesocket(s);return err("listen",e);}
  int n=sizeof(target);if(getsockname(s,reinterpret_cast<sockaddr*>(&target),&n)==SOCKET_ERROR)return err("getsockname",WSAGetLastError());
  if(!ready(file,std::to_string(ntohs(target.sin_port))))return 3;
  while(true){
    SOCKET c=accept(s,nullptr,nullptr);if(c==INVALID_SOCKET)return err("accept",WSAGetLastError());
    DWORD timeout=3000;setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
    char b[32];int got=0;
    while(got<32){int r=recv(c,b+got,32-got,0);if(r<=0)break;got+=r;}
    if(got==32){std::printf("ECHO %.*s\n",got,b);std::fflush(stdout);
      int sent=0;while(sent<got){int r=send(c,b+sent,got-sent,0);if(r<=0)break;sent+=r;}}

    closesocket(c);
  }
}
static int client(unsigned short port,const wchar_t* raw){
  std::string nonce;
  for(const wchar_t* p=raw;*p;++p){if(!iswalnum(*p)||*p>127||nonce.size()>=48)return 3;nonce.push_back(static_cast<char>(*p));}
  if(nonce.size()!=32)return 3;
  SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s==INVALID_SOCKET)return err("socket",WSAGetLastError());
  u_long nonblock=1;ioctlsocket(s,FIONBIO,&nonblock);
  sockaddr_in target{};target.sin_family=AF_INET;target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);target.sin_port=htons(port);
  int result=connect(s,reinterpret_cast<sockaddr*>(&target),sizeof(target)),e=0;
  if(result==SOCKET_ERROR){
    e=WSAGetLastError();
    if(e==WSAEWOULDBLOCK){
      fd_set write,except;FD_ZERO(&write);FD_ZERO(&except);FD_SET(s,&write);FD_SET(s,&except);
      timeval tv{4,0};int r=select(0,nullptr,&write,&except,&tv);
      if(r<=0){closesocket(s);return err("connect timeout",r==0?WSAETIMEDOUT:WSAGetLastError());}
      int size=sizeof(e);if(getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&size)==SOCKET_ERROR)e=WSAGetLastError();
    }
  }
  if(e){closesocket(s);if(e==WSAEACCES){std::puts("WFP_BLOCKED");return 2;}return err("connect",e);}
  nonblock=0;ioctlsocket(s,FIONBIO,&nonblock);
  DWORD timeout=3000;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
  setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
  if(send(s,nonce.data(),static_cast<int>(nonce.size()),0)!=static_cast<int>(nonce.size())){closesocket(s);return 3;}
  std::string reply;char b[64];
  while(reply.size()<nonce.size()){int r=recv(s,b,sizeof(b),0);if(r<=0){closesocket(s);return 3;}reply.append(b,r);}
  closesocket(s);if(reply!=nonce)return 3;std::puts("ECHO_OK");return 0;
}
static bool parseGuid(const wchar_t* s,GUID& g){
  return UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(s)),&g)==RPC_S_OK;
}
static int addFilter(const GUID& id,unsigned short port,bool persistent,const wchar_t* readyFile){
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
  conditions[1].conditionValue.type=FWP_UINT32;conditions[1].conditionValue.uint32=INADDR_LOOPBACK;
  conditions[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;conditions[2].matchType=FWP_MATCH_EQUAL;
  conditions[2].conditionValue.type=FWP_UINT16;conditions[2].conditionValue.uint16=port;
  conditions[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;conditions[3].matchType=FWP_MATCH_EQUAL;
  conditions[3].conditionValue.type=FWP_UINT8;conditions[3].conditionValue.uint8=IPPROTO_TCP;
  FWPM_FILTER0 filter{};filter.filterKey=id;
  filter.displayData.name=const_cast<wchar_t*>(L"Scoped loopback QA fixture");
  filter.flags=persistent?FWPM_FILTER_FLAG_PERSISTENT:0;
  filter.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;filter.subLayerKey=FWPM_SUBLAYER_UNIVERSAL;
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
    && IsEqualGUID(filter->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4)
    && filter->numFilterConditions==4&&filter->action.type==FWP_ACTION_BLOCK;
  FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  if(!scoped){FwpmEngineClose0(engine);return 3;}
  if(remove)code=FwpmFilterDeleteByKey0(engine,&id);
  FwpmEngineClose0(engine);
  if(code!=ERROR_SUCCESS)return err("FwpmFilterDeleteByKey0",code);
  return 0;
}
int wmain(int argc,wchar_t**argv){
  if(argc<2)return 3;std::wstring op=argv[1];
  if(op==L"server"&&argc==3){WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;return server(argv[2]);}
  if(op==L"client"&&argc==4){unsigned short port;if(!validPort(argv[2],port))return 3;WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 3;int r=client(port,argv[3]);WSACleanup();return r;}
  GUID id{};if(argc<3||!parseGuid(argv[2],id))return 3;
  if(op==L"query"&&argc==3)return lookup(id,false);
  if(op==L"cleanup"&&argc==3)return lookup(id,true);
  if(op==L"owner"&&argc==6){unsigned short port;if(!validPort(argv[3],port))return 3;std::wstring mode=argv[4];if(mode!=L"dynamic"&&mode!=L"persistent")return 3;return addFilter(id,port,mode==L"persistent",argv[5]);}
  return 3;
}
