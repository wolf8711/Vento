// Isolated Windows Server runner fixture: exact copied EXE, established TCP, one reserved /32,
// two temporary Wintun adapters. No default route, DNS, physical interface changes,
// global firewall settings, or external network traffic.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <rpc.h>
#include <wintun.h>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <algorithm>
#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Iphlpapi.lib")
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Rpcrt4.lib")
namespace fs=std::filesystem;
static constexpr UINT32 remoteHost=0xc612dd64; // 198.18.221.100
static constexpr UINT16 remotePort=38924;
static void check(bool b,const char* why,DWORD code=0){
  if(!b){std::printf("FAIL %s code=0x%08lx\n",why,code);std::fflush(stdout);throw std::runtime_error(why);}
}
static void ok(DWORD c,const char* why){check(c==ERROR_SUCCESS,why,c);}
static std::string hexNonce(const std::wstring& w){
  check(w.size()==32,"nonce size");std::string result;result.reserve(32);
  for(auto c:w){check((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'),"invalid nonce");result.push_back(static_cast<char>(c));}
  return result;
}
static SOCKADDR_INET ipv4(UINT32 ip){SOCKADDR_INET a{};a.Ipv4.sin_family=AF_INET;a.Ipv4.sin_addr.s_addr=htonl(ip);return a;}
static std::wstring unique(){
  UUID id{};auto r=UuidCreate(&id);check(r==RPC_S_OK||r==RPC_S_UUID_LOCAL_ONLY,"UuidCreate",r);
  RPC_WSTR raw=nullptr;ok(UuidToStringW(&id,&raw),"UuidToString");
  std::wstring result(reinterpret_cast<wchar_t*>(raw));RpcStringFreeW(&raw);
  result.erase(std::remove(result.begin(),result.end(),L'-'),result.end());return result;
}
struct Api {
  HMODULE dll=nullptr;
#define API(name,typ) typ* name=nullptr
  API(create,WINTUN_CREATE_ADAPTER_FUNC);API(close,WINTUN_CLOSE_ADAPTER_FUNC);
  API(luid,WINTUN_GET_ADAPTER_LUID_FUNC);API(start,WINTUN_START_SESSION_FUNC);
  API(end,WINTUN_END_SESSION_FUNC);API(receive,WINTUN_RECEIVE_PACKET_FUNC);
  API(release,WINTUN_RELEASE_RECEIVE_PACKET_FUNC);API(alloc,WINTUN_ALLOCATE_SEND_PACKET_FUNC);
  API(send,WINTUN_SEND_PACKET_FUNC);
#undef API
  explicit Api(const fs::path& path){
    dll=LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
    check(dll!=nullptr,"LoadLibrary wintun",GetLastError());
#define LOAD(name,api) name=reinterpret_cast<decltype(name)>(GetProcAddress(dll,api));check(name!=nullptr,api,GetLastError())
    LOAD(create,"WintunCreateAdapter");LOAD(close,"WintunCloseAdapter");
    LOAD(luid,"WintunGetAdapterLUID");LOAD(start,"WintunStartSession");LOAD(end,"WintunEndSession");
    LOAD(receive,"WintunReceivePacket");LOAD(release,"WintunReleaseReceivePacket");
    LOAD(alloc,"WintunAllocateSendPacket");LOAD(send,"WintunSendPacket");
#undef LOAD
  }
  ~Api(){if(dll)FreeLibrary(dll);}
};
struct Tun {
  Api& api;WINTUN_ADAPTER_HANDLE adapter=nullptr;WINTUN_SESSION_HANDLE session=nullptr;
  NET_LUID luid{};MIB_UNICASTIPADDRESS_ROW addr{};MIB_IPFORWARD_ROW2 route{};
  bool addrAdded=false,routeAdded=false;unsigned seen=0,synSeen=0;
  Tun(Api& a):api(a){}
  void init(const std::wstring& name,UINT32 local,ULONG metric){
    adapter=api.create(name.c_str(),L"VentoRouteQALiveTCP",nullptr);check(adapter!=nullptr,"WintunCreateAdapter",GetLastError());
    api.luid(adapter,&luid);check(luid.Value!=0,"adapter LUID");
    session=api.start(adapter,0x400000);check(session!=nullptr,"WintunStartSession",GetLastError());
    InitializeUnicastIpAddressEntry(&addr);addr.InterfaceLuid=luid;addr.Address=ipv4(local);
    addr.OnLinkPrefixLength=32;addr.DadState=IpDadStatePreferred;
    ok(CreateUnicastIpAddressEntry(&addr),"CreateUnicastIpAddressEntry");addrAdded=true;
    bool preferred=false;
    for(int i=0;i<80;i++){auto probe=addr;if(GetUnicastIpAddressEntry(&probe)==NO_ERROR&&probe.DadState==IpDadStatePreferred){preferred=true;break;}Sleep(100);}
    check(preferred,"adapter address preferred");
    InitializeIpForwardEntry(&route);route.InterfaceLuid=luid;route.DestinationPrefix.Prefix=ipv4(remoteHost);
    route.DestinationPrefix.PrefixLength=32;route.NextHop=ipv4(0);route.Metric=metric;
    route.Protocol=MIB_IPPROTO_NETMGMT;
    std::printf("ADAPTER luid=%llu local=%08x metric=%lu\n",luid.Value,local,metric);
  }
  void addRoute(){check(!routeAdded,"duplicate route");ok(CreateIpForwardEntry2(&route),"CreateIpForwardEntry2");routeAdded=true;}
  void removeRoute(){check(routeAdded,"missing route");ok(DeleteIpForwardEntry2(&route),"DeleteIpForwardEntry2");routeAdded=false;}
  ~Tun(){if(routeAdded)std::printf("CLEAN route=%lu\n",DeleteIpForwardEntry2(&route));
    if(addrAdded)std::printf("CLEAN address=%lu\n",DeleteUnicastIpAddressEntry(&addr));
    if(session)api.end(session);if(adapter)api.close(adapter);}
};
static void best(const Tun& expected){
  SOCKADDR_INET dest=ipv4(remoteHost),source{};MIB_IPFORWARD_ROW2 route{};
  ok(GetBestRoute2(nullptr,0,nullptr,&dest,0,&route,&source),"GetBestRoute2");
  check(route.InterfaceLuid.Value==expected.luid.Value&&route.DestinationPrefix.PrefixLength==32,
    "route is not exact fixture /32 on expected adapter");
  check(source.Ipv4.sin_addr.s_addr==expected.addr.Address.Ipv4.sin_addr.s_addr,"unexpected source");
  std::printf("ROUTE_OK luid=%llu\n",route.InterfaceLuid.Value);
}
static void enableWeakHostOnlyOnFixture(Tun& b){
  check(b.adapter&&b.session&&b.luid.Value!=0,"owned decoy adapter");
  MIB_IPINTERFACE_ROW row{};InitializeIpInterfaceEntry(&row);
  row.Family=AF_INET;row.InterfaceLuid=b.luid;
  ok(GetIpInterfaceEntry(&row),"read isolated decoy IP interface");
  check(row.InterfaceLuid.Value==b.luid.Value&&row.Family==AF_INET,"exact decoy identity");
  std::printf("ISOLATED_DECOY_INTERFACE index=%lu sitePrefix=%lu metric=%lu mtu=%lu\n",row.InterfaceIndex,row.SitePrefixLength,row.Metric,row.NlMtu);
  // SetIpInterfaceEntry requires zero SitePrefixLength for IPv4, even if
  // GetIpInterfaceEntry returned a nonzero value (Microsoft API contract).
  row.SitePrefixLength=0;
  row.WeakHostSend=TRUE;row.WeakHostReceive=TRUE;
  ok(SetIpInterfaceEntry(&row),"set weak-host on isolated decoy only");
  MIB_IPINTERFACE_ROW verify{};InitializeIpInterfaceEntry(&verify);
  verify.Family=AF_INET;verify.InterfaceLuid=b.luid;
  ok(GetIpInterfaceEntry(&verify),"readback isolated decoy");
  check(verify.InterfaceLuid.Value==b.luid.Value&&verify.WeakHostSend&&verify.WeakHostReceive,"decoy weak-host readback");
  std::puts("ISOLATED_DECOY_WEAK_HOST_CONFIRMED");
}
static USHORT be16(const BYTE* p){return (USHORT(p[0])<<8)|p[1];}
static UINT32 be32(const BYTE* p){return (UINT32(p[0])<<24)|(UINT32(p[1])<<16)|(UINT32(p[2])<<8)|p[3];}
static void put16(BYTE* p,USHORT n){p[0]=BYTE(n>>8);p[1]=BYTE(n);}
static USHORT ipChecksum(const BYTE* p,size_t n){
  UINT32 sum=0;for(size_t i=0;i<n;i+=2)sum+=be16(p+i);
  while(sum>>16)sum=(sum&0xffff)+(sum>>16);return USHORT(~sum);
}
static void put32(BYTE* p,UINT32 n){p[0]=BYTE(n>>24);p[1]=BYTE(n>>16);p[2]=BYTE(n>>8);p[3]=BYTE(n);}
static void tcpReply(Tun& tun,const BYTE* req,unsigned ihl,UINT32 seq,UINT32 ack,BYTE flags,const std::string& payload){
  const unsigned length=40+static_cast<unsigned>(payload.size());
  std::vector<BYTE> p(length,0);p[0]=0x45;put16(p.data()+2,static_cast<USHORT>(length));p[8]=64;p[9]=IPPROTO_TCP;
  memcpy(p.data()+12,req+16,4);memcpy(p.data()+16,req+12,4);
  memcpy(p.data()+20,req+ihl+2,2);memcpy(p.data()+22,req+ihl,2);
  put32(p.data()+24,seq);put32(p.data()+28,ack);p[32]=0x50;p[33]=flags;put16(p.data()+34,65535);
  memcpy(p.data()+40,payload.data(),payload.size());put16(p.data()+10,ipChecksum(p.data(),20));
  std::vector<BYTE> pseudo(length-8,0);memcpy(pseudo.data(),p.data()+12,8);pseudo[9]=IPPROTO_TCP;
  put16(pseudo.data()+10,static_cast<USHORT>(length-20));memcpy(pseudo.data()+12,p.data()+20,length-20);
  put16(p.data()+36,ipChecksum(pseudo.data(),pseudo.size()));
  BYTE* out=tun.api.alloc(tun.session,length);check(out!=nullptr,"WintunAllocateSendPacket",GetLastError());
  memcpy(out,p.data(),length);tun.api.send(tun.session,out);
}
static void drain(Tun& tun,const std::string& nonce,bool echo){
  for(;;){
    DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
    if(!raw){DWORD e=GetLastError();check(e==ERROR_NO_MORE_ITEMS,"WintunReceivePacket",e);return;}
    std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
    if(size<40||(p[0]>>4)!=4||p[9]!=IPPROTO_TCP||be32(p.data()+16)!=remoteHost)continue;
    unsigned ihl=(p[0]&15)*4;if(ihl<20||size<ihl+20||be16(p.data()+ihl+2)!=remotePort)continue;
    unsigned thl=(p[ihl+12]>>4)*4;if(thl<20||size<ihl+thl||be16(p.data()+2)!=size)continue;
    unsigned n=size-ihl-thl;BYTE flags=p[ihl+13];USHORT port=be16(p.data()+ihl);
    UINT32 seq=be32(p.data()+ihl+4);UINT32 srv=0x539d0000u+port;
    if((flags&0x12)==0x02){
      check(be32(p.data()+12)==ntohl(tun.addr.Address.Ipv4.sin_addr.s_addr),"wrong SYN source");
      ++tun.synSeen;std::printf("SYN luid=%llu srcport=%u\n",tun.luid.Value,port);
      if(echo)tcpReply(tun,p.data(),ihl,srv,seq+1,0x12,"");
    }else if(n){
      check(n==32&&std::string(reinterpret_cast<char*>(p.data()+ihl+thl),n)==nonce,"unexpected fixture TCP payload");
      check(be32(p.data()+12)==ntohl(tun.addr.Address.Ipv4.sin_addr.s_addr),"wrong TCP source");
      check(be32(p.data()+ihl+8)==srv+1,"unexpected TCP acknowledgement");
      ++tun.seen;std::printf("PACKET luid=%llu srcport=%u nonce=%s\n",tun.luid.Value,port,nonce.c_str());
      if(echo)tcpReply(tun,p.data(),ihl,srv+1,seq+n,0x18,nonce);
    }else if((flags&1)&&echo)tcpReply(tun,p.data(),ihl,be32(p.data()+ihl+8),seq+1,0x11,"");
  }
}
static int client(const wchar_t* raw){
  std::string nonce=hexNonce(raw);
  SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);check(s!=INVALID_SOCKET,"socket",WSAGetLastError());
  DWORD timeout=1800;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  sockaddr_in local{};local.sin_family=AF_INET;
  check(bind(s,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0,"bind",WSAGetLastError());
  int len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0,"getsockname",WSAGetLastError());
  std::printf("CLIENT_PORT %u\n",ntohs(local.sin_port));std::fflush(stdout);
  auto target=ipv4(remoteHost).Ipv4;target.sin_port=htons(remotePort);
  u_long nonblocking=1;check(ioctlsocket(s,FIONBIO,&nonblocking)==0,"nonblocking connect");
  int r=connect(s,reinterpret_cast<sockaddr*>(&target),sizeof(target));int e=r==0?0:WSAGetLastError();
  if(e==WSAEWOULDBLOCK){
    fd_set w,x;FD_ZERO(&w);FD_ZERO(&x);FD_SET(s,&w);FD_SET(s,&x);timeval tv{1,800000};
    r=select(0,nullptr,&w,&x,&tv);
    if(r==0)e=WSAETIMEDOUT;
    else if(r<0)e=WSAGetLastError();
    else{int l=sizeof(e);check(getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&l)==0,"connect SO_ERROR");}
  }
  if(e){closesocket(s);std::printf("CLIENT_CONNECT_ERR %d\n",e);return e==WSAEACCES||e==WSAETIMEDOUT?2:3;}
  nonblocking=0;check(ioctlsocket(s,FIONBIO,&nonblocking)==0,"blocking stream");
  int n=send(s,nonce.data(),32,0);check(n==32,"TCP send length",WSAGetLastError());
  char reply[32];int got=0;while(got<32){n=recv(s,reply+got,32-got,0);if(n<=0)break;got+=n;}
  closesocket(s);check(got==32&&std::string(reply,got)==nonce,"TCP echo mismatch");
  std::puts("CLIENT_ECHO_OK");return 0;
}
// Local readiness files for exact dynamic permit worker only.
static void atomicWrite(const fs::path& path,const std::string& value){
  auto tmp=path;tmp+=L".tmp";
  {std::ofstream f(tmp,std::ios::binary|std::ios::trunc);f<<value;check(f.good(),"control write");}
  fs::rename(tmp,path);
}
static std::string readFile(const fs::path& path){
  std::ifstream f(path,std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(f),std::istreambuf_iterator<char>());
}

// One TCP stream, two unique nonces. The client never reconnects.
// A command/result file is only local test synchronization.
static int streamClient(const fs::path& control){
  SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);check(s!=INVALID_SOCKET,"stream socket",WSAGetLastError());
  DWORD timeout=1800;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  sockaddr_in local{};local.sin_family=AF_INET;
  check(bind(s,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0,"stream bind",WSAGetLastError());
  int len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0,"stream port",WSAGetLastError());
  unsigned port=ntohs(local.sin_port);atomicWrite(control/L"port.txt",std::to_string(port));
  auto target=ipv4(remoteHost).Ipv4;target.sin_port=htons(remotePort);
  check(connect(s,reinterpret_cast<sockaddr*>(&target),sizeof(target))==0,"stream connect",WSAGetLastError());
  len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0&&ntohs(local.sin_port)==port,"stream same port after connect");
  atomicWrite(control/L"connected.txt",std::to_string(ntohl(local.sin_addr.s_addr)));
  for(int round=0;round<2;round++){
    auto base=std::to_wstring(round);auto command=control/(base+L".cmd");auto deadline=GetTickCount64()+15000;
    while(!fs::exists(command)&&GetTickCount64()<deadline)Sleep(20);
    check(fs::exists(command),"stream command timeout");auto nonce=readFile(command);check(nonce.size()==32,"stream nonce");
    int n=send(s,nonce.data(),32,0);int sendError=n==SOCKET_ERROR?WSAGetLastError():0;
    int got=0,recvError=0;char reply[32];
    if(n==32){while(got<32){int k=recv(s,reply+got,32-got,0);if(k<=0){recvError=k==SOCKET_ERROR?WSAGetLastError():-1;break;}got+=k;}}
    bool okEcho=got==32&&std::string(reply,got)==nonce;
    // Do not infer success from a buffered send(). Only the peer echo counts.
    std::string result=std::to_string(okEcho?1:0)+" "+std::to_string(n)+" "+std::to_string(sendError)+" "+std::to_string(got)+" "+std::to_string(recvError)+" "+nonce;
    atomicWrite(control/(base+L".result"),result);
  }
  closesocket(s);return 0;
}

struct Guard {
  HANDLE engine=nullptr;FWP_BYTE_BLOB* app=nullptr;
  UINT64 blockId=0;GUID sub{},permitKey{},blockKey{};
  void add(const fs::path& target,const Tun& allowed){
    FWPM_SESSION0 session{};session.flags=FWPM_SESSION_FLAG_DYNAMIC;
    ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&engine),"WFP engine");
    ok(FwpmGetAppIdFromFileName0(target.c_str(),&app),"WFP app");
    UuidCreate(&sub);UuidCreate(&permitKey);UuidCreate(&blockKey);
    FWPM_SUBLAYER0 sl{};sl.subLayerKey=sub;sl.displayData.name=const_cast<wchar_t*>(L"Vento isolated live TCP route QA");sl.weight=0x7fff;
    ok(FwpmTransactionBegin0(engine,0),"WFP begin");
    ok(FwpmSubLayerAdd0(engine,&sl,nullptr),"WFP sublayer");
    FWPM_FILTER_CONDITION0 c[6]{};
    for(auto& x:c)x.matchType=FWP_MATCH_EQUAL;
    c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=app;
    c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_UINT32;c[1].conditionValue.uint32=remoteHost;
    c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
    c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_TCP;
    UINT64 id=allowed.luid.Value;
    c[4].fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c[4].conditionValue.type=FWP_UINT64;c[4].conditionValue.uint64=&id;
    c[5].fieldKey=FWPM_CONDITION_IP_NEXTHOP_INTERFACE;c[5].conditionValue.type=FWP_UINT64;c[5].conditionValue.uint64=&id;
    FWPM_FILTER0 f{};f.displayData.name=const_cast<wchar_t*>(L"Vento isolated live TCP route QA");
    f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.subLayerKey=sub;f.filterCondition=c;
    f.filterKey=blockKey;f.weight.type=FWP_UINT8;f.weight.uint8=8;f.numFilterConditions=4;f.action.type=FWP_ACTION_BLOCK;
    ok(FwpmFilterAdd0(engine,&f,nullptr,&blockId),"WFP block add");
    f.filterKey=permitKey;f.weight.uint8=15;f.numFilterConditions=6;f.action.type=FWP_ACTION_PERMIT;
    UINT64 pid=0;ok(FwpmFilterAdd0(engine,&f,nullptr,&pid),"WFP exact interface permit add");
    ok(FwpmTransactionCommit0(engine),"WFP commit");
    std::printf("GUARD_ON block=%llu permit=%llu\n",blockId,pid);
  }
  void stop(){
    if(engine){ok(FwpmEngineClose0(engine),"WFP dynamic close");engine=nullptr;}
    if(app){FwpmFreeMemory0(reinterpret_cast<void**>(&app));app=nullptr;}
    HANDLE verify=nullptr;ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&verify),"WFP verify close");
    FWPM_FILTER0* f=nullptr;DWORD p=FwpmFilterGetByKey0(verify,&permitKey,&f);FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    DWORD b=FwpmFilterGetByKey0(verify,&blockKey,&f);FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    FWPM_SUBLAYER0* layer=nullptr;DWORD l=FwpmSubLayerGetByKey0(verify,&sub,&layer);
    FwpmFreeMemory0(reinterpret_cast<void**>(&layer));FwpmEngineClose0(verify);
    check(p==FWP_E_FILTER_NOT_FOUND&&b==FWP_E_FILTER_NOT_FOUND&&l==FWP_E_SUBLAYER_NOT_FOUND,"dynamic WFP cleanup");
    std::puts("GUARD_OFF_CONFIRMED");
  }
  ~Guard(){if(engine)FwpmEngineClose0(engine);if(app)FwpmFreeMemory0(reinterpret_cast<void**>(&app));}
  bool drop(USHORT port){
    FWPM_FILTER_CONDITION0 c[5]{};for(auto& x:c)x.matchType=FWP_MATCH_EQUAL;
    c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=app;
    c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_UINT32;c[1].conditionValue.uint32=remoteHost;
    c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
    c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_TCP;
    c[4].fieldKey=FWPM_CONDITION_IP_LOCAL_PORT;c[4].conditionValue.type=FWP_UINT16;c[4].conditionValue.uint16=port;
    FWPM_NET_EVENT_ENUM_TEMPLATE0 q{};GetSystemTimeAsFileTime(&q.endTime);
    ULARGE_INTEGER t{};t.LowPart=q.endTime.dwLowDateTime;t.HighPart=q.endTime.dwHighDateTime;t.QuadPart-=30ull*10000000ull;
    q.startTime.dwLowDateTime=t.LowPart;q.startTime.dwHighDateTime=t.HighPart;q.numFilterConditions=5;q.filterCondition=c;
    HANDLE h=nullptr;ok(FwpmNetEventCreateEnumHandle0(engine,&q,&h),"WFP event enum");bool found=false;DWORD rc=0;
    for(;;){FWPM_NET_EVENT0** es=nullptr;UINT32 n=0;rc=FwpmNetEventEnum0(engine,h,128,&es,&n);
      if(rc==0)for(UINT32 i=0;i<n;i++)if(es[i]&&es[i]->type==FWPM_NET_EVENT_TYPE_CLASSIFY_DROP&&es[i]->classifyDrop&&es[i]->classifyDrop->filterId==blockId)found=true;
      FwpmFreeMemory0(reinterpret_cast<void**>(&es));if(rc||n<128)break;}
    FwpmNetEventDestroyEnumHandle0(engine,h);ok(rc,"WFP event enum read");return found;
  }
};
// Persistent block and a separate process-scoped dynamic permit in the SAME
// exact owned sublayer. No allow rule persists after worker death. This is
// still an isolated app+reserved IP+TCP port test, not a global kill switch.
static constexpr wchar_t persistentMarker[]=L"Vento isolated persistent live TCP route QA";
struct Scope{GUID provider{},layer{},block{};};
static std::wstring guidText(const GUID& guid){
  RPC_WSTR raw=nullptr;GUID copy=guid;ok(UuidToStringW(&copy,&raw),"GUID text");
  std::wstring t(reinterpret_cast<wchar_t*>(raw));RpcStringFreeW(&raw);return t;
}
static GUID parseGuid(const wchar_t* t){GUID g{};ok(UuidFromStringW(reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(t)),&g),"GUID parse");return g;}
static GUID newGuid(){GUID g{};auto c=UuidCreate(&g);check(c==RPC_S_OK||c==RPC_S_UUID_LOCAL_ONLY,"GUID create",c);return g;}
static bool named(const FWPM_DISPLAY_DATA0& d){return d.name&&wcscmp(d.name,persistentMarker)==0;}
static bool sameBlob(const FWP_BYTE_BLOB* a,const FWP_BYTE_BLOB* b){
  return a&&b&&a->size&&a->size==b->size&&a->data&&b->data&&memcmp(a->data,b->data,a->size)==0;
}
static void routeConditions(FWPM_FILTER_CONDITION0* c,FWP_BYTE_BLOB* id,UINT64* luid){
  for(int i=0;i<(luid?6:4);i++)c[i].matchType=FWP_MATCH_EQUAL;
  c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=id;
  c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_UINT32;c[1].conditionValue.uint32=remoteHost;
  c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
  c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_TCP;
  if(luid){c[4].fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c[4].conditionValue.type=FWP_UINT64;c[4].conditionValue.uint64=luid;
    c[5].fieldKey=FWPM_CONDITION_IP_NEXTHOP_INTERFACE;c[5].conditionValue.type=FWP_UINT64;c[5].conditionValue.uint64=luid;}
}
static bool exactRouteFilter(const FWPM_FILTER0* f,const Scope& s,const GUID& key,const FWP_BYTE_BLOB* app,UINT64* luid){
  if(!f||!named(f->displayData)||!IsEqualGUID(f->filterKey,key)||!f->providerKey||!IsEqualGUID(*f->providerKey,s.provider)||
     !IsEqualGUID(f->subLayerKey,s.layer)||!IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4)||
     (f->flags&~static_cast<UINT32>(FWPM_FILTER_FLAG_INDEXED))!=(luid?0:FWPM_FILTER_FLAG_PERSISTENT)||
     f->action.type!=(luid?FWP_ACTION_PERMIT:FWP_ACTION_BLOCK)||f->numFilterConditions!=(luid?6u:4u)||!f->filterCondition||
     f->weight.type!=FWP_UINT8||f->weight.uint8!=(luid?15:8))return false;
  unsigned seen=0;
  for(UINT32 i=0;i<f->numFilterConditions;i++){
    auto& c=f->filterCondition[i];auto& v=c.conditionValue;unsigned bit=0;
    if(c.matchType!=FWP_MATCH_EQUAL)return false;
    if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_ALE_APP_ID)&&v.type==FWP_BYTE_BLOB_TYPE&&sameBlob(v.byteBlob,app))bit=1;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_ADDRESS)&&v.type==FWP_UINT32&&v.uint32==remoteHost)bit=2;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_PORT)&&v.type==FWP_UINT16&&v.uint16==remotePort)bit=4;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_PROTOCOL)&&v.type==FWP_UINT8&&v.uint8==IPPROTO_TCP)bit=8;
    else if(luid&&IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE)&&v.type==FWP_UINT64&&v.uint64&&*v.uint64==*luid)bit=16;
    else if(luid&&IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_NEXTHOP_INTERFACE)&&v.type==FWP_UINT64&&v.uint64&&*v.uint64==*luid)bit=32;
    if(!bit||(seen&bit))return false;seen|=bit;
  }return seen==(luid?63u:15u);
}
static unsigned presence(HANDLE h,const Scope& s,const FWP_BYTE_BLOB* app){
  unsigned present=0;
  FWPM_PROVIDER0* p=nullptr;DWORD code=FwpmProviderGetByKey0(h,&s.provider,&p);
  if(!code){bool b=named(p->displayData)&&IsEqualGUID(p->providerKey,s.provider)&&p->flags==FWPM_PROVIDER_FLAG_PERSISTENT;
    FwpmFreeMemory0(reinterpret_cast<void**>(&p));check(b,"persistent provider identity");present|=1;}
  else check(code==FWP_E_PROVIDER_NOT_FOUND,"persistent provider query",code);
  FWPM_SUBLAYER0* l=nullptr;code=FwpmSubLayerGetByKey0(h,&s.layer,&l);
  if(!code){bool b=named(l->displayData)&&IsEqualGUID(l->subLayerKey,s.layer)&&l->providerKey&&IsEqualGUID(*l->providerKey,s.provider)&&
    l->flags==FWPM_SUBLAYER_FLAG_PERSISTENT&&l->weight==0x7ffe;
    if(!b)std::printf("SUBLAYER_MISMATCH name=%d key=%d provider=%d flags=0x%08lx expectedFlags=0x%08lx weight=%u expectedWeight=%u\n",
      named(l->displayData),IsEqualGUID(l->subLayerKey,s.layer),l->providerKey&&IsEqualGUID(*l->providerKey,s.provider),l->flags,
      (DWORD)FWPM_SUBLAYER_FLAG_PERSISTENT,l->weight,0x7ffe);
    FwpmFreeMemory0(reinterpret_cast<void**>(&l));check(b,"persistent sublayer identity");present|=2;}
  else check(code==FWP_E_SUBLAYER_NOT_FOUND,"persistent sublayer query",code);
  FWPM_FILTER0* f=nullptr;code=FwpmFilterGetByKey0(h,&s.block,&f);
  if(!code){bool b=exactRouteFilter(f,s,s.block,app,nullptr);
    if(!b)std::printf("BLOCK_MISMATCH name=%d key=%d provider=%d sublayer=%d layer=%d flags=0x%08lx weightType=%u weight=%u conditions=%u action=0x%08lx\n",
      named(f->displayData),IsEqualGUID(f->filterKey,s.block),f->providerKey&&IsEqualGUID(*f->providerKey,s.provider),
      IsEqualGUID(f->subLayerKey,s.layer),IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4),f->flags,
      (unsigned)f->weight.type,(unsigned)f->weight.uint8,f->numFilterConditions,(DWORD)f->action.type);
    FwpmFreeMemory0(reinterpret_cast<void**>(&f));check(b,"persistent block identity");present|=4;}
  else check(code==FWP_E_FILTER_NOT_FOUND,"persistent filter query",code);
  return present;
}
static UINT64 addPersistentFilter(HANDLE h,Scope& s,FWP_BYTE_BLOB* id,GUID key,UINT64* luid){
  FWPM_FILTER_CONDITION0 c[6]{};routeConditions(c,id,luid);
  FWPM_FILTER0 f{};f.displayData.name=const_cast<wchar_t*>(persistentMarker);f.filterKey=key;f.providerKey=&s.provider;
  f.flags=luid?0:FWPM_FILTER_FLAG_PERSISTENT;f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V4;f.subLayerKey=s.layer;
  f.weight.type=FWP_UINT8;f.weight.uint8=luid?15:8;f.numFilterConditions=luid?6:4;f.filterCondition=c;f.action.type=luid?FWP_ACTION_PERMIT:FWP_ACTION_BLOCK;
  UINT64 filterId=0;ok(FwpmFilterAdd0(h,&f,nullptr,&filterId),"persistent-sublayer filter add");return filterId;
}
struct PersistentBlock {
  Scope scope{};Guard witness;bool committed=false;
  void add(const fs::path& target){
    scope={newGuid(),newGuid(),newGuid()};
    ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&witness.engine),"persistent engine");
    ok(FwpmGetAppIdFromFileName0(target.c_str(),&witness.app),"persistent app");
    ok(FwpmTransactionBegin0(witness.engine,0),"persistent begin");
    try{
      check(presence(witness.engine,scope,witness.app)==0,"persistent objects exist");
      FWPM_PROVIDER0 p{};p.providerKey=scope.provider;p.displayData.name=const_cast<wchar_t*>(persistentMarker);p.flags=FWPM_PROVIDER_FLAG_PERSISTENT;
      ok(FwpmProviderAdd0(witness.engine,&p,nullptr),"persistent provider add");
      FWPM_SUBLAYER0 l{};l.subLayerKey=scope.layer;l.providerKey=&scope.provider;l.displayData.name=const_cast<wchar_t*>(persistentMarker);
      l.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;l.weight=0x7ffe;ok(FwpmSubLayerAdd0(witness.engine,&l,nullptr),"persistent sublayer add");
      witness.blockId=addPersistentFilter(witness.engine,scope,witness.app,scope.block,nullptr);
      ok(FwpmTransactionCommit0(witness.engine),"persistent commit");committed=true;
    }catch(...){FwpmTransactionAbort0(witness.engine);throw;}
    verify();
  }
  void verify(){check(presence(witness.engine,scope,witness.app)==7,"persistent exact bundle");}
  void off(){
    ok(FwpmTransactionBegin0(witness.engine,0),"persistent OFF begin");
    try{
      check(presence(witness.engine,scope,witness.app)==7,"persistent OFF identity");
      ok(FwpmFilterDeleteByKey0(witness.engine,&scope.block),"persistent filter delete");
      ok(FwpmSubLayerDeleteByKey0(witness.engine,&scope.layer),"persistent sublayer delete");
      ok(FwpmProviderDeleteByKey0(witness.engine,&scope.provider),"persistent provider delete");
      ok(FwpmTransactionCommit0(witness.engine),"persistent OFF commit");committed=false;
    }catch(...){FwpmTransactionAbort0(witness.engine);throw;}
    check(presence(witness.engine,scope,witness.app)==0,"persistent OFF readback");std::puts("PERSISTENT_OFF_CONFIRMED");
  }
  ~PersistentBlock(){if(committed){try{off();}catch(...){std::puts("PERSISTENT_CLEANUP_FAILED isolated runner only");}}}
};
static void probe(const char* label,const fs::path& exe,const fs::path& out,Tun& a,Tun& b,Tun& route,Tun* expected,Guard* guard){
  best(route);a.seen=b.seen=a.synSeen=b.synSeen=0;std::wstring w=unique();std::string nonce=hexNonce(w);
  std::printf("PROBE %s nonce=%s\n",label,nonce.c_str());std::fflush(stdout);
  SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
  auto file=out/(w+L".txt");HANDLE log=CreateFileW(file.c_str(),GENERIC_WRITE,FILE_SHARE_READ,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
  check(log!=INVALID_HANDLE_VALUE,"create child log",GetLastError());
  STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=si.hStdError=log;si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION pi{};std::wstring cmd=L"\""+exe.wstring()+L"\" client "+w;
  BOOL started=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,nullptr,exe.parent_path().c_str(),&si,&pi);
  CloseHandle(log);check(started,"CreateProcess",GetLastError());CloseHandle(pi.hThread);
  DWORD result=WAIT_TIMEOUT;auto end=GetTickCount64()+6000;
  try{while(GetTickCount64()<end){drain(a,nonce,&a==expected);drain(b,nonce,&b==expected);
      result=WaitForSingleObject(pi.hProcess,25);if(result!=WAIT_TIMEOUT)break;}
    check(result==WAIT_OBJECT_0,"child timeout");Sleep(100);drain(a,nonce,false);drain(b,nonce,false);
  }catch(...){TerminateProcess(pi.hProcess,3);WaitForSingleObject(pi.hProcess,1000);CloseHandle(pi.hProcess);throw;}
  DWORD rc=3;GetExitCodeProcess(pi.hProcess,&rc);CloseHandle(pi.hProcess);
  std::ifstream in(file);std::string line;unsigned port=0;while(std::getline(in,line)){std::printf("CHILD %s\n",line.c_str());sscanf_s(line.c_str(),"CLIENT_PORT %u",&port);}
  if(expected){check(rc==0&&expected->seen==1&&expected->synSeen>=1&&(&a==expected?b.seen:a.seen)==0&&(&a==expected?b.synSeen:a.synSeen)==0,"positive exact packet and echo");}
  else{
    check(rc==2&&!a.seen&&!b.seen&&!a.synSeen&&!b.synSeen&&guard&&port>0&&port<=65535,"blocked packet evidence");
    bool dropped=false;for(int i=0;i<10&&!dropped;i++){dropped=guard->drop(static_cast<USHORT>(port));if(!dropped)Sleep(250);}
    check(dropped,"missing exact WFP block event");
    std::printf("DROP_OK filter=%llu localport=%u\n",guard->blockId,port);
  }
  std::printf("PASS %s\n",label);std::fflush(stdout);
}


// All routes and WFP rules remain limited to the exact fixture endpoint and
// copied app. A worker owns the Wintun adapter, ring, and dynamic WFP handle.
// Inherited anonymous pipe handles are the only command channel.
static std::string readCommand(HANDLE input, DWORD timeout){
  std::string line;auto until=GetTickCount64()+timeout;
  while(GetTickCount64()<until){
    DWORD available=0;check(PeekNamedPipe(input,nullptr,0,nullptr,&available,nullptr)!=0,"pipe read",GetLastError());
    if(!available){Sleep(10);continue;}
    char c=0;DWORD n=0;check(ReadFile(input,&c,1,&n,nullptr)&&n==1,"pipe byte",GetLastError());
    if(c=='\n')return line;
    check(c>=32&&c<=126&&line.size()<256,"bad command");line+=c;
  }
  throw std::runtime_error("pipe timeout");
}
static void writeCommand(HANDLE output,const std::string& s){
  check(s.size()<256&&s.find('\n')==std::string::npos,"bad output");
  auto line=s+"\n";DWORD n=0;
  check(WriteFile(output,line.data(),static_cast<DWORD>(line.size()),&n,nullptr)&&n==line.size(),"pipe write",GetLastError());
}
static bool isNonce(const std::string& s){
  return s.size()==32&&s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
static void verifyRouteIdentity(UINT64 luid,UINT32 local){
  SOCKADDR_INET dest=ipv4(remoteHost),source{};MIB_IPFORWARD_ROW2 route{};
  ok(GetBestRoute2(nullptr,0,nullptr,&dest,0,&route,&source),"worker route query");
  check(route.InterfaceLuid.Value==luid&&route.DestinationPrefix.PrefixLength==32
       &&source.Ipv4.sin_addr.s_addr==htonl(local),"worker exact route/source");
}
struct StreamPeer{
  USHORT port=0;UINT32 srvNext=0,clientNext=0,sourceHost=0;unsigned syn[2]{},payload[2]{},any[2]{};
  bool connected=false;std::string nonce;
  void reset(std::string n){nonce=std::move(n);syn[0]=syn[1]=payload[0]=payload[1]=any[0]=any[1]=0;}
  void drain(Tun& tun,int index,bool reply){
    for(;;){
      DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
      if(!raw){check(GetLastError()==ERROR_NO_MORE_ITEMS,"stream ring receive",GetLastError());return;}
      std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
      if(size<40||(p[0]>>4)!=4||p[9]!=IPPROTO_TCP||be32(p.data()+16)!=remoteHost)continue;
      unsigned ihl=(p[0]&15)*4;if(ihl<20||size<ihl+20||be16(p.data()+ihl)!=port||be16(p.data()+ihl+2)!=remotePort)continue;
      unsigned thl=(p[ihl+12]>>4)*4;if(thl<20||size<ihl+thl||be16(p.data()+2)!=size)continue;
      unsigned n=size-ihl-thl;BYTE flags=p[ihl+13];UINT32 seq=be32(p.data()+ihl+4);UINT32 ack=be32(p.data()+ihl+8);
      ++any[index];
      if((flags&0x12)==0x02){
        ++syn[index];std::printf("STREAM_SYN ring=%d port=%u\n",index,port);std::fflush(stdout);
        check(index==0&&reply,"stream SYN escaped permitted ring");
        check(be32(p.data()+12)==sourceHost,"stream source");
        if(!connected){srvNext=0x5e010000u+port+1;clientNext=seq+1;connected=true;}
        tcpReply(tun,p.data(),ihl,srvNext-1,clientNext,0x12,"");
      }else if(n){
        ++payload[index];std::string got(reinterpret_cast<char*>(p.data()+ihl+thl),n);
        std::printf("STREAM_PAYLOAD ring=%d port=%u len=%u nonce_match=%d\n",index,port,n,got==nonce);std::fflush(stdout);
        check(reply,"established stream payload escaped or bypassed block");
        check(be32(p.data()+12)==sourceHost,"stream payload source");
        check(n==32&&got==nonce&&ack==srvNext&&seq==clientNext,"stream sequence and nonce");
        tcpReply(tun,p.data(),ihl,srvNext,clientNext+n,0x18,nonce);
        srvNext+=n;clientNext+=n;
      }else if((flags&1)&&reply)tcpReply(tun,p.data(),ihl,ack,seq+1,0x11,"");
    }
  }
};

static constexpr UINT32 workerLocal=0xc612dd01;
static int lifetimeWorker(int argc,wchar_t**argv){
  check(argc==9,"worker arguments");
  Scope scope{parseGuid(argv[2]),parseGuid(argv[3]),parseGuid(argv[4])};
  GUID permit=parseGuid(argv[5]);auto generation=hexNonce(argv[6]);
  HANDLE input=reinterpret_cast<HANDLE>(static_cast<UINT_PTR>(std::stoull(argv[7])));
  HANDLE output=reinterpret_cast<HANDLE>(static_cast<UINT_PTR>(std::stoull(argv[8])));
  auto dir=fs::absolute(argv[0]).parent_path();
  Api api(dir/L"wintun.dll");Tun tun(api);
  tun.init(L"VentoQALiveTCP-W-"+unique().substr(0,8),workerLocal,1);tun.addRoute();best(tun);
  FWPM_SESSION0 session{};session.flags=FWPM_SESSION_FLAG_DYNAMIC;HANDLE h=nullptr;FWP_BYTE_BLOB* app=nullptr;
  ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&h),"worker WFP open");
  bool lease=false,probeActive=false,withdrawn=false;
  try{
    ok(FwpmGetAppIdFromFileName0((dir/L"route-a.exe").c_str(),&app),"worker app");
    ok(FwpmTransactionBegin0(h,0),"worker begin");
    check(presence(h,scope,app)==7,"worker exact block");
    UINT64 id=addPersistentFilter(h,scope,app,permit,&tun.luid.Value);
    ok(FwpmTransactionCommit0(h),"worker permit commit");
    writeCommand(output,"READY "+generation+" "+std::to_string(tun.luid.Value)+" "+std::to_string(id));
    // No implicit lease transfer; a generation is immutable for this process.
    std::string challenge,nonce;
    for(;;){
      auto line=readCommand(input,30000);
      if(line.rfind("CHALLENGE ",0)==0){
        auto args=line.substr(10);check(args.size()==65&&args[32]==' ',"challenge syntax");
        if(args.substr(0,32)!=generation){writeCommand(output,"STALE");continue;}
        auto fresh=args.substr(33);check(isNonce(fresh),"challenge nonce");
        if(lease||fresh==challenge){writeCommand(output,"REJECT");continue;}
        best(tun);challenge=fresh;lease=true;
        writeCommand(output,"HELD "+generation+" "+challenge+" "+std::to_string(tun.luid.Value)+" "+std::to_string(id));
      }else if(line.rfind("PROBE ",0)==0){
        nonce=line.substr(6);check(lease&&!probeActive&&isNonce(nonce),"probe lease/nonce");
        best(tun);tun.seen=tun.synSeen=0;probeActive=true;writeCommand(output,"PROBE_READY "+nonce);
        // Pump only this ring for the bounded nonce. The controller
        // independently observes the copied application's exit and decoy ring.
        auto end=GetTickCount64()+8000;
        while(GetTickCount64()<end){
          drain(tun,nonce,true);
          DWORD available=0;check(PeekNamedPipe(input,nullptr,0,nullptr,&available,nullptr)!=0,"probe control",GetLastError());
          if(available){check(readCommand(input,2000)=="END "+nonce,"probe end");break;}
          Sleep(10);
        }
        check(GetTickCount64()<end,"probe control timeout");
        drain(tun,nonce,false);probeActive=false;
        writeCommand(output,"RING "+nonce+" "+std::to_string(tun.synSeen)+" "+std::to_string(tun.seen));
      }else if(line.rfind("STREAM ",0)==0){
        check(lease&&!probeActive,"stream requires held lease");
        std::istringstream in(line);std::string verb,token,extra;unsigned port=0;
        check(bool(in>>verb>>port>>token)&&!(in>>extra)&&verb=="STREAM"&&port>0&&port<=65535&&isNonce(token),"stream syntax");
        best(tun);StreamPeer peer;peer.port=static_cast<USHORT>(port);peer.sourceHost=workerLocal;peer.reset(token);
        probeActive=true;writeCommand(output,"STREAM_READY "+token);
        auto end=GetTickCount64()+10000;
        while(GetTickCount64()<end){
          peer.drain(tun,0,true);
          DWORD available=0;check(PeekNamedPipe(input,nullptr,0,nullptr,&available,nullptr)!=0,"stream control",GetLastError());
          if(available){check(readCommand(input,2000)=="END "+token,"stream end");break;}
          Sleep(10);
        }
        check(GetTickCount64()<end,"stream control timeout");
        peer.drain(tun,0,true);probeActive=false;
        writeCommand(output,"STREAM_RING "+token+" "+std::to_string(peer.syn[0])+" "+std::to_string(peer.payload[0]));
      }else if(line=="WITHDRAW "+challenge&&lease&&!probeActive&&!withdrawn){
        // Test a policy withdrawal while the originating adapter/address and
        // worker process are STILL alive, not the earlier crash scenario.
        ok(FwpmEngineClose0(h),"withdraw exact worker permit");h=nullptr;
        tun.removeRoute();withdrawn=true;
        MIB_UNICASTIPADDRESS_ROW actual=tun.addr;
        ok(GetUnicastIpAddressEntry(&actual),"withdraw source still present");
        check(actual.InterfaceLuid.Value==tun.luid.Value&&actual.DadState==IpDadStatePreferred,"withdraw exact source");
        writeCommand(output,"WITHDRAWN "+generation+" "+challenge);
      }else if(line.rfind("CHECK_RING ",0)==0&&lease&&withdrawn){
        std::istringstream in(line);std::string verb,nonce,extra;unsigned port=0;
        check(bool(in>>verb>>port>>nonce)&&!(in>>extra)&&port>0&&port<=65535&&isNonce(nonce),"withdraw ring check");
        StreamPeer peer;peer.port=static_cast<USHORT>(port);peer.sourceHost=workerLocal;peer.reset(nonce);
        try{peer.drain(tun,0,false);}catch(...){writeCommand(output,"WITHDRAW_RING_REJECTED "+nonce);throw;}
        check(!peer.syn[0]&&!peer.payload[0],"withdraw worker ring escaped payload");
        writeCommand(output,"WITHDRAW_RING_EMPTY "+nonce);
      }else if(line=="STOP"){
        if(lease){writeCommand(output,"BUSY");continue;}
        check(!withdrawn,"withdrawn fixture requires external cleanup");
        ok(FwpmEngineClose0(h),"worker permit close");h=nullptr;
        FwpmFreeMemory0(reinterpret_cast<void**>(&app));
        tun.removeRoute();
        writeCommand(output,"STOPPED");return 0;
      }else if(line=="RELEASE "+challenge&&lease&&!probeActive){
        lease=false;writeCommand(output,"RELEASED");
      }else{throw std::runtime_error("unknown worker command");}
    }
  }catch(...){if(h){FwpmTransactionAbort0(h);FwpmEngineClose0(h);}if(app)FwpmFreeMemory0(reinterpret_cast<void**>(&app));throw;}
}
struct LifetimeProcess {
  HANDLE process=nullptr,to=nullptr,from=nullptr;GUID permit{};std::string generation,challenge;
  UINT64 luid=0,id=0;
  ~LifetimeProcess(){if(process){TerminateProcess(process,99);WaitForSingleObject(process,5000);CloseHandle(process);}if(to)CloseHandle(to);if(from)CloseHandle(from);}
  void send(const std::string& s){check(WaitForSingleObject(process,0)==WAIT_TIMEOUT,"worker not alive");writeCommand(to,s);}
  std::string recv(){auto line=readCommand(from,12000);std::printf("WORKER %s\n",line.c_str());std::fflush(stdout);return line;}
  void verify(PersistentBlock& p){
    check(WaitForSingleObject(process,0)==WAIT_TIMEOUT,"worker handle no longer alive");
    verifyRouteIdentity(luid,workerLocal);p.verify();
    FWPM_FILTER0* f=nullptr;ok(FwpmFilterGetByKey0(p.witness.engine,&permit,&f),"worker exact permit");
    bool valid=exactRouteFilter(f,p.scope,permit,p.witness.app,&luid)&&f->filterId==id;
    FwpmFreeMemory0(reinterpret_cast<void**>(&f));check(valid,"worker permit identity");
  }
  void start(const fs::path& controller,PersistentBlock& p){
    p.verify();permit=newGuid();generation=hexNonce(unique());
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE childRead=nullptr,childWrite=nullptr;
    check(CreatePipe(&childRead,&to,&sa,0)&&CreatePipe(&from,&childWrite,&sa,0),"worker pipes",GetLastError());
    check(SetHandleInformation(to,HANDLE_FLAG_INHERIT,0)&&SetHandleInformation(from,HANDLE_FLAG_INHERIT,0),"private pipe ends",GetLastError());
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);SIZE_T size=0;
    InitializeProcThreadAttributeList(nullptr,1,0,&size);
    std::vector<BYTE> attributes(size);si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
    check(InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&size),"attribute list",GetLastError());
    HANDLE handles[]={childRead,childWrite};
    check(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles),nullptr,nullptr),"worker handle list",GetLastError());
    auto s=p.scope;
    auto cmd=L"\""+controller.wstring()+L"\" lifetime-worker "+guidText(s.provider)+L" "+guidText(s.layer)+L" "+guidText(s.block)+L" "+guidText(permit)+L" "+
      std::wstring(generation.begin(),generation.end())+L" "+std::to_wstring(reinterpret_cast<UINT_PTR>(childRead))+L" "+std::to_wstring(reinterpret_cast<UINT_PTR>(childWrite));
    PROCESS_INFORMATION pi{};
    BOOL started=CreateProcessW(controller.c_str(),cmd.data(),nullptr,nullptr,TRUE,EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,nullptr,controller.parent_path().c_str(),&si.StartupInfo,&pi);
    DeleteProcThreadAttributeList(si.lpAttributeList);CloseHandle(childRead);CloseHandle(childWrite);
    check(started,"create lifetime worker",GetLastError());process=pi.hProcess;CloseHandle(pi.hThread);
    auto ready=recv();std::istringstream in(ready);std::string tag,gen,extra;
    check(bool(in>>tag>>gen>>luid>>id)&&!(in>>extra)&&tag=="READY"&&gen==generation&&luid&&id,"worker ready");
    verify(p);
  }
  void acquire(PersistentBlock& p){
    challenge=hexNonce(unique());send("CHALLENGE "+generation+" "+challenge);
    check(recv()=="HELD "+generation+" "+challenge+" "+std::to_string(luid)+" "+std::to_string(id),"generation proof");
    verify(p);
  }
  void awaitRemoved(PersistentBlock& p){
    check(WaitForSingleObject(process,5000)==WAIT_OBJECT_0,"worker exit");DWORD code=0;
    for(int i=0;i<60;i++){FWPM_FILTER0* f=nullptr;code=FwpmFilterGetByKey0(p.witness.engine,&permit,&f);FwpmFreeMemory0(reinterpret_cast<void**>(&f));if(code==FWP_E_FILTER_NOT_FOUND)break;Sleep(100);}
    check(code==FWP_E_FILTER_NOT_FOUND,"worker permit remains",code);p.verify();
    CloseHandle(process);process=nullptr;CloseHandle(to);to=nullptr;CloseHandle(from);from=nullptr;
  }
  void withdraw(PersistentBlock& p,Tun& decoy){
    verify(p);send("WITHDRAW "+challenge);
    check(recv()=="WITHDRAWN "+generation+" "+challenge,"withdraw generation");
    check(WaitForSingleObject(process,0)==WAIT_TIMEOUT,"withdraw killed worker");
    FWPM_FILTER0* filter=nullptr;DWORD code=FwpmFilterGetByKey0(p.witness.engine,&permit,&filter);
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));check(code==FWP_E_FILTER_NOT_FOUND,"withdraw permit still installed",code);
    p.verify();
    MIB_UNICASTIPADDRESS_ROW row{};InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid.Value=luid;row.Address=ipv4(workerLocal);
    ok(GetUnicastIpAddressEntry(&row),"controller withdraw source");
    check(row.InterfaceLuid.Value==luid&&row.Address.Ipv4.sin_addr.s_addr==ipv4(workerLocal).Ipv4.sin_addr.s_addr&&row.DadState==IpDadStatePreferred,"controller source exact");
    best(decoy);
    auto src=ipv4(workerLocal),dst=ipv4(remoteHost);SOCKADDR_INET chosen{};MIB_IPFORWARD_ROW2 routed{};
    auto routeCode=GetBestRoute2(nullptr,0,&src,&dst,0,&routed,&chosen);
    std::printf("WITHDRAW_SOURCE_ROUTE code=%lu luid=%llu prefix=%u\n",routeCode,routed.InterfaceLuid.Value,routed.DestinationPrefix.PrefixLength);
    std::puts("WITHDRAW_WORKER_LIVE_PERMIT_REVOKED");
  }
  void stop(PersistentBlock& p){
    send("RELEASE "+challenge);check(recv()=="RELEASED","release");
    send("STOP");check(recv()=="STOPPED","stop");awaitRemoved(p);
    std::puts("ORDERLY_WORKER_PERMIT_REVOKED");
  }
  void kill(PersistentBlock& p){
    check(TerminateProcess(process,99),"kill worker",GetLastError());awaitRemoved(p);
    std::puts("CRASH_WORKER_PERMIT_REVOKED");
  }
};
static void probeWorker(LifetimeProcess& w,PersistentBlock& p,const fs::path& app,const fs::path& out,Tun& decoy){
  w.verify(p);auto wide=unique();auto nonce=hexNonce(wide);
  w.send("PROBE "+nonce);check(w.recv()=="PROBE_READY "+nonce,"probe ready");
  auto file=out/(wide+L".txt");SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
  HANDLE log=CreateFileW(file.c_str(),GENERIC_WRITE,FILE_SHARE_READ,&sa,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
  check(log!=INVALID_HANDLE_VALUE,"probe log",GetLastError());
  STARTUPINFOW si{};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;si.hStdOutput=si.hStdError=log;si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION pi{};auto cmd=L"\""+app.wstring()+L"\" client "+wide;
  BOOL started=CreateProcessW(app.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,nullptr,app.parent_path().c_str(),&si,&pi);
  CloseHandle(log);check(started,"probe child",GetLastError());CloseHandle(pi.hThread);
  decoy.seen=decoy.synSeen=0;DWORD result=WAIT_TIMEOUT;auto end=GetTickCount64()+6000;
  try{while(GetTickCount64()<end){drain(decoy,nonce,false);result=WaitForSingleObject(pi.hProcess,25);if(result!=WAIT_TIMEOUT)break;}
    check(result==WAIT_OBJECT_0,"probe child timeout");drain(decoy,nonce,false);
  }catch(...){TerminateProcess(pi.hProcess,3);WaitForSingleObject(pi.hProcess,1000);CloseHandle(pi.hProcess);throw;}
  DWORD rc=3;GetExitCodeProcess(pi.hProcess,&rc);CloseHandle(pi.hProcess);
  w.send("END "+nonce);auto line=w.recv();std::istringstream in(line);std::string tag,got,extra;unsigned syn=0,payload=0;
  check(bool(in>>tag>>got>>syn>>payload)&&!(in>>extra)&&tag=="RING"&&got==nonce&&syn>=1&&payload==1,"worker exact ring nonce");
  check(rc==0&&readFile(file).find("CLIENT_ECHO_OK")!=std::string::npos&&!decoy.synSeen&&!decoy.seen,"independent client/decoy");
  w.verify(p);std::printf("WORKER_PROBE_PASS generation=%s nonce=%s\n",w.generation.c_str(),nonce.c_str());
}

// The selected fixture app holds one real TCP stream across worker death.
// Its exact local port, source and two distinct payloads are checked. Neither
// a send() success nor absence of an echo is enough to pass.
struct WorkerLiveStream{
  HANDLE process=nullptr;fs::path control;StreamPeer decoyPeer;
  ~WorkerLiveStream(){if(process){TerminateProcess(process,3);WaitForSingleObject(process,1000);CloseHandle(process);}}
  void begin(LifetimeProcess& worker,PersistentBlock& p,const fs::path& app,const fs::path& out,Tun& decoy){
    worker.verify(p);control=out/(L"worker-stream-"+unique());check(fs::create_directory(control),"stream control directory");
    STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
    auto cmd=L"\""+app.wstring()+L"\" stream \""+control.wstring()+L"\"";
    check(CreateProcessW(app.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,app.parent_path().c_str(),&si,&pi)!=0,"stream CreateProcess",GetLastError());
    process=pi.hProcess;CloseHandle(pi.hThread);
    auto end=GetTickCount64()+5000;auto file=control/L"port.txt";
    while(!fs::exists(file)&&GetTickCount64()<end){check(WaitForSingleObject(process,20)==WAIT_TIMEOUT,"stream early exit");}
    check(fs::exists(file),"stream port timeout");
    unsigned port=std::stoul(readFile(file));check(port&&port<=65535,"stream exact port");
    decoyPeer.port=static_cast<USHORT>(port);decoyPeer.sourceHost=workerLocal;
    auto nonce=hexNonce(unique());decoyPeer.reset(nonce);
    worker.send("STREAM "+std::to_string(port)+" "+nonce);
    check(worker.recv()=="STREAM_READY "+nonce,"worker stream ready");
    auto ready=control/L"connected.txt";
    end=GetTickCount64()+5000;
    while(!fs::exists(ready)&&GetTickCount64()<end){
      decoyPeer.drain(decoy,1,false);check(WaitForSingleObject(process,20)==WAIT_TIMEOUT,"stream connect exited");
    }
    check(fs::exists(ready)&&std::stoul(readFile(ready))==workerLocal,"stream exact source");
    atomicWrite(control/L"0.cmd",nonce);auto r=awaitResult(0,nonce,decoy);
    worker.send("END "+nonce);auto line=worker.recv();std::istringstream in(line);std::string tag,got,extra;unsigned syn=0,payload=0;
    check(bool(in>>tag>>got>>syn>>payload)&&!(in>>extra)&&tag=="STREAM_RING"&&got==nonce&&syn>=1&&payload==1,"first stream ring evidence");
    check(r.echo==1&&r.got==32&&!decoyPeer.syn[1]&&!decoyPeer.payload[1],"first stream exact echo");
    worker.verify(p);std::printf("WORKER_STREAM_BASELINE port=%u nonce=%s\n",port,nonce.c_str());
  }
  struct Result{int echo=0,sent=0,se=0,got=0,re=0;};
  Result awaitResult(int round,const std::string& nonce,Tun& decoy){
    auto file=control/(std::to_wstring(round)+L".result");auto end=GetTickCount64()+6500;
    while(!fs::exists(file)&&GetTickCount64()<end){decoyPeer.drain(decoy,1,false);Sleep(20);}
    check(fs::exists(file),"stream result timeout");
    auto late=GetTickCount64()+700;while(GetTickCount64()<late){decoyPeer.drain(decoy,1,false);Sleep(20);}
    Result r;char token[33]{};auto value=readFile(file);
    check(sscanf_s(value.c_str(),"%d %d %d %d %d %32s",&r.echo,&r.sent,&r.se,&r.got,&r.re,token,(unsigned)sizeof(token))==6&&nonce==token,"stream child exact result");
    std::printf("WORKER_STREAM_CHILD %s\n",value.c_str());return r;
  }
  void afterRevocation(PersistentBlock& p,Tun& decoy,LifetimeProcess* liveWorker){
    best(decoy);p.verify();auto nonce=hexNonce(unique());decoyPeer.reset(nonce);
    atomicWrite(control/L"1.cmd",nonce);auto r=awaitResult(1,nonce,decoy);
    check(r.echo==0&&r.got==0&&!decoyPeer.syn[1]&&!decoyPeer.payload[1],"post-crash echo or decoy payload");
    bool drop=false;for(int i=0;i<10&&!drop;i++){drop=p.witness.drop(decoyPeer.port);if(!drop)Sleep(250);}
    bool closed=r.se==WSAECONNRESET||r.se==WSAECONNABORTED||r.se==WSAENOTCONN||r.se==WSAESHUTDOWN||r.re==WSAECONNRESET||r.re==WSAECONNABORTED||r.re==WSAENOTCONN||r.re==WSAESHUTDOWN||r.re==-1;
    std::printf("WORKER_STREAM_POST_%s port=%u nonce=%s drop=%d closed=%d\n",liveWorker?"WITHDRAW":"CRASH",decoyPeer.port,nonce.c_str(),drop,closed);
    if(liveWorker){
        liveWorker->send("CHECK_RING "+std::to_string(decoyPeer.port)+" "+nonce);
        check(liveWorker->recv()=="WITHDRAW_RING_EMPTY "+nonce,"withdraw worker ring escaped payload");
        check(WaitForSingleObject(liveWorker->process,0)==WAIT_TIMEOUT,"worker not alive after withdraw probe");
    }
    check(drop||closed,"post-revocation stream inconclusive without exact drop or closure");
    check(WaitForSingleObject(process,5000)==WAIT_OBJECT_0,"stream finish timeout");DWORD rc=3;GetExitCodeProcess(process,&rc);check(rc==0,"stream exit code");CloseHandle(process);process=nullptr;
    std::puts(liveWorker?"WORKER_ESTABLISHED_WITHDRAW_PASS":"WORKER_ESTABLISHED_CRASH_PASS");
  }
};

int wmain(int argc,wchar_t**argv){
  WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data))return 3;
  try{
    if(argc==3&&std::wstring(argv[1])==L"client")return client(argv[2]);
    if(argc==3&&std::wstring(argv[1])==L"stream")return streamClient(argv[2]);
    if(argc>1&&std::wstring(argv[1])==L"lifetime-worker")return lifetimeWorker(argc,argv);
    check(argc==2||(argc==3&&std::wstring(argv[2])==L"withdraw"),"results directory/mode");bool withdraw=argc==3;fs::path out=argv[1];fs::create_directories(out);
    auto dir=fs::absolute(argv[0]).parent_path();
    auto appA=dir/L"route-a.exe",appB=dir/L"route-b.exe",controller=dir/L"route-controller.exe";
    check(fs::is_regular_file(appA)&&fs::is_regular_file(appB),"fixture EXE copies");
    auto dest=ipv4(remoteHost),source=SOCKADDR_INET{};MIB_IPFORWARD_ROW2 existing{};
    if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&existing,&source)==NO_ERROR)
      check(existing.DestinationPrefix.PrefixLength<32,"reserved target has route");
    Api api(dir/L"wintun.dll");Tun decoy(api),spare(api);
    auto suffix=unique().substr(0,8);decoy.init(L"VentoQALiveTCP-D-"+suffix,0xc612dd02,5000);
    spare.init(L"VentoQALiveTCP-S-"+suffix,0xc612dd03,6000);
    decoy.addRoute();best(decoy);
    enableWeakHostOnlyOnFixture(decoy);
    probe("initial decoy",appA,out,decoy,spare,decoy,&decoy,nullptr);
    PersistentBlock p;p.add(appA);
    LifetimeProcess a;a.start(controller,p);a.acquire(p);probeWorker(a,p,appA,out,decoy);
    a.send("STOP");check(a.recv()=="BUSY","stop mutated while held");a.verify(p);probeWorker(a,p,appA,out,decoy);
    std::puts("HELD_STOP_REFUSED");
    auto old=a.generation;a.stop(p);best(decoy);
    probe("orderly stop A blocked",appA,out,decoy,spare,decoy,nullptr,&p.witness);
    probe("orderly stop B independent",appB,out,decoy,spare,decoy,&decoy,&p.witness);
    LifetimeProcess b;b.start(controller,p);
    b.send("CHALLENGE "+old+" "+hexNonce(unique()));check(b.recv()=="STALE","stale generation accepted");
    std::puts("STALE_GENERATION_REFUSED");
    b.acquire(p);probeWorker(b,p,appA,out,decoy);
    WorkerLiveStream live;live.begin(b,p,appA,out,decoy);
    if(withdraw){
      b.withdraw(p,decoy);live.afterRevocation(p,decoy,&b);b.kill(p);
    }else b.kill(p);
    // Wintun adapter/route cleanup can be asynchronous after process death.
    bool fallback=false;
    for(int i=0;i<100;i++){SOCKADDR_INET src{};MIB_IPFORWARD_ROW2 row{};
      if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&row,&src)==0&&row.InterfaceLuid.Value==decoy.luid.Value){fallback=true;break;}Sleep(100);}
    check(fallback,"dead worker retained route");best(decoy);
    if(!withdraw)live.afterRevocation(p,decoy,nullptr);
    probe("crash A blocked",appA,out,decoy,spare,decoy,nullptr,&p.witness);
    probe("crash B independent",appB,out,decoy,spare,decoy,&decoy,&p.witness);
    p.off();probe("explicit OFF restores",appA,out,decoy,spare,decoy,&decoy,nullptr);
    decoy.removeRoute();
    if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&existing,&source)==NO_ERROR)
      check(existing.DestinationPrefix.PrefixLength<32,"test route remains");
    std::puts("ALL_WORKER_LIFETIME_CHECKS_PASS");return 0;
  }catch(const std::exception& e){std::printf("FAIL exception %s\n",e.what());return 3;}
}
