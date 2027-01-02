// Isolated Windows Server runner fixture: exact copied EXE, IPv6 UDP, one isolated ULA /128,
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
#include <vector>
#include <algorithm>
#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Iphlpapi.lib")
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Rpcrt4.lib")
namespace fs=std::filesystem;
// Exact private ULA destination used only on two owned test adapters.
static FWP_BYTE_ARRAY16 remoteHost={{0xfd,0x54,0x74,0x70,0xa9,0xbf,0x02,0x21,0,0,0,0,0,0,0,0x64}};
static constexpr UINT16 remoteTail=0x64;
static constexpr UINT16 remotePort=38921;
static void check(bool b,const char* why,DWORD code=0){
  if(!b){std::printf("FAIL %s code=0x%08lx\n",why,code);std::fflush(stdout);throw std::runtime_error(why);}
}
static void ok(DWORD c,const char* why){check(c==ERROR_SUCCESS,why,c);}
static std::string hexNonce(const std::wstring& w){
  check(w.size()==32,"nonce size");std::string result;result.reserve(32);
  for(auto c:w){check((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'),"invalid nonce");result.push_back(static_cast<char>(c));}
  return result;
}
static SOCKADDR_INET ipv6(UINT16 tail){
  SOCKADDR_INET a{};a.Ipv6.sin6_family=AF_INET6;
  if(tail){memcpy(&a.Ipv6.sin6_addr,remoteHost.byteArray16,16);
    a.Ipv6.sin6_addr.u.Byte[14]=BYTE(tail>>8);a.Ipv6.sin6_addr.u.Byte[15]=BYTE(tail);}
  return a;
}
static bool same6(const IN6_ADDR& a,const IN6_ADDR& b){return memcmp(&a,&b,16)==0;}
static bool isRemote(const IN6_ADDR& a){return memcmp(&a,remoteHost.byteArray16,16)==0;}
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
  NET_LUID luid{};GUID guid{};MIB_UNICASTIPADDRESS_ROW addr{};MIB_IPFORWARD_ROW2 route{};
  bool addrAdded=false,routeAdded=false;unsigned seen=0;
  Tun(Api& a):api(a){}
  void init(const std::wstring& name,UINT16 local,ULONG metric){
    adapter=api.create(name.c_str(),L"VentoRouteQA6",nullptr);check(adapter!=nullptr,"WintunCreateAdapter",GetLastError());
    api.luid(adapter,&luid);check(luid.Value!=0,"adapter LUID");
    ok(ConvertInterfaceLuidToGuid(&luid,&guid),"adapter GUID");
    session=api.start(adapter,0x400000);check(session!=nullptr,"WintunStartSession",GetLastError());
    InitializeUnicastIpAddressEntry(&addr);addr.InterfaceLuid=luid;addr.Address=ipv6(local);
    addr.OnLinkPrefixLength=128;addr.DadState=IpDadStatePreferred;
    ok(CreateUnicastIpAddressEntry(&addr),"CreateUnicastIpAddressEntry");addrAdded=true;
    bool preferred=false;
    for(int i=0;i<80;i++){auto probe=addr;if(GetUnicastIpAddressEntry(&probe)==NO_ERROR&&probe.DadState==IpDadStatePreferred){preferred=true;break;}Sleep(100);}
    check(preferred,"adapter address preferred");
    InitializeIpForwardEntry(&route);route.InterfaceLuid=luid;route.DestinationPrefix.Prefix=ipv6(remoteTail);
    route.DestinationPrefix.PrefixLength=128;route.NextHop=ipv6(0);route.Metric=metric;
    route.Protocol=MIB_IPPROTO_NETMGMT;
    std::printf("ADAPTER luid=%llu local=%08x metric=%lu\n",luid.Value,local,metric);
  }
  void addRoute(){check(!routeAdded,"duplicate route");ok(CreateIpForwardEntry2(&route),"CreateIpForwardEntry2");routeAdded=true;}
  void removeRoute(){check(routeAdded,"missing route");ok(DeleteIpForwardEntry2(&route),"DeleteIpForwardEntry2");routeAdded=false;}
  void removeAddress(){check(addrAdded,"missing address");ok(DeleteUnicastIpAddressEntry(&addr),"DeleteUnicastIpAddressEntry");addrAdded=false;}
  void closeAdapter(){check(!routeAdded&&!addrAdded,"close before owned rows retired");
    if(session){api.end(session);session=nullptr;}if(adapter){api.close(adapter);adapter=nullptr;}}
  ~Tun(){if(routeAdded)std::printf("CLEAN route=%lu\n",DeleteIpForwardEntry2(&route));
    if(addrAdded)std::printf("CLEAN address=%lu\n",DeleteUnicastIpAddressEntry(&addr));
    if(session)api.end(session);if(adapter)api.close(adapter);}
};
struct OwnedRows {
  bool adapter=false,route=false,address=false;
  bool absent()const{return !adapter&&!route&&!address;}
};
// Successful table enumeration is required: errors never imply absence.
static OwnedRows ownedRows(const Tun& tun){
  OwnedRows r;bool mismatch=false;
  PMIB_IF_TABLE2 it=nullptr;ok(GetIfTable2(&it),"owned interface table");
  check(it!=nullptr,"owned interface table pointer");
  for(ULONG i=0;i<it->NumEntries;i++){
    const auto& row=it->Table[i];
    bool luid=row.InterfaceLuid.Value==tun.luid.Value;
    bool guid=std::memcmp(&row.InterfaceGuid,&tun.guid,sizeof(GUID))==0;
    if(luid!=guid)mismatch=true;
    if(luid&&guid)r.adapter=true;
  }
  FreeMibTable(it);check(!mismatch,"owned interface identity mismatch");
  PMIB_IPFORWARD_TABLE2 rt=nullptr;ok(GetIpForwardTable2(AF_INET6,&rt),"owned route table");
  check(rt!=nullptr,"owned route table pointer");
  for(ULONG i=0;i<rt->NumEntries;i++){
    const auto& row=rt->Table[i];
    if(row.InterfaceLuid.Value==tun.luid.Value&&
       row.DestinationPrefix.Prefix.si_family==AF_INET6&&row.NextHop.si_family==AF_INET6&&
       row.DestinationPrefix.PrefixLength==tun.route.DestinationPrefix.PrefixLength&&
       same6(row.DestinationPrefix.Prefix.Ipv6.sin6_addr,tun.route.DestinationPrefix.Prefix.Ipv6.sin6_addr)&&
       row.DestinationPrefix.Prefix.Ipv6.sin6_scope_id==tun.route.DestinationPrefix.Prefix.Ipv6.sin6_scope_id&&
       same6(row.NextHop.Ipv6.sin6_addr,tun.route.NextHop.Ipv6.sin6_addr)&&
       row.NextHop.Ipv6.sin6_scope_id==tun.route.NextHop.Ipv6.sin6_scope_id)r.route=true;
  }
  FreeMibTable(rt);
  PMIB_UNICASTIPADDRESS_TABLE at=nullptr;ok(GetUnicastIpAddressTable(AF_INET6,&at),"owned address table");
  check(at!=nullptr,"owned address table pointer");
  for(ULONG i=0;i<at->NumEntries;i++){
    const auto& row=at->Table[i];
    if(row.InterfaceLuid.Value==tun.luid.Value&&row.Address.si_family==AF_INET6&&
       same6(row.Address.Ipv6.sin6_addr,tun.addr.Address.Ipv6.sin6_addr)&&
       row.Address.Ipv6.sin6_scope_id==tun.addr.Address.Ipv6.sin6_scope_id&&
       row.OnLinkPrefixLength==tun.addr.OnLinkPrefixLength)r.address=true;
  }
  FreeMibTable(at);
  return r;
}
static void best(const Tun& expected){
  SOCKADDR_INET dest=ipv6(remoteTail),source{};MIB_IPFORWARD_ROW2 route{};
  ok(GetBestRoute2(nullptr,0,nullptr,&dest,0,&route,&source),"GetBestRoute2");
  check(route.InterfaceLuid.Value==expected.luid.Value&&route.DestinationPrefix.PrefixLength==128,
    "route is not exact fixture /128 on expected adapter");
  check(same6(source.Ipv6.sin6_addr,expected.addr.Address.Ipv6.sin6_addr),"unexpected source");
  std::printf("ROUTE_OK luid=%llu\n",route.InterfaceLuid.Value);
}
static USHORT be16(const BYTE* p){return (USHORT(p[0])<<8)|p[1];}
static UINT32 be32(const BYTE* p){return (UINT32(p[0])<<24)|(UINT32(p[1])<<16)|(UINT32(p[2])<<8)|p[3];}
static void put16(BYTE* p,USHORT n){p[0]=BYTE(n>>8);p[1]=BYTE(n);}
static USHORT ipChecksum(const BYTE* p,size_t n){
  UINT32 sum=0;for(size_t i=0;i<n;i+=2)sum+=be16(p+i);
  while(sum>>16)sum=(sum&0xffff)+(sum>>16);return USHORT(~sum);
}
static void drain(Tun& tun,const std::string& nonce,bool echo){
  if(!tun.session)return;
  for(;;){
    DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
    if(!raw){DWORD e=GetLastError();check(e==ERROR_NO_MORE_ITEMS,"WintunReceivePacket",e);return;}
    std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
    if(size!=80||(p[0]>>4)!=6||p[6]!=IPPROTO_UDP||memcmp(p.data()+24,remoteHost.byteArray16,16)!=0||
       be16(p.data()+42)!=remotePort||be16(p.data()+44)!=40||be16(p.data()+4)!=40)continue;
    std::string payload(reinterpret_cast<char*>(p.data()+48),32);
    check(payload==nonce,"unexpected fixture UDP payload");
    check(memcmp(p.data()+8,&tun.addr.Address.Ipv6.sin6_addr,16)==0,"wrong source in packet");
    ++tun.seen;std::printf("PACKET luid=%llu srcport=%u nonce=%s\n",tun.luid.Value,be16(p.data()+40),nonce.c_str());
    if(!echo)continue;
    // IPv6 UDP checksum is mandatory. Construct the exact pseudoheader.
    for(int i=0;i<16;i++)std::swap(p[8+i],p[24+i]);
    std::swap(p[40],p[42]);std::swap(p[41],p[43]);p[7]=64;
    p[46]=p[47]=0;
    BYTE csum[80]{};memcpy(csum,p.data()+8,32);csum[35]=40;csum[39]=IPPROTO_UDP;
    memcpy(csum+40,p.data()+40,40);
    USHORT c=ipChecksum(csum,sizeof(csum));put16(p.data()+46,c?c:0xffff);
    BYTE* out=tun.api.alloc(tun.session,80);check(out!=nullptr,"WintunAllocateSendPacket",GetLastError());
    memcpy(out,p.data(),80);tun.api.send(tun.session,out);
  }
}
static int client(const wchar_t* raw){
  std::string nonce=hexNonce(raw);
  SOCKET s=socket(AF_INET6,SOCK_DGRAM,IPPROTO_UDP);check(s!=INVALID_SOCKET,"socket",WSAGetLastError());
  DWORD timeout=1800;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  sockaddr_in6 local{};local.sin6_family=AF_INET6;
  check(bind(s,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0,"bind",WSAGetLastError());
  int len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0,"getsockname",WSAGetLastError());
  std::printf("CLIENT_PORT %u\n",ntohs(local.sin6_port));std::fflush(stdout);
  auto target=ipv6(remoteTail).Ipv6;target.sin6_port=htons(remotePort);
  int n=sendto(s,nonce.data(),32,0,reinterpret_cast<sockaddr*>(&target),sizeof(target));
  if(n==SOCKET_ERROR){int e=WSAGetLastError();closesocket(s);std::printf("CLIENT_SEND_ERR %d\n",e);return e==WSAEACCES?2:3;}
  check(n==32,"send length");
  char reply[64];sockaddr_in6 sender{};len=sizeof(sender);
  n=recvfrom(s,reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&sender),&len);
  int e=WSAGetLastError();closesocket(s);
  if(n==SOCKET_ERROR){std::printf("CLIENT_RECV_ERR %d\n",e);return e==WSAETIMEDOUT||e==WSAEACCES?2:3;}
  check(n==32&&std::string(reply,n)==nonce&&isRemote(sender.sin6_addr)&&sender.sin6_port==htons(remotePort),"echo mismatch");
  std::puts("CLIENT_ECHO_OK");return 0;
}
// Keep exactly one UDP socket and local port through route changes. Commands and
// results are local files only, not a network control interface.
static void atomicWrite(const fs::path& path,const std::string& value){
  auto tmp=path;tmp+=L".tmp";
  {std::ofstream f(tmp,std::ios::binary|std::ios::trunc);f<<value;check(f.good(),"control write");}
  fs::rename(tmp,path);
}
static std::string readFile(const fs::path& path){
  std::ifstream f(path,std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(f),std::istreambuf_iterator<char>());
}
static int sessionClient(const fs::path& control){
  SOCKET s=socket(AF_INET6,SOCK_DGRAM,IPPROTO_UDP);check(s!=INVALID_SOCKET,"session socket",WSAGetLastError());
  DWORD timeout=1800;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
  sockaddr_in6 local{};local.sin6_family=AF_INET6;
  check(bind(s,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0,"session bind",WSAGetLastError());
  int len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0,"session getsockname",WSAGetLastError());
  unsigned port=ntohs(local.sin6_port);atomicWrite(control/L"port.txt",std::to_string(port));
  auto target=ipv6(remoteTail).Ipv6;target.sin6_port=htons(remotePort);
  for(int round=0;round<3;round++){
    auto base=std::to_wstring(round);auto command=control/(base+L".cmd");
    auto end=GetTickCount64()+15000;while(!fs::exists(command)&&GetTickCount64()<end)Sleep(25);
    check(fs::exists(command),"session command timeout");auto nonce=readFile(command);
    check(nonce.size()==32,"session nonce length");int rc=3;
    int n=sendto(s,nonce.data(),32,0,reinterpret_cast<sockaddr*>(&target),sizeof(target));
    if(n==SOCKET_ERROR){int e=WSAGetLastError();if(e==WSAEACCES)rc=2;}
    else if(n==32){
      char reply[64];sockaddr_in6 sender{};len=sizeof(sender);
      n=recvfrom(s,reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&sender),&len);
      if(n==SOCKET_ERROR){int e=WSAGetLastError();if(e==WSAETIMEDOUT||e==WSAEACCES)rc=2;}
      else if(n==32&&std::string(reply,n)==nonce&&isRemote(sender.sin6_addr)&&sender.sin6_port==htons(remotePort))rc=0;
    }
    len=sizeof(local);check(getsockname(s,reinterpret_cast<sockaddr*>(&local),&len)==0&&ntohs(local.sin6_port)==port,"session local port changed");
    atomicWrite(control/(base+L".result"),std::to_string(rc)+" "+std::to_string(port)+" "+nonce);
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
    FWPM_SUBLAYER0 sl{};sl.subLayerKey=sub;sl.displayData.name=const_cast<wchar_t*>(L"Vento isolated IPv6 route QA");sl.weight=0x7fff;
    ok(FwpmTransactionBegin0(engine,0),"WFP begin");
    ok(FwpmSubLayerAdd0(engine,&sl,nullptr),"WFP sublayer");
    FWPM_FILTER_CONDITION0 c[6]{};
    for(auto& x:c)x.matchType=FWP_MATCH_EQUAL;
    c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;c[0].conditionValue.byteBlob=app;
    c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[1].conditionValue.byteArray16=&remoteHost;
    c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
    c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_UDP;
    UINT64 id=allowed.luid.Value;
    c[4].fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c[4].conditionValue.type=FWP_UINT64;c[4].conditionValue.uint64=&id;
    c[5].fieldKey=FWPM_CONDITION_IP_NEXTHOP_INTERFACE;c[5].conditionValue.type=FWP_UINT64;c[5].conditionValue.uint64=&id;
    FWPM_FILTER0 f{};f.displayData.name=const_cast<wchar_t*>(L"Vento isolated IPv6 route QA");
    f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V6;f.subLayerKey=sub;f.filterCondition=c;
    f.filterKey=blockKey;f.weight.type=FWP_UINT8;f.weight.uint8=8;f.numFilterConditions=4;f.action.type=FWP_ACTION_BLOCK;
    ok(FwpmFilterAdd0(engine,&f,nullptr,&blockId),"WFP block add");
    f.filterKey=permitKey;f.weight.uint8=15;f.numFilterConditions=6;f.action.type=FWP_ACTION_PERMIT;
    UINT64 pid=0;ok(FwpmFilterAdd0(engine,&f,nullptr,&pid),"WFP exact interface permit add");
    ok(FwpmTransactionCommit0(engine),"WFP commit");
    std::printf("GUARD_ON block=%llu permit=%llu\n",blockId,pid);
  }
  void verifyPresent(){
    HANDLE verify=nullptr;ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&verify),"WFP independent present");
    FWPM_FILTER0* f=nullptr;
    DWORD p=FwpmFilterGetByKey0(verify,&permitKey,&f);
    bool permit=p==ERROR_SUCCESS&&f&&IsEqualGUID(f->filterKey,permitKey)&&IsEqualGUID(f->subLayerKey,sub)&&f->action.type==FWP_ACTION_PERMIT;
    if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    DWORD b=FwpmFilterGetByKey0(verify,&blockKey,&f);
    bool block=b==ERROR_SUCCESS&&f&&f->filterId==blockId&&IsEqualGUID(f->filterKey,blockKey)&&IsEqualGUID(f->subLayerKey,sub)&&f->action.type==FWP_ACTION_BLOCK;
    if(f)FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    FWPM_SUBLAYER0* layer=nullptr;DWORD l=FwpmSubLayerGetByKey0(verify,&sub,&layer);
    bool sublayer=l==ERROR_SUCCESS&&layer&&IsEqualGUID(layer->subLayerKey,sub);
    if(layer)FwpmFreeMemory0(reinterpret_cast<void**>(&layer));
    ok(FwpmEngineClose0(verify),"WFP independent present close");
    check(permit&&block&&sublayer,"exact active guard inventory");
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
    c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[1].conditionValue.byteArray16=&remoteHost;
    c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
    c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_UDP;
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
// still an isolated app+reserved IP+UDP port test, not a global kill switch.
static constexpr wchar_t persistentMarker[]=L"Vento isolated persistent IPv6 route QA";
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
  c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;c[1].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;c[1].conditionValue.byteArray16=&remoteHost;
  c[2].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;c[2].conditionValue.type=FWP_UINT16;c[2].conditionValue.uint16=remotePort;
  c[3].fieldKey=FWPM_CONDITION_IP_PROTOCOL;c[3].conditionValue.type=FWP_UINT8;c[3].conditionValue.uint8=IPPROTO_UDP;
  if(luid){c[4].fieldKey=FWPM_CONDITION_IP_LOCAL_INTERFACE;c[4].conditionValue.type=FWP_UINT64;c[4].conditionValue.uint64=luid;
    c[5].fieldKey=FWPM_CONDITION_IP_NEXTHOP_INTERFACE;c[5].conditionValue.type=FWP_UINT64;c[5].conditionValue.uint64=luid;}
}
static bool exactRouteFilter(const FWPM_FILTER0* f,const Scope& s,const GUID& key,const FWP_BYTE_BLOB* app,UINT64* luid){
  if(!f||!named(f->displayData)||!IsEqualGUID(f->filterKey,key)||!f->providerKey||!IsEqualGUID(*f->providerKey,s.provider)||
     !IsEqualGUID(f->subLayerKey,s.layer)||!IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V6)||
     (f->flags&~static_cast<UINT32>(FWPM_FILTER_FLAG_INDEXED))!=(luid?0:FWPM_FILTER_FLAG_PERSISTENT)||
     f->action.type!=(luid?FWP_ACTION_PERMIT:FWP_ACTION_BLOCK)||f->numFilterConditions!=(luid?6u:4u)||!f->filterCondition||
     f->weight.type!=FWP_UINT8||f->weight.uint8!=(luid?15:8))return false;
  unsigned seen=0;
  for(UINT32 i=0;i<f->numFilterConditions;i++){
    auto& c=f->filterCondition[i];auto& v=c.conditionValue;unsigned bit=0;
    if(c.matchType!=FWP_MATCH_EQUAL)return false;
    if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_ALE_APP_ID)&&v.type==FWP_BYTE_BLOB_TYPE&&sameBlob(v.byteBlob,app))bit=1;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_ADDRESS)&&v.type==FWP_BYTE_ARRAY16_TYPE&&v.byteArray16&&memcmp(v.byteArray16->byteArray16,remoteHost.byteArray16,16)==0)bit=2;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_REMOTE_PORT)&&v.type==FWP_UINT16&&v.uint16==remotePort)bit=4;
    else if(IsEqualGUID(c.fieldKey,FWPM_CONDITION_IP_PROTOCOL)&&v.type==FWP_UINT8&&v.uint8==IPPROTO_UDP)bit=8;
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
      IsEqualGUID(f->subLayerKey,s.layer),IsEqualGUID(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V6),f->flags,
      (unsigned)f->weight.type,(unsigned)f->weight.uint8,f->numFilterConditions,(DWORD)f->action.type);
    FwpmFreeMemory0(reinterpret_cast<void**>(&f));check(b,"persistent block identity");present|=4;}
  else check(code==FWP_E_FILTER_NOT_FOUND,"persistent filter query",code);
  return present;
}
static UINT64 addPersistentFilter(HANDLE h,Scope& s,FWP_BYTE_BLOB* id,GUID key,UINT64* luid){
  FWPM_FILTER_CONDITION0 c[6]{};routeConditions(c,id,luid);
  FWPM_FILTER0 f{};f.displayData.name=const_cast<wchar_t*>(persistentMarker);f.filterKey=key;f.providerKey=&s.provider;
  f.flags=luid?0:FWPM_FILTER_FLAG_PERSISTENT;f.layerKey=FWPM_LAYER_ALE_AUTH_CONNECT_V6;f.subLayerKey=s.layer;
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
// The worker only accepts its own copied fixture path, exact persistent marker
// and scope, and adds a bounded dynamic permit. It never removes persistent rules.
static int permitWorker(int argc,wchar_t**argv){
  check(argc==8,"permit worker arguments");
  Scope scope{parseGuid(argv[2]),parseGuid(argv[3]),parseGuid(argv[4])};GUID permit=parseGuid(argv[5]);UINT64 luid=std::stoull(argv[6]);
  check(luid!=0,"permit worker LUID");auto target=fs::absolute(argv[0]).parent_path()/L"route-a.exe";
  FWPM_SESSION0 session{};session.flags=FWPM_SESSION_FLAG_DYNAMIC;HANDLE h=nullptr;FWP_BYTE_BLOB* app=nullptr;
  ok(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&h),"permit worker engine");
  try{
    ok(FwpmGetAppIdFromFileName0(target.c_str(),&app),"permit worker app");
    ok(FwpmTransactionBegin0(h,0),"permit worker begin");
    check(presence(h,scope,app)==7,"permit worker exact persistent block");
    UINT64 filter=addPersistentFilter(h,scope,app,permit,&luid);
    ok(FwpmTransactionCommit0(h),"permit worker commit");
    atomicWrite(argv[7],std::to_string(filter));Sleep(INFINITE);
  }catch(...){FwpmTransactionAbort0(h);FwpmFreeMemory0(reinterpret_cast<void**>(&app));FwpmEngineClose0(h);throw;}
  return 3;
}
struct PermitProcess {
  HANDLE process=nullptr;GUID permit{};
  void start(const fs::path& controller,const fs::path& out,PersistentBlock& p,const Tun& tun){
    p.verify();permit=newGuid();auto file=out/(L"permit-"+unique()+L".txt");
    auto s=p.scope;std::wstring cmd=L"\""+controller.wstring()+L"\" permit-worker "+guidText(s.provider)+L" "+guidText(s.layer)+L" "+guidText(s.block)+L" "+guidText(permit)+L" "+std::to_wstring(tun.luid.Value)+L" \""+file.wstring()+L"\"";
    STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
    check(CreateProcessW(controller.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,controller.parent_path().c_str(),&si,&pi)!=0,"permit worker start",GetLastError());
    process=pi.hProcess;CloseHandle(pi.hThread);
    auto end=GetTickCount64()+6000;while(!fs::exists(file)&&GetTickCount64()<end){check(WaitForSingleObject(process,25)==WAIT_TIMEOUT,"permit worker exited");}
    check(fs::exists(file),"permit worker readiness");
    UINT64 id=std::stoull(readFile(file)),luid=tun.luid.Value;FWPM_FILTER0* f=nullptr;
    ok(FwpmFilterGetByKey0(p.witness.engine,&permit,&f),"permit exact readback");
    bool valid=exactRouteFilter(f,p.scope,permit,p.witness.app,&luid)&&f->filterId==id;
    FwpmFreeMemory0(reinterpret_cast<void**>(&f));check(valid,"permit exact identity");
    std::printf("PERMIT_ON id=%llu luid=%llu\n",id,luid);
  }
  void kill(PersistentBlock& p){
    check(process&&TerminateProcess(process,99),"kill permit worker",GetLastError());
    check(WaitForSingleObject(process,5000)==WAIT_OBJECT_0,"permit worker death");CloseHandle(process);process=nullptr;
    DWORD code=0;for(int i=0;i<40;i++){FWPM_FILTER0* f=nullptr;code=FwpmFilterGetByKey0(p.witness.engine,&permit,&f);FwpmFreeMemory0(reinterpret_cast<void**>(&f));if(code==FWP_E_FILTER_NOT_FOUND)break;Sleep(100);}
    check(code==FWP_E_FILTER_NOT_FOUND,"dynamic permit remains",code);p.verify();std::puts("PERMIT_CRASH_PERSISTENT_BLOCK_CONFIRMED");
  }
  ~PermitProcess(){if(process){TerminateProcess(process,99);WaitForSingleObject(process,1000);CloseHandle(process);}}
};
static void probe(const char* label,const fs::path& exe,const fs::path& out,Tun& a,Tun& b,Tun& route,Tun* expected,Guard* guard,Guard* otherGuard=nullptr){
  best(route);a.seen=b.seen=0;std::wstring w=unique();std::string nonce=hexNonce(w);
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
  if(expected){check(rc==0&&expected->seen==1&&(&a==expected?b.seen:a.seen)==0,"positive exact packet and echo");}
  else{
    check(rc==2&&!a.seen&&!b.seen&&guard&&port>0&&port<=65535,"blocked packet evidence");
    Guard* dropped=nullptr;for(int i=0;i<10&&!dropped;i++){
      if(guard->drop(static_cast<USHORT>(port)))dropped=guard;
      else if(otherGuard&&otherGuard->drop(static_cast<USHORT>(port)))dropped=otherGuard;
      if(!dropped)Sleep(250);
    }
    check(dropped!=nullptr,"missing exact WFP block event");
    std::printf("DROP_OK filter=%llu localport=%u\n",dropped->blockId,port);
  }
  std::printf("PASS %s\n",label);std::fflush(stdout);
}
struct LiveChild {
  HANDLE process=nullptr;fs::path control;unsigned port=0;
  void start(const fs::path& exe,const fs::path& out){
    control=out/L"live-session";check(fs::create_directory(control),"create live-session directory");
    STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
    std::wstring cmd=L"\""+exe.wstring()+L"\" session \""+control.wstring()+L"\"";
    check(CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,exe.parent_path().c_str(),&si,&pi)!=0,"live CreateProcess",GetLastError());
    process=pi.hProcess;CloseHandle(pi.hThread);
    auto end=GetTickCount64()+5000;auto file=control/L"port.txt";
    while(!fs::exists(file)&&GetTickCount64()<end){check(WaitForSingleObject(process,25)==WAIT_TIMEOUT,"live exited before ready");}
    check(fs::exists(file),"live port timeout");port=std::stoul(readFile(file));check(port>0&&port<=65535,"live port invalid");
    std::printf("LIVE_READY localport=%u\n",port);
  }
  void round(int n,const char* label,Tun& a,Tun& b,Tun& route,Tun* expected,Guard& guard){
    best(route);a.seen=b.seen=0;auto nonce=hexNonce(unique());auto base=std::to_wstring(n);
    auto command=control/(base+L".cmd"),result=control/(base+L".result");
    std::printf("LIVE_PROBE %s localport=%u nonce=%s\n",label,port,nonce.c_str());std::fflush(stdout);
    atomicWrite(command,nonce);
    auto end=GetTickCount64()+6000;while(GetTickCount64()<end){
      drain(a,nonce,&a==expected);drain(b,nonce,&b==expected);
      if(fs::exists(result))break;Sleep(25);
    }
    check(fs::exists(result),"live result timeout");Sleep(100);drain(a,nonce,false);drain(b,nonce,false);
    std::string response=readFile(result);std::printf("LIVE_CHILD %s\n",response.c_str());
    const std::string wanted=std::to_string(expected?0:2)+" "+std::to_string(port)+" "+nonce;
    if(expected)check(response==wanted&&expected->seen==1&&(&a==expected?b.seen:a.seen)==0,"live exact packet and echo");
    else{
      check(response==wanted&&!a.seen&&!b.seen,"live blocked packet evidence");
      bool dropped=false;for(int i=0;i<10&&!dropped;i++){dropped=guard.drop(static_cast<USHORT>(port));if(!dropped)Sleep(250);}
      check(dropped,"missing live exact WFP block event");std::printf("LIVE_DROP_OK localport=%u\n",port);
    }
    std::printf("LIVE_PASS %s\n",label);std::fflush(stdout);
  }
  void finish(){check(WaitForSingleObject(process,5000)==WAIT_OBJECT_0,"live child exit timeout");
    DWORD rc=3;GetExitCodeProcess(process,&rc);check(rc==0,"live child exit code",rc);CloseHandle(process);process=nullptr;}
  ~LiveChild(){if(process){TerminateProcess(process,3);WaitForSingleObject(process,1000);CloseHandle(process);}}
};
int wmain(int argc,wchar_t**argv){
  WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data))return 3;
  try{
    if(argc==3&&std::wstring(argv[1])==L"client")return client(argv[2]);
    if(argc==3&&std::wstring(argv[1])==L"session")return sessionClient(argv[2]);
    if(argc>1&&std::wstring(argv[1])==L"permit-worker")return permitWorker(argc,argv);
    check(argc==2,"results directory");fs::path out=argv[1];fs::create_directories(out);
    auto dir=fs::absolute(argv[0]).parent_path();
    auto appA=dir/L"route-a.exe",appB=dir/L"route-b.exe";
    check(fs::is_regular_file(appA)&&fs::is_regular_file(appB),"fixture EXE copies");
    // Confirm no pre-existing exact target route before installing our own.
    auto dest=ipv6(remoteTail),source=SOCKADDR_INET{};MIB_IPFORWARD_ROW2 existing{};
    if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&existing,&source)==NO_ERROR)
      check(existing.DestinationPrefix.PrefixLength<128,"reserved target already has exact route");
    Api api(dir/L"wintun.dll");Tun a(api),b(api);
    auto suffix=unique().substr(0,8);a.init(L"VentoQA6-A-"+suffix,1,1);
    b.init(L"VentoQA6-B-"+suffix,2,5000);
    // Keep an owned fallback /128 installed throughout every probe; no send if
    // GetBestRoute2 does not prove exact expected route and source.
    b.addRoute();a.addRoute();
    probe("baseline A through TUN",appA,out,a,b,a,&a,nullptr);
    probe("baseline B through TUN",appB,out,a,b,a,&a,nullptr);
    Guard g;g.add(appA,a);
    probe("guard admits exact TUN",appA,out,a,b,a,&a,&g);
    a.removeRoute();
    probe("guard rejects decoy route",appA,out,a,b,b,nullptr,&g);
    probe("app B decoy unaffected",appB,out,a,b,b,&b,&g);
    a.addRoute();
    probe("guard recovers on exact TUN",appA,out,a,b,a,&a,&g);
    LiveChild live;live.start(appA,out);
    live.round(0,"existing socket on TUN",a,b,a,&a,g);
    a.removeRoute();
    live.round(1,"existing socket after route loss",a,b,b,nullptr,g);
    probe("fresh app B decoy positive control",appB,out,a,b,b,&b,&g);
    a.addRoute();
    live.round(2,"existing socket after restore",a,b,a,&a,g);
    live.finish();
    a.removeRoute();g.stop();
    probe("OFF permits decoy route",appA,out,a,b,b,&b,nullptr);
    PersistentBlock p;p.add(appA);auto controller=dir/L"route-controller.exe";
    probe("persistent baseline blocks decoy",appA,out,a,b,b,nullptr,&p.witness);
    probe("persistent baseline B unaffected",appB,out,a,b,b,&b,&p.witness);
    a.addRoute();
    probe("persistent without permit blocks TUN",appA,out,a,b,a,nullptr,&p.witness);
    PermitProcess permit;permit.start(controller,out,p,a);
    probe("persistent dynamic permit admits TUN",appA,out,a,b,a,&a,&p.witness);
    a.removeRoute();
    probe("persistent dynamic permit rejects decoy",appA,out,a,b,b,nullptr,&p.witness);
    a.addRoute();permit.kill(p);
    probe("persistent after worker crash blocks TUN",appA,out,a,b,a,nullptr,&p.witness);
    probe("persistent after worker crash B unaffected",appB,out,a,b,a,&a,&p.witness);
    a.removeRoute();
    probe("persistent after worker crash blocks decoy",appA,out,a,b,b,nullptr,&p.witness);
    a.addRoute();permit.start(controller,out,p,a);
    probe("persistent worker restart restores TUN",appA,out,a,b,a,&a,&p.witness);
    permit.kill(p);p.off();a.removeRoute();
    probe("persistent OFF restores decoy",appA,out,a,b,b,&b,nullptr);
    a.addRoute();Guard retirement;retirement.add(appA,a);
    auto owned=ownedRows(a);
    check(owned.adapter&&owned.route&&owned.address,"owned rows positive readback");
    probe("retirement positive TUN",appA,out,a,b,a,&a,&retirement);
    a.removeRoute();owned=ownedRows(a);
    check(owned.adapter&&!owned.route&&owned.address&&!owned.absent(),"partial route retirement");
    probe("retirement partial route blocks decoy",appA,out,a,b,b,nullptr,&retirement);
    probe("retirement partial route B unaffected",appB,out,a,b,b,&b,&retirement);
    a.removeAddress();owned=ownedRows(a);
    check(owned.adapter&&!owned.route&&!owned.address&&!owned.absent(),"partial address retirement");
    probe("retirement partial address blocks decoy",appA,out,a,b,b,nullptr,&retirement);
    Guard overlapping;overlapping.add(appA,a);
    retirement.verifyPresent();overlapping.verifyPresent();
    check(!IsEqualGUID(retirement.sub,overlapping.sub)&&!IsEqualGUID(retirement.blockKey,overlapping.blockKey)&&!IsEqualGUID(retirement.permitKey,overlapping.permitKey),"distinct overlapping guard inventory");
    a.closeAdapter();
    bool retired=false;
    for(int i=0;i<80;i++){owned=ownedRows(a);if(owned.absent()){retired=true;break;}Sleep(100);}
    check(retired,"owned interface/route/address not absent");
    probe("retirement missing adapter blocks decoy",appA,out,a,b,b,nullptr,&retirement,&overlapping);
    probe("retirement missing adapter B unaffected",appB,out,a,b,b,&b,&retirement);
    retirement.stop();
    overlapping.verifyPresent();
    probe("retirement old guard OFF new guard blocks decoy",appA,out,a,b,b,nullptr,&overlapping);
    probe("retirement old guard OFF B unaffected",appB,out,a,b,b,&b,&overlapping);
    overlapping.stop();
    probe("retirement OFF restores decoy",appA,out,a,b,b,&b,nullptr);
    std::puts("NATIVE_OVERLAPPING_GUARD_RETIREMENT_PASS old_exact_absent=1 new_exact_present=1 scoped_block=1 sibling_unaffected=1 final_off=1");
    std::puts("NATIVE_OWNED_RETIREMENT_PASS exact_positive=1 partial_held=1 adapter_absent=1 route_absent=1 address_absent=1 scoped_guard_held=1 off_restored=1");
    b.removeRoute();
    if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&existing,&source)==NO_ERROR)
      check(existing.DestinationPrefix.PrefixLength<128,"test route remains");
    std::puts("ALL_SCOPED_ROUTE_CHECKS_PASS");return 0;
  }catch(const std::exception&){return 3;}
}
