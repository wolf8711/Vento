// Isolated Windows Server runner fixture: source-pinned UDP, one reserved /32,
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
static constexpr UINT32 remoteHost=0xc612dd64; // 198.18.221.100
static constexpr UINT16 remotePort=38921;
static void check(bool b,const char* why,DWORD code=0){
  if(!b){std::printf("FAIL %s code=0x%08lx\n",why,code);std::fflush(stdout);throw std::runtime_error(why);}
}
static void ok(DWORD c,const char* why){check(c==ERROR_SUCCESS,why,c);}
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
  bool addrAdded=false,routeAdded=false;unsigned seen=0;
  Tun(Api& a):api(a){}
  void init(const std::wstring& name,UINT32 local,ULONG metric){
    adapter=api.create(name.c_str(),L"VentoRouteQA",nullptr);check(adapter!=nullptr,"WintunCreateAdapter",GetLastError());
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
static USHORT be16(const BYTE* p){return (USHORT(p[0])<<8)|p[1];}
static UINT32 be32(const BYTE* p){return (UINT32(p[0])<<24)|(UINT32(p[1])<<16)|(UINT32(p[2])<<8)|p[3];}
static void put16(BYTE* p,USHORT n){p[0]=BYTE(n>>8);p[1]=BYTE(n);}
static USHORT ipChecksum(const BYTE* p,size_t n){
  UINT32 sum=0;for(size_t i=0;i<n;i+=2)sum+=be16(p+i);
  while(sum>>16)sum=(sum&0xffff)+(sum>>16);return USHORT(~sum);
}
static void drain(Tun& tun,const std::string& nonce,bool echo){
  for(;;){
    DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
    if(!raw){DWORD e=GetLastError();check(e==ERROR_NO_MORE_ITEMS,"WintunReceivePacket",e);return;}
    std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
    if(size<60||p[0]!=0x45||p[9]!=IPPROTO_UDP||be32(p.data()+16)!=remoteHost||
       be16(p.data()+22)!=remotePort||be16(p.data()+24)!=40||be16(p.data()+2)!=60)continue;
    std::string payload(reinterpret_cast<char*>(p.data()+28),32);
    check(payload==nonce,"unexpected fixture UDP payload");
    check(be32(p.data()+12)==ntohl(tun.addr.Address.Ipv4.sin_addr.s_addr),"wrong source in packet");
    ++tun.seen;std::printf("PACKET luid=%llu srcport=%u nonce=%s\n",tun.luid.Value,be16(p.data()+20),nonce.c_str());
    if(!echo)continue;
    // IPv4 UDP zero checksum is legal. Verify actual inbound echo using the
    // kernel socket, not just receipt by the user-space TUN ring.
    for(int i=0;i<4;i++)std::swap(p[12+i],p[16+i]);
    std::swap(p[20],p[22]);std::swap(p[21],p[23]);p[8]=64;
    p[10]=p[11]=p[26]=p[27]=0;put16(p.data()+10,ipChecksum(p.data(),20));
    BYTE* out=tun.api.alloc(tun.session,60);check(out!=nullptr,"WintunAllocateSendPacket",GetLastError());
    memcpy(out,p.data(),60);tun.api.send(tun.session,out);
  }
}

// Generic stand: verify the same readback primitives used by a source-pinned
// socket without claiming that either disposable Wintun adapter is physical.
static constexpr int pinOption=31; // IP_UNICAST_IF
struct Witness {
  const Tun& tun;
  NET_IFINDEX index=0;
  explicit Witness(const Tun& t):tun(t) {
    ok(ConvertInterfaceLuidToIndex(&tun.luid,&index),"ConvertInterfaceLuidToIndex");
    check(index!=0,"nonzero adapter index");
  }
  bool current() const {
    MIB_IF_ROW2 iface{};iface.InterfaceLuid=tun.luid;
    if(GetIfEntry2(&iface)!=NO_ERROR||iface.InterfaceIndex!=index||
       iface.InterfaceLuid.Value!=tun.luid.Value||iface.OperStatus!=IfOperStatusUp)return false;
    auto addr=tun.addr;
    if(GetUnicastIpAddressEntry(&addr)!=NO_ERROR||addr.InterfaceLuid.Value!=tun.luid.Value||
       addr.InterfaceIndex!=index||addr.DadState!=IpDadStatePreferred||addr.SkipAsSource||
       addr.Address.Ipv4.sin_addr.s_addr!=tun.addr.Address.Ipv4.sin_addr.s_addr)return false;
    SOCKADDR_INET dest=ipv4(remoteHost),source{};MIB_IPFORWARD_ROW2 route{};
    if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&route,&source)!=NO_ERROR)return false;
    return route.InterfaceLuid.Value==tun.luid.Value&&route.InterfaceIndex==index&&
      route.DestinationPrefix.PrefixLength==32&&route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr==dest.Ipv4.sin_addr.s_addr&&
      route.NextHop.Ipv4.sin_addr.s_addr==tun.route.NextHop.Ipv4.sin_addr.s_addr&&
      route.Metric==tun.route.Metric&&source.Ipv4.sin_addr.s_addr==tun.addr.Address.Ipv4.sin_addr.s_addr;
  }
};
struct Pinned {
  const Witness& witness;
  SOCKET socketHandle=INVALID_SOCKET;
  bool retired=false;
  unsigned sent=0,opens=0;
  explicit Pinned(const Witness& w):witness(w){}
  ~Pinned(){close();}
  void close(){retired=true;if(socketHandle!=INVALID_SOCKET){closesocket(socketHandle);socketHandle=INVALID_SOCKET;}}
  bool readback() const {
    ULONG idx=0;int len=sizeof(idx);
    if(getsockopt(socketHandle,IPPROTO_IP,pinOption,reinterpret_cast<char*>(&idx),&len)!=0||
       len!=sizeof(idx)||idx!=witness.index)return false;
    return true;
  }
  bool endpoints() const {
    sockaddr_in local{},remote{};int len=sizeof(local);
    if(getsockname(socketHandle,reinterpret_cast<sockaddr*>(&local),&len)!=0||
       len!=sizeof(local)||local.sin_family!=AF_INET||local.sin_port==0||
       local.sin_addr.s_addr!=witness.tun.addr.Address.Ipv4.sin_addr.s_addr)return false;
    len=sizeof(remote);
    return getpeername(socketHandle,reinterpret_cast<sockaddr*>(&remote),&len)==0&&
      len==sizeof(remote)&&remote.sin_family==AF_INET&&remote.sin_port==htons(remotePort)&&
      remote.sin_addr.s_addr==htonl(remoteHost);
  }
  bool open(){
    if(retired||socketHandle!=INVALID_SOCKET||!witness.current()){close();return false;}
    socketHandle=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    check(socketHandle!=INVALID_SOCKET,"scoped UDP socket",WSAGetLastError());++opens;
    ULONG networkIndex=htonl(witness.index);
    check(setsockopt(socketHandle,IPPROTO_IP,pinOption,reinterpret_cast<char*>(&networkIndex),sizeof(networkIndex))==0,
          "set IP_UNICAST_IF",WSAGetLastError());
    check(readback(),"pre-connect interface readback");
    sockaddr_in local=witness.tun.addr.Address.Ipv4;local.sin_port=0;
    check(bind(socketHandle,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0,"bind exact source",WSAGetLastError());
    auto remote=ipv4(remoteHost).Ipv4;remote.sin_port=htons(remotePort);
    check(witness.current(),"witness before connect");
    check(connect(socketHandle,reinterpret_cast<sockaddr*>(&remote),sizeof(remote))==0,"UDP connect",WSAGetLastError());
    check(readback()&&endpoints()&&witness.current(),"post-connect exact readback");
    DWORD timeout=1500;
    check(setsockopt(socketHandle,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout))==0,"receive timeout");
    return true;
  }
  bool sendChecked(const std::string& nonce) {
    if(retired||socketHandle==INVALID_SOCKET||!witness.current()||!readback()||!endpoints()){close();return false;}
    check(nonce.size()==32,"nonce size");
    check(send(socketHandle,nonce.data(),static_cast<int>(nonce.size()),0)==32,"pinned send",WSAGetLastError());
    ++sent;return true;
  }
  void receiveExact(const std::string& nonce){
    char reply[64];auto n=recv(socketHandle,reply,sizeof(reply),0);
    check(n==32&&std::string(reply,n)==nonce,"kernel echo exact",WSAGetLastError());
  }
};
static std::string nonce(){auto w=unique();return std::string(w.begin(),w.end());}
static void echo(Pinned& p,Tun& first,Tun& other) {
  auto n=nonce();unsigned a=first.seen,b=other.seen;
  check(p.sendChecked(n),"current witness denied");
  for(int i=0;i<60&&first.seen==a;i++){drain(first,n,true);drain(other,n,false);Sleep(20);}
  check(first.seen==a+1&&other.seen==b,"exact packet on sole route");
  p.receiveExact(n);
}
static void quiet(Tun& a,Tun& b,const std::string& n){
  auto ac=a.seen,bc=b.seen;
  for(int i=0;i<15;i++){drain(a,n,false);drain(b,n,false);Sleep(20);}
  check(a.seen==ac&&b.seen==bc,"retired witness issued packet");
}
static void cycle(Api& api){
  Tun a(api),b(api);
  a.init(L"VentoQA-PinA-"+unique(),0xc612dd01,1);
  b.init(L"VentoQA-PinB-"+unique(),0xc612dd02,3000);
  // Keep the secondary /32 present so the fixture address cannot fall back
  // to the runner's default route throughout the loss and retirement test.
  b.addRoute();a.addRoute();
  best(a);
  Witness wa(a),wb(b);
  check(wa.current()&&!wb.current(),"capture exact A only");
  Pinned original(wa);check(original.open(),"A pinned socket admission");
  echo(original,a,b);
  check(original.opens==1&&original.sent==1,"one A socket/request");
  a.removeRoute();best(b);
  check(!wa.current()&&wb.current(),"exact route transition A to B");
  const auto denied=nonce();
  check(!original.sendChecked(denied)&&original.retired&&original.socketHandle==INVALID_SOCKET&&original.sent==1,
    "route loss did not close exact A owner");
  Pinned stale(wa);check(!stale.open()&&stale.opens==0,"stale A created a socket");
  quiet(a,b,denied);
  Pinned independent(wb);check(independent.open(),"independent B admission");
  echo(independent,b,a);
  independent.close();
  a.addRoute();best(a);
  check(wa.current()&&!wb.current(),"route restored A");
  const auto deniedAgain=nonce();
  check(!original.open()&&!original.sendChecked(deniedAgain)&&original.opens==1&&original.sent==1,
    "restored route revived retired A");
  quiet(a,b,deniedAgain);
  std::puts("WINDOWS_PINNED_ROUTE_PASS exact_echo=2 lost_closed=1 stale_no_socket=1 restored_no_reopen=1 denied_packets=0");
}
int wmain(){
  WSADATA data{};if(WSAStartup(MAKEWORD(2,2),&data)!=0)return 1;
  int rc=0;
  try{
    Api api(fs::absolute(L"wintun.dll"));
    for(int i=0;i<3;i++)cycle(api);
    SOCKADDR_INET dest=ipv4(remoteHost),source{};MIB_IPFORWARD_ROW2 route{};
    auto result=GetBestRoute2(nullptr,0,nullptr,&dest,0,&route,&source);
    check(result!=NO_ERROR||route.DestinationPrefix.PrefixLength!=32,"fixture /32 remained after cleanup");
    std::puts("WINDOWS_PINNED_ROUTE_CLEANUP_PASS");
  }catch(const std::exception& e){std::printf("FAIL fixture %s\n",e.what());rc=1;}
  WSACleanup();return rc;
}
