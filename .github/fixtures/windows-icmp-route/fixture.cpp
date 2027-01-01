// Isolated native Windows Server ICMP /32 over two temporary Wintun adapters.
// Real kernel echo, exact ring nonce and source. No default route, WFP, DNS, external endpoint or user network.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <rpc.h>
#include <icmpapi.h>
#include <bcrypt.h>
#include <array>
#include <future>
#include <chrono>
#include <cstdint>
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
#pragma comment(lib,"Rpcrt4.lib")
#pragma comment(lib,"Bcrypt.lib")
namespace fs=std::filesystem;
static constexpr UINT32 remoteHost=0xc612de64; // 198.18.222.100, isolated /32 only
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
    adapter=api.create(name.c_str(),L"VentoIcmpQA",nullptr);check(adapter!=nullptr,"WintunCreateAdapter",GetLastError());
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
static USHORT be16(const BYTE* p){return (USHORT(p[0])<<8)|p[1];}
static UINT32 be32(const BYTE* p){return (UINT32(p[0])<<24)|(UINT32(p[1])<<16)|(UINT32(p[2])<<8)|p[3];}
static void put16(BYTE* p,USHORT n){p[0]=BYTE(n>>8);p[1]=BYTE(n);}
static USHORT checksum(const BYTE* p,size_t n){
  UINT32 sum=0;size_t i=0;for(;i+1<n;i+=2)sum+=be16(p+i);
  if(i<n)sum+=UINT32(p[i])<<8;
  while(sum>>16)sum=(sum&0xffff)+(sum>>16);return USHORT(~sum);
}

using Nonce=std::array<BYTE,32>;
static bool routeOwned(const Tun& expected) {
  SOCKADDR_INET dest=ipv4(remoteHost),source{};
  MIB_IPFORWARD_ROW2 actual{};
  DWORD index=0,expectedIndex=0;
  if(GetBestInterface(dest.Ipv4.sin_addr.s_addr,&index)!=NO_ERROR||
     ConvertInterfaceLuidToIndex(&expected.luid,&expectedIndex)!=NO_ERROR||
     index==0||index!=expectedIndex)return false;
  if(GetBestRoute2(nullptr,0,nullptr,&dest,0,&actual,&source)!=NO_ERROR||
     actual.InterfaceLuid.Value!=expected.luid.Value||actual.InterfaceIndex!=index||
     actual.DestinationPrefix.PrefixLength!=32||
     actual.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr!=dest.Ipv4.sin_addr.s_addr||
     source.si_family!=AF_INET||source.Ipv4.sin_addr.s_addr!=expected.addr.Address.Ipv4.sin_addr.s_addr)return false;
  MIB_IF_ROW2 iface{};iface.InterfaceLuid=expected.luid;
  if(GetIfEntry2(&iface)!=NO_ERROR||iface.InterfaceIndex!=index||iface.OperStatus!=IfOperStatusUp)return false;
  auto addr=expected.addr;
  return GetUnicastIpAddressEntry(&addr)==NO_ERROR&&addr.DadState==IpDadStatePreferred&&!addr.SkipAsSource;
}
enum class ReplyMode{Exact,WrongNonce,None};
static unsigned drainIcmp(Tun& tun,const Tun& expected,const Nonce& nonce,ReplyMode mode){
  unsigned hits=0;
  for(;;){
    DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
    if(!raw){check(GetLastError()==ERROR_NO_MORE_ITEMS,"WintunReceivePacket",GetLastError());return hits;}
    std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
    if(size<20||(p[0]>>4)!=4||p[9]!=IPPROTO_ICMP||be32(p.data()+16)!=remoteHost)continue;
    size_t hl=(p[0]&15u)*4u;
    check(hl>=20&&hl+8+nonce.size()==size&&be16(p.data()+2)==size,"ICMP size");
    check(tun.luid.Value==expected.luid.Value,"unexpected interface");
    check(be32(p.data()+12)==ntohl(tun.addr.Address.Ipv4.sin_addr.s_addr),"wrong ICMP source");
    check(p[hl]==8&&p[hl+1]==0&&std::memcmp(p.data()+hl+8,nonce.data(),nonce.size())==0,"unexpected ICMP request/nonce");
    ++hits;++tun.seen;
    std::printf("ICMP_RING_REQUEST luid=%llu bytes=%lu mode=%d\n",tun.luid.Value,size,int(mode));
    if(mode==ReplyMode::None)continue;
    for(int i=0;i<4;i++)std::swap(p[12+i],p[16+i]);
    p[8]=64;p[10]=p[11]=0;put16(p.data()+10,checksum(p.data(),hl));
    p[hl]=0;p[hl+2]=p[hl+3]=0;
    if(mode==ReplyMode::WrongNonce)p[hl+8]^=0xff;
    put16(p.data()+hl+2,checksum(p.data()+hl,size-hl));
    BYTE* out=tun.api.alloc(tun.session,size);check(out!=nullptr,"WintunAllocateSendPacket",GetLastError());
    memcpy(out,p.data(),size);tun.api.send(tun.session,out);
    std::printf("ICMP_RING_REPLY luid=%llu mode=%d\n",tun.luid.Value,int(mode));
  }
}
struct IcmpHandle{HANDLE h=IcmpCreateFile();~IcmpHandle(){if(h!=INVALID_HANDLE_VALUE)IcmpCloseHandle(h);}};
static bool exactPayload(const std::array<BYTE,512>& bytes,uintptr_t data,const Nonce& nonce){
  auto base=reinterpret_cast<uintptr_t>(bytes.data());
  return data>=base&&data-base<=bytes.size()-nonce.size()&&std::memcmp(bytes.data()+(data-base),nonce.data(),nonce.size())==0;
}
struct EchoResult{DWORD count=0,error=0;bool exact=false;ULONGLONG ms=0;};
static EchoResult echo(const Tun& expected,const Nonce& request){
  check(routeOwned(expected),"expected /32 route before native dispatch");
  IcmpHandle handle;check(handle.h!=INVALID_HANDLE_VALUE,"IcmpCreateFile",GetLastError());
  check(routeOwned(expected),"expected /32 route immediately before dispatch");
  auto src=expected.addr.Address.Ipv4.sin_addr.s_addr;auto dst=ipv4(remoteHost).Ipv4.sin_addr.s_addr;
  auto nonce=request;alignas(8) std::array<BYTE,512> reply{};
  auto start=GetTickCount64();SetLastError(0);
  DWORD n=IcmpSendEcho2Ex(handle.h,nullptr,nullptr,nullptr,src,dst,nonce.data(),static_cast<WORD>(nonce.size()),
      nullptr,reply.data(),static_cast<DWORD>(reply.size()),1500);
  DWORD e=GetLastError();auto elapsed=GetTickCount64()-start;
  check(routeOwned(expected),"expected /32 route after native join");
  bool exact=false;
  if(n==1){
    ICMP_ECHO_REPLY h{};std::memcpy(&h,reply.data(),sizeof(h));
    exact=h.Address==dst&&h.Status==IP_SUCCESS&&h.DataSize==nonce.size()&&exactPayload(reply,reinterpret_cast<uintptr_t>(h.Data),nonce);
#ifdef _WIN64
    if(!exact){
      ICMP_ECHO_REPLY32 h32{};std::memcpy(&h32,reply.data(),sizeof(h32));
      exact=h32.Address==dst&&h32.Status==IP_SUCCESS&&h32.DataSize==nonce.size()&&exactPayload(reply,reinterpret_cast<uintptr_t>(h32.Data),nonce);
    }
#endif
  }
  return EchoResult{n,e,exact,elapsed};
}
static void phase(const char* label,Tun& a,Tun& b,Tun& expected,ReplyMode mode){
  check(routeOwned(expected),"phase route admission");
  auto& other=(&a==&expected)?b:a;check(!routeOwned(other),"wrong adapter admitted");
  Nonce nonce{};check(BCryptGenRandom(nullptr,nonce.data(),static_cast<ULONG>(nonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0,"random nonce");
  unsigned beforeA=a.seen,beforeB=b.seen;
  auto future=std::async(std::launch::async,[&]{return echo(expected,nonce);});
  auto deadline=GetTickCount64()+4000;
  while(future.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready&&GetTickCount64()<deadline){
    drainIcmp(a,expected,nonce,mode);drainIcmp(b,expected,nonce,mode);Sleep(2);
  }
  check(future.wait_for(std::chrono::milliseconds(0))==std::future_status::ready,"native ICMP timeout not bounded");
  auto result=future.get();
  drainIcmp(a,expected,nonce,mode);drainIcmp(b,expected,nonce,mode);
  check(a.seen-beforeA==(&a==&expected?1u:0u)&&b.seen-beforeB==(&b==&expected?1u:0u),"not exactly one request on expected interface");
  check(result.ms<4000,"native call exceeded bounded wait");
  if(mode==ReplyMode::Exact)check(result.count==1&&result.exact,"exact native echo missing",result.error);
  else check(!result.exact,"wrong nonce or lost packet accepted",result.error);
  std::printf("ICMP_ROUTE_PHASE_PASS phase=%s luid=%llu exact=%d count=%lu native_ms=%llu\n",label,expected.luid.Value,int(result.exact),result.count,result.ms);
}
static void routeRemoved(const Tun& tun){
  auto row=tun.route;DWORD e=GetIpForwardEntry2(&row);
  check(e==ERROR_NOT_FOUND,"fixture /32 was not removed",e);
}
int wmain(int argc,wchar_t**argv){
  WSADATA wsa{};if(WSAStartup(MAKEWORD(2,2),&wsa)!=0)return 2;
  try{
    check(argc==2,"absolute wintun dll required");
    Api api(fs::absolute(argv[1]));Tun a(api),b(api);
    a.init(L"VentoICMP-"+unique(),0xc612de65,1);
    b.init(L"VentoICMP-"+unique(),0xc612de66,1);
    a.addRoute();phase("adapter-a",a,b,a,ReplyMode::Exact);
    a.removeRoute();routeRemoved(a);b.addRoute();
    check(!routeOwned(a)&&routeOwned(b),"route transition admission");
    std::puts("ICMP_OLD_ROUTE_DENIED");
    phase("adapter-b",a,b,b,ReplyMode::Exact);
    phase("wrong-nonce",a,b,b,ReplyMode::WrongNonce);
    phase("no-reply",a,b,b,ReplyMode::None);
    b.removeRoute();routeRemoved(b);
    check(!routeOwned(a)&&!routeOwned(b),"unowned destination still admitted");
    check(a.seen==1&&b.seen==3,"exact aggregate packet count");
    std::puts("WINDOWS_ICMP_WINTUN_ROUTE_PASS exact_echo=2 wrong_nonce_rejected=1 no_reply_rejected=1 old_route_denied=1 no_route_denied=1 packet_count=4 tcp_fallback=0");
  }catch(const std::exception& e){std::printf("WINDOWS_ICMP_WINTUN_ROUTE_FAIL %s\n",e.what());WSACleanup();return 1;}
  WSACleanup();return 0;
}
