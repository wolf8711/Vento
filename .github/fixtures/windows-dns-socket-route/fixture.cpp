// Isolated Windows explicit UDP DNS on two actual temporary Wintun adapters.
// Synthetic /32 only; no system DNS or default-route changes.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <rpc.h>
#include <mstcpip.h>
#include <mswsock.h>
#include <atomic>
#include <cctype>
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
    adapter=api.create(name.c_str(),L"VentoDnsQA",nullptr);check(adapter!=nullptr,"WintunCreateAdapter",GetLastError());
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
static std::string readQuestion(const BYTE* b,size_t n,size_t& end){
    if(n<17 || b[4]!=0 || b[5]!=1 || (b[2]&0x80))return {};
    std::string name;size_t pos=12;
    while(pos<n && b[pos]){
        unsigned len=b[pos++];
        if(!len||len>63||pos+len>n)return {};
        name+=std::string(reinterpret_cast<const char*>(b+pos),len)+".";
        pos+=len;
    }
    if(pos+5>n||b[pos]!=0||b[pos+1]!=0||b[pos+2]!=1||b[pos+3]!=0||b[pos+4]!=1)return {};
    end=pos+5;
    std::transform(name.begin(),name.end(),name.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
    return name;
}
static std::vector<BYTE> answer(const std::vector<BYTE>& p,size_t ihl,size_t end){
    size_t dns=ihl+8;
    std::vector<BYTE> r(p.data(),p.data()+dns+end);
    auto* b=r.data()+dns;
    b[2]=0x81;b[3]=0x80;b[4]=0;b[5]=1;b[6]=0;b[7]=1;
    b[8]=b[9]=b[10]=b[11]=0;
    const BYTE data[]={0xc0,0x0c,0,1,0,1,0,0,0,0,0,4,192,0,2,77};
    r.insert(r.end(),data,data+sizeof(data));
    for(int i=0;i<4;i++)std::swap(r[12+i],r[16+i]);
    std::swap(r[ihl],r[ihl+2]);std::swap(r[ihl+1],r[ihl+3]);
    r[8]=64;put16(r.data()+2,static_cast<USHORT>(r.size()));
    r[10]=r[11]=0;put16(r.data()+10,checksum(r.data(),ihl));
    put16(r.data()+ihl+4,static_cast<USHORT>(r.size()-ihl));
    r[ihl+6]=r[ihl+7]=0; // IPv4 permits UDP checksum zero
    return r;
}
static void sendReply(Tun& tun,const std::vector<BYTE>& p){
    BYTE* out=tun.api.alloc(tun.session,static_cast<DWORD>(p.size()));check(out!=nullptr,"WintunAllocateSendPacket",GetLastError());
    memcpy(out,p.data(),p.size());tun.api.send(tun.session,out);
}
static void drainDns(Tun& tun,const Tun& expected,const std::string& name,bool held,std::vector<BYTE>& late,bool wrongId=false){
    for(;;){
        DWORD size=0;BYTE* raw=tun.api.receive(tun.session,&size);
        if(!raw){check(GetLastError()==ERROR_NO_MORE_ITEMS,"WintunReceivePacket",GetLastError());return;}
        std::vector<BYTE> p(raw,raw+size);tun.api.release(tun.session,raw);
        if(size<20||(p[0]>>4)!=4||be32(p.data()+16)!=remoteHost)continue;
        // A late reply to a retired query can cause an ICMP port-unreachable.
        // Count only an exact quoted UDP reply from the held exchange.
        if(held&&!late.empty()&&p[9]==IPPROTO_ICMP){
            size_t h=(p[0]&15u)*4u, quoted=h+8;
            check(tun.luid.Value==expected.luid.Value&&h>=20&&quoted+28<=size&&p[h]==3&&p[h+1]==3
                &&(p[quoted]>>4)==4&&p[quoted+9]==IPPROTO_UDP
                &&std::memcmp(p.data()+quoted+12,late.data()+12,8)==0
                &&std::memcmp(p.data()+quoted+20,late.data()+20,4)==0,"unexpected late ICMP");
            printf("DNS_ROUTE_LATE_PORT_UNREACHABLE luid=%llu\n",tun.luid.Value);continue;
        }
        check(tun.luid.Value==expected.luid.Value,"DNS wrong adapter");
        check(be32(p.data()+12)==ntohl(tun.addr.Address.Ipv4.sin_addr.s_addr),"DNS wrong source");
        check(p[9]==IPPROTO_UDP,"unexpected DNS TCP/fallback");
        size_t ihl=(p[0]&15u)*4u;
        check(ihl==20&&ihl+8+17<=size&&be16(p.data()+2)==size&&be16(p.data()+ihl+2)==53
            &&be16(p.data()+ihl+4)==size-ihl,"DNS wire shape");
        size_t end=0;
        auto actual=readQuestion(p.data()+ihl+8,size-ihl-8,end);
        check(actual==name,"DNS unexpected question");
        ++tun.seen;
        printf("DNS_ROUTE_RING_QUERY luid=%llu held=%d transaction=%u\n",tun.luid.Value,int(held),be16(p.data()+ihl+8));fflush(stdout);
        auto r=answer(p,ihl,end);
        if(held){check(late.empty(),"second held DNS query");late=std::move(r);}
        else {if(wrongId)r[28]^=0xff;sendReply(tun,r);}
    }
}
static std::vector<BYTE> makeQuery(const std::string& name){
    std::vector<BYTE> q(12);
    check(BCryptGenRandom(nullptr,q.data(),2,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0,"transaction entropy");
    q[2]=1;q[5]=1;
    size_t start=0;
    while(start<name.size()){
        size_t dot=name.find('.',start);check(dot!=std::string::npos&&dot>start&&dot-start<=63,"fixture query label");
        q.push_back(static_cast<BYTE>(dot-start));
        q.insert(q.end(),name.begin()+start,name.begin()+dot);start=dot+1;
    }
    const BYTE tail[]={0,0,1,0,1};q.insert(q.end(),tail,tail+sizeof(tail));return q;
}
static bool exactAnswer(const std::vector<BYTE>& q,const BYTE* r,size_t size){
    if(size!=q.size()+16||be16(q.data())!=be16(r)||r[2]!=0x81||r[3]!=0x80||
        be16(r+4)!=1||be16(r+6)!=1||be16(r+8)!=0||be16(r+10)!=0||
        memcmp(q.data()+12,r+12,q.size()-12)!=0)return false;
    const BYTE answerBytes[]={0xc0,0x0c,0,1,0,1,0,0,0,0,0,4,192,0,2,77};
    return memcmp(r+q.size(),answerBytes,sizeof(answerBytes))==0;
}
struct UdpSocket { SOCKET s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);~UdpSocket(){if(s!=INVALID_SOCKET)closesocket(s);} };
struct Event { HANDLE h=CreateEventW(nullptr,TRUE,FALSE,nullptr);~Event(){if(h)CloseHandle(h);} };
struct Result{bool exact=false,cancelled=false;unsigned rejected=0;};
static Result scopedQuery(const Tun& selected,const std::vector<BYTE>& q,HANDLE cancel,DWORD timeout){
    Result result;check(routeOwned(selected),"scoped DNS route admission");
    UdpSocket socket;check(socket.s!=INVALID_SOCKET,"DNS UDP socket",WSAGetLastError());
    ULONG index=0;ok(ConvertInterfaceLuidToIndex(&selected.luid,&index),"DNS interface index");
    auto indexNet=htonl(index);
    check(index&&setsockopt(socket.s,IPPROTO_IP,IP_UNICAST_IF,reinterpret_cast<const char*>(&indexNet),sizeof(indexNet))==0,"IP_UNICAST_IF",WSAGetLastError());
    ULONG actual=0;int optionSize=sizeof(actual);
    check(getsockopt(socket.s,IPPROTO_IP,IP_UNICAST_IF,reinterpret_cast<char*>(&actual),&optionSize)==0&&actual==index,"IP_UNICAST_IF readback",WSAGetLastError());
    auto source=selected.addr.Address.Ipv4;
    check(bind(socket.s,reinterpret_cast<const sockaddr*>(&source),sizeof(source))==0,"DNS source bind",WSAGetLastError());
    auto dest=ipv4(remoteHost).Ipv4;dest.sin_port=htons(53);
    check(connect(socket.s,reinterpret_cast<const sockaddr*>(&dest),sizeof(dest))==0,"DNS numeric connected peer",WSAGetLastError());
    BOOL on=TRUE;
    check(setsockopt(socket.s,IPPROTO_IP,IP_PKTINFO,reinterpret_cast<const char*>(&on),sizeof(on))==0,"IP_PKTINFO",WSAGetLastError());
    GUID guid=WSAID_WSARECVMSG;LPFN_WSARECVMSG recvMsg=nullptr;DWORD bytes=0;
    check(WSAIoctl(socket.s,SIO_GET_EXTENSION_FUNCTION_POINTER,&guid,sizeof(guid),&recvMsg,sizeof(recvMsg),&bytes,nullptr,nullptr)==0&&recvMsg,"WSARecvMsg",WSAGetLastError());
    u_long nonBlocking=1;check(ioctlsocket(socket.s,FIONBIO,&nonBlocking)==0,"socket nonblocking",WSAGetLastError());
    check(routeOwned(selected),"DNS route immediately before dispatch");
    if(WaitForSingleObject(cancel,0)==WAIT_OBJECT_0){result.cancelled=true;return result;}
    check(send(socket.s,reinterpret_cast<const char*>(q.data()),static_cast<int>(q.size()),0)==static_cast<int>(q.size()),"DNS send",WSAGetLastError());
    printf("DNS_SOCKET_SENT index=%lu source=%08x transaction=%u\n",index,ntohl(source.sin_addr.s_addr),be16(q.data()));fflush(stdout);
    auto deadline=GetTickCount64()+timeout;
    while(GetTickCount64()<deadline){
        if(WaitForSingleObject(cancel,0)==WAIT_OBJECT_0){result.cancelled=true;return result;}
        if(!routeOwned(selected))return result;
        alignas(8) char control[WSA_CMSG_SPACE(sizeof(IN_PKTINFO))]{};
        BYTE data[512]{};WSABUF buf{sizeof(data),reinterpret_cast<char*>(data)};
        WSAMSG msg{};msg.lpBuffers=&buf;msg.dwBufferCount=1;
        msg.Control.buf=control;msg.Control.len=sizeof(control);
        DWORD n=0;
        int ret=recvMsg(socket.s,&msg,&n,nullptr,nullptr);
        if(ret==SOCKET_ERROR){
            int error=WSAGetLastError();if(error!=WSAEWOULDBLOCK)check(false,"native DNS receive",error);
        }else{
            bool matchedIface=false;
            for(auto* c=WSA_CMSG_FIRSTHDR(&msg);c;c=WSA_CMSG_NXTHDR(&msg,c)){
                if(c->cmsg_level!=IPPROTO_IP||c->cmsg_type!=IP_PKTINFO||c->cmsg_len<WSA_CMSG_LEN(sizeof(IN_PKTINFO)))continue;
                IN_PKTINFO info{};memcpy(&info,WSA_CMSG_DATA(c),sizeof(info));
                matchedIface=info.ipi_ifindex==index&&info.ipi_addr.S_un.S_addr==source.sin_addr.S_un.S_addr;
            }
            if(WaitForSingleObject(cancel,0)==WAIT_OBJECT_0){result.cancelled=true;return result;}
            if(matchedIface&&!(msg.dwFlags&(MSG_TRUNC|MSG_CTRUNC))&&exactAnswer(q,data,n)&&routeOwned(selected)){
                result.exact=true;return result;
            }
            ++result.rejected;
        }
        if(WaitForSingleObject(cancel,10)==WAIT_OBJECT_0){result.cancelled=true;return result;}
    }
    return result;
}
static void phase(const char* label,Tun& a,Tun& b,Tun& selected,bool held,bool wrongId=false){
    check(routeOwned(selected),"phase /32 ownership");
    auto& other=(&a==&selected)?b:a;check(!routeOwned(other),"old interface admitted");
    std::string name=std::string(label)+"-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64())+".fixture.test.";
    auto q=makeQuery(name);Event cancel;check(cancel.h!=nullptr,"cancel event");
    unsigned preA=a.seen,preB=b.seen;std::vector<BYTE> late;
    auto fut=std::async(std::launch::async,[&]{return scopedQuery(selected,q,cancel.h,1500);});
    auto deadline=GetTickCount64()+4000;
    try{
        while(fut.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready&&GetTickCount64()<deadline){
            drainDns(a,selected,name,held,late,wrongId);drainDns(b,selected,name,held,late,wrongId);
            if(held&&!late.empty())break;Sleep(2);
        }
        if(held){check(!late.empty()&&fut.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready,"held exact packet");SetEvent(cancel.h);}
        check(fut.wait_for(std::chrono::milliseconds(3000))==std::future_status::ready,"worker join");
        auto result=fut.get(); // UDP descriptor has closed before the future completed.
        if(held){check(result.cancelled&&!result.exact,"cancel published answer");sendReply(selected,late);Sleep(200);}
        else if(wrongId)check(!result.exact&&!result.cancelled&&result.rejected==1,"wrong DNS ID accepted or not observed");
        else check(result.exact&&!result.cancelled&&result.rejected==0,"exact DNS answer not received");
        drainDns(a,selected,name,held,late,wrongId);drainDns(b,selected,name,held,late,wrongId);
        check(a.seen-preA==(&a==&selected?1u:0u)&&b.seen-preB==(&b==&selected?1u:0u),"exact one selected adapter packet");
        check(routeOwned(selected),"route owned after completion");
        printf("DNS_SOCKET_PHASE_PASS phase=%s exact=%d cancelled=%d rejected=%u joined=1 luid=%llu\n",label,int(result.exact),int(result.cancelled),result.rejected,selected.luid.Value);
    }catch(...){SetEvent(cancel.h);if(fut.valid())fut.wait();throw;}
}
static void routeRemoved(const Tun& tun){
  auto row=tun.route;DWORD e=GetIpForwardEntry2(&row);
  check(e==ERROR_NOT_FOUND,"fixture /32 was not removed",e);
}
int wmain(int argc,wchar_t**argv){
  WSADATA wsa{};if(WSAStartup(MAKEWORD(2,2),&wsa)!=0)return 2;
  try {
    check(argc==2,"absolute wintun dll required");
    Api api(fs::absolute(argv[1]));Tun a(api),b(api);
    a.init(L"VentoDNS-"+unique(),0xc612de65,1);
    b.init(L"VentoDNS-"+unique(),0xc612de66,1);
    a.addRoute();phase("adapter-a",a,b,a,false);phase("held-a",a,b,a,true);
    a.removeRoute();routeRemoved(a);b.addRoute();
    check(!routeOwned(a)&&routeOwned(b),"route transition admission");
    phase("adapter-b",a,b,b,false);
    phase("wrong-id",a,b,b,false,true);
    b.removeRoute();routeRemoved(b);
    check(!routeOwned(a)&&!routeOwned(b),"unowned destination still admitted");
    check(a.seen==2&&b.seen==2,"aggregate DNS packets");
    puts("WINDOWS_DNS_SOCKET_ROUTE_PASS exact=2 cancelled=1 late=1 wrong_id=1 wrong_adapter=0 old_route_denied=1 no_route_denied=1 packet_count=4 settings_changed=0 fallback=0");
  } catch(const std::exception& e){printf("WINDOWS_DNS_SOCKET_ROUTE_FAIL %s\n",e.what());WSACleanup();return 1;}
  WSACleanup();return 0;
}
