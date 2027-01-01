#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <iphlpapi.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#pragma comment(lib,"Ws2_32.lib")
#pragma comment(lib,"Dnsapi.lib")
#pragma comment(lib,"Iphlpapi.lib")

static void fail(const char* label, unsigned long code=0) {
    std::printf("FAIL %s code=%lu\n", label, code);
    std::fflush(stdout);
    ExitProcess(1); // no freeing a pending native callback's memory
}
static std::string readQuestion(const unsigned char* b, int n, int& end) {
    if(n < 17 || b[4]!=0 || b[5]!=1 || (b[2]&0x80)) return {};
    std::string name;
    int pos=12;
    while(pos<n && b[pos]) {
        unsigned int len=b[pos++];
        if(!len || len>63 || pos+static_cast<int>(len)>n) return {};
        name+=std::string(reinterpret_cast<const char*>(b+pos),len)+".";
        pos+=static_cast<int>(len);
    }
    if(pos+5>n || b[pos]!=0 || b[pos+1]!=0 || b[pos+2]!=1 || b[pos+3]!=0 || b[pos+4]!=1) return {};
    end=pos+5;
    std::transform(name.begin(),name.end(),name.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
    return name;
}
static std::vector<unsigned char> reply(const unsigned char* q,int end) {
    std::vector<unsigned char> r(q,q+end);
    r[2]=0x81; r[3]=0x80; r[4]=0; r[5]=1; r[6]=0; r[7]=1;
    r[8]=r[9]=r[10]=r[11]=0;
    const unsigned char a[]={0xc0,0x0c,0,1,0,1,0,0,0,0,0,4,192,0,2,77};
    r.insert(r.end(),a,a+sizeof(a)); return r;
}
struct Query {
    DNS_QUERY_REQUEST req{};
    DNS_QUERY_RESULT result{};
    DNS_QUERY_CANCEL cancel{};
    DNS_ADDR_ARRAY servers{};
    std::wstring name;
    HANDLE complete=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    std::atomic<int> callbacks{0};
    ~Query() { if(result.pQueryRecords) DnsRecordListFree(result.pQueryRecords,DnsFreeRecordList); if(complete) CloseHandle(complete); }
};
static VOID WINAPI completed(PVOID context, PDNS_QUERY_RESULT result) {
    auto* q=static_cast<Query*>(context);
    if(result!=&q->result) fail("callback result identity");
    ++q->callbacks;
    SetEvent(q->complete);
}
static DNS_STATUS begin(Query& q, const std::string& name, const sockaddr_in& addr, ULONG idx) {
    if(!q.complete) fail("event",GetLastError());
    q.name.assign(name.begin(),name.end());
    q.servers.MaxCount=1; q.servers.AddrCount=1; // Microsoft sample uses zero-initialized family and explicit sockaddr family.
    sockaddr_in dnsServer=addr; dnsServer.sin_port=0; // Standard DNS port, as in the documented sample.
    std::memcpy(q.servers.AddrArray[0].MaxSa,&dnsServer,sizeof(dnsServer));
    q.req.Version=DNS_QUERY_REQUEST_VERSION1;
    q.req.QueryName=q.name.c_str(); q.req.QueryType=DNS_TYPE_A;
    q.req.QueryOptions=DNS_QUERY_BYPASS_CACHE;
    q.req.pDnsServerList=&q.servers;
    q.req.InterfaceIndex=idx; // Explicit selected interface, test loopback only.
    q.req.pQueryCompletionCallback=completed;
    q.req.pQueryContext=&q;
    q.result.Version=DNS_QUERY_RESULTS_VERSION1;
    return DnsQueryEx(&q.req,&q.result,&q.cancel);
}
static void await(Query& q, DNS_STATUS rc) {
    if(rc==DNS_REQUEST_PENDING) {
        if(WaitForSingleObject(q.complete,10000)!=WAIT_OBJECT_0) {
            DnsCancelQuery(&q.cancel);
            if(WaitForSingleObject(q.complete,10000)!=WAIT_OBJECT_0) fail("callback did not retire");
            fail("query timeout");
        }
        if(q.callbacks!=1) fail("callback count");
    } else if(q.callbacks!=0) fail("synchronous callback count");
}
int main() {
    WSADATA ws{}; if(WSAStartup(MAKEWORD(2,2),&ws)) fail("WSAStartup");
    SOCKET s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP); if(s==INVALID_SOCKET) fail("socket",WSAGetLastError());
    sockaddr_in server{};server.sin_family=AF_INET;server.sin_port=htons(53);server.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    BOOL exclusive=TRUE;
    if(setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive))) fail("exclusive bind option",WSAGetLastError());
    if(bind(s,reinterpret_cast<sockaddr*>(&server),sizeof(server))) fail("isolated loopback DNS port unavailable",WSAGetLastError());
    int size=sizeof(server);
    if(getsockname(s,reinterpret_cast<sockaddr*>(&server),&size)) fail("getsockname",WSAGetLastError());
    DWORD idx=0; if(GetBestInterface(server.sin_addr.s_addr,&idx)!=NO_ERROR || idx==0) fail("loopback index");
    DWORD recvTimeout=100; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&recvTimeout),sizeof(recvTimeout));
    auto suffix=std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64())+".fixture.test.";
    const std::string exact="answer-"+suffix, held="held-"+suffix;
    std::atomic<bool> stop{false}, lateDispatchStarted{false};
    std::atomic<int> latePortUnreachable{0};
    std::atomic<int> exactCount{0}, heldCount{0}, unexpected{0};
    HANDLE heldSeen=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(!heldSeen) fail("held event");
    std::vector<unsigned char> late;
    sockaddr_in latePeer{};
    std::thread witness([&]{
        while(!stop) {
            unsigned char data[2048]{};
            sockaddr_in peer{};int peerlen=sizeof(peer);
            int n=recvfrom(s,reinterpret_cast<char*>(data),sizeof(data),0,reinterpret_cast<sockaddr*>(&peer),&peerlen);
            if(n==SOCKET_ERROR) {
                const int error=WSAGetLastError();
                if(error==WSAETIMEDOUT) continue;
                // A deliberately late UDP reply to a retired query can elicit
                // ICMP port unreachable (Winsock reports WSAECONNRESET on recvfrom).
                // Do not ignore any reset prior to verified retirement/late send.
                if(error==WSAECONNRESET && lateDispatchStarted && ++latePortUnreachable==1) {
                    std::printf("DNS_WITNESS late_udp_port_unreachable=1\n"); std::fflush(stdout);
                    continue;
                }
                if(stop) break;
                fail("recvfrom",error);
            }
            if(peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)) {++unexpected; continue;}
            int end=0; auto name=readQuestion(data,n,end);
            if(name==exact) {
                ++exactCount;
                std::printf("DNS_WITNESS exact id=%u source_port=%u\n",unsigned(data[0])*256+unsigned(data[1]),unsigned(ntohs(peer.sin_port))); std::fflush(stdout);
                auto r=reply(data,end);
                if(sendto(s,reinterpret_cast<const char*>(r.data()),static_cast<int>(r.size()),0,
                          reinterpret_cast<sockaddr*>(&peer),peerlen)!=static_cast<int>(r.size())) fail("answer send");
            } else if(name==held) {
                std::printf("DNS_WITNESS held id=%u source_port=%u\n",unsigned(data[0])*256+unsigned(data[1]),unsigned(ntohs(peer.sin_port))); std::fflush(stdout);
                if(++heldCount==1) {
                    late=reply(data,end);latePeer=peer;
                    SetEvent(heldSeen);
                }
            } else {++unexpected; std::printf("DNS_WITNESS unexpected type_or_name=%s\n",name.c_str()); std::fflush(stdout);}
        }
    });
    Query a;
    auto ar=begin(a,exact,server,idx);
    std::printf("DNS_BEGIN rc=%ld server_port=%u loopback_route_index=%lu requested_interface=%lu\n",ar,unsigned(ntohs(server.sin_port)),idx,idx); std::fflush(stdout);
    if(ar!=ERROR_SUCCESS && ar!=DNS_REQUEST_PENDING) fail("begin exact",ar);
    await(a,ar);
    int matched=0, otherA=0;
    for(PDNS_RECORD item=a.result.pQueryRecords;item;item=item->pNext) {
        if(item->wType==DNS_TYPE_A) {
            IN_ADDR wanted{}; InetPtonA(AF_INET,"192.0.2.77",&wanted);
            char ip[INET_ADDRSTRLEN]{}; IN_ADDR actual{}; actual.S_un.S_addr=item->Data.A.IpAddress; InetNtopA(AF_INET,&actual,ip,sizeof(ip));
            std::printf("DNS_RESULT_A %s\n",ip);
            if(item->Data.A.IpAddress==wanted.S_un.S_addr) ++matched; else ++otherA;
        }
    }
    std::printf("DNS_RESULT status=%ld exact=%d matched=%d other=%d callback=%d unexpected=%d\n",a.result.QueryStatus,exactCount.load(),matched,otherA,a.callbacks.load(),unexpected.load());
    std::fflush(stdout);
    if(a.result.QueryStatus!=ERROR_SUCCESS || exactCount!=1 || matched!=1 || otherA) fail("exact answer",a.result.QueryStatus);
    std::printf("WINDOWS_DNS_QUERY_EXACT_PASS queries=%d exact_a=%d callback=%d loopback_route_index=%lu requested_interface=%lu\n",
                exactCount.load(),matched,a.callbacks.load(),idx,idx);
    Query b;
    auto br=begin(b,held,server,idx);
    if(br!=DNS_REQUEST_PENDING) fail("held query not async",br);
    if(WaitForSingleObject(heldSeen,10000)!=WAIT_OBJECT_0) fail("held query not witnessed");
    if(WaitForSingleObject(b.complete,0)!=WAIT_TIMEOUT) fail("premature held result");
    auto started=GetTickCount64();
    auto cancelled=DnsCancelQuery(&b.cancel);
    if(cancelled!=ERROR_SUCCESS) fail("DnsCancelQuery",cancelled);
    await(b,br);
    if(b.result.QueryStatus==ERROR_SUCCESS || b.result.pQueryRecords || b.callbacks!=1) fail("cancel returned answer",b.result.QueryStatus);
    auto elapsed=GetTickCount64()-started;
    if(elapsed>3000) fail("cancel callback slow",static_cast<unsigned long>(elapsed));
    std::printf("DNS_RETIRE_CONFIRMED status=%lu callback=%d elapsed_ms=%llu\n", b.result.QueryStatus,b.callbacks.load(),static_cast<unsigned long long>(elapsed)); std::fflush(stdout);
    lateDispatchStarted=true;
    if(late.empty() || sendto(s,reinterpret_cast<const char*>(late.data()),static_cast<int>(late.size()),0,
                             reinterpret_cast<sockaddr*>(&latePeer),sizeof(latePeer))!=static_cast<int>(late.size())) fail("late reply dispatch");
    Sleep(200);
    stop=true; witness.join(); closesocket(s); CloseHandle(heldSeen); WSACleanup();
    if(b.callbacks!=1 || b.result.pQueryRecords || unexpected || heldCount!=1 || exactCount!=1) fail("late or extra observation");
    std::printf("WINDOWS_DNS_CANCEL_PASS held=%d callback=%d cancelled_status=%lu elapsed_ms=%llu late_answer_rejected=1 unexpected=%d late_port_unreachable=%d\n",
                heldCount.load(),b.callbacks.load(),b.result.QueryStatus,static_cast<unsigned long long>(elapsed),unexpected.load(),latePortUnreachable.load());
    std::printf("WINDOWS_DNS_SCOPED_FIXTURE_PASS exact=1 cancelled=1 late=1 observed_local_queries=2 settings_changed=0 explicit_server_only=1 interface_binding_proven=0 interface_index_requested=1\n");
    return 0;
}
