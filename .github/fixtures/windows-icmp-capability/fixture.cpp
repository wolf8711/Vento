#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

static void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
struct IcmpHandle {
    HANDLE value=IcmpCreateFile();
    ~IcmpHandle() { if (value != INVALID_HANDLE_VALUE) IcmpCloseHandle(value); }
};
static SOCKADDR_INET ipv4(const char* ip) {
    SOCKADDR_INET a{};
    a.Ipv4.sin_family = AF_INET;
    require(InetPtonA(AF_INET, ip, &a.Ipv4.sin_addr)==1,"address parse");
    return a;
}
static bool exactPayload(const std::array<unsigned char, 512>& buffer, uintptr_t data,
                         const std::array<unsigned char, 32>& nonce) {
    auto begin = reinterpret_cast<uintptr_t>(buffer.data());
    if (data < begin || data-begin > buffer.size()-nonce.size()) return false;
    return std::memcmp(buffer.data() + (data-begin),nonce.data(),nonce.size())==0;
}
static void echo(const SOCKADDR_INET& source,const SOCKADDR_INET& dest) {
    // All operations are limited to the local IPv4 loopback; no physical routes,
    // adapters, WFP or user credentials are changed.
    require(ntohl(source.Ipv4.sin_addr.s_addr)==INADDR_LOOPBACK,"source not loopback");
    require(ntohl(dest.Ipv4.sin_addr.s_addr)==INADDR_LOOPBACK,"dest not loopback");
    DWORD iface=0;
    require(GetBestInterface(dest.Ipv4.sin_addr.s_addr,&iface)==NO_ERROR && iface!=0,"interface lookup");
    MIB_IF_ROW2 row{};
    row.InterfaceIndex=iface;
    require(GetIfEntry2(&row)==NO_ERROR && row.Type==IF_TYPE_SOFTWARE_LOOPBACK,"interface not loopback");
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET best{};
    auto rc=GetBestRoute2(nullptr,iface,&source,&dest,0,&route,&best);
    require(rc==NO_ERROR,"route lookup");
    require(best.si_family==AF_INET && best.Ipv4.sin_addr.s_addr==source.Ipv4.sin_addr.s_addr,"source not exact");
    require(route.InterfaceIndex==iface,"route interface mismatch");
    IcmpHandle handle;
    require(handle.value!=INVALID_HANDLE_VALUE,"IcmpCreateFile");
    std::array<unsigned char,32> nonce{};
    require(BCryptGenRandom(nullptr,nonce.data(),static_cast<ULONG>(nonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0,"random nonce");
    alignas(8) std::array<unsigned char,512> reply{};
    SetLastError(0);
    DWORD replies=IcmpSendEcho2Ex(handle.value,nullptr,nullptr,nullptr,
        source.Ipv4.sin_addr.s_addr,dest.Ipv4.sin_addr.s_addr,nonce.data(),
        static_cast<WORD>(nonce.size()),nullptr,reply.data(),static_cast<DWORD>(reply.size()),1000);
    std::cout << "ICMP_REPLIES count=" << replies << " last_error=" << GetLastError() << " interface=" << route.InterfaceIndex << "\n";
    require(replies==1,"echo reply count");
    // Parse the documented response header; require exact target, status,
    // size and payload in the returned buffer. No pointer outside it read.
    ICMP_ECHO_REPLY h{};
    std::memcpy(&h,reply.data(),sizeof(h));
    uintptr_t data=reinterpret_cast<uintptr_t>(h.Data);
    bool ok=h.Address==dest.Ipv4.sin_addr.s_addr && h.Status==IP_SUCCESS &&
        h.DataSize==nonce.size() && exactPayload(reply,data,nonce);
    if (!ok) {
        // The 64-bit API also documents ICMP_ECHO_REPLY32; only accept its data
        // field when it identifies a byte range entirely inside the reply.
#ifdef _WIN64
        ICMP_ECHO_REPLY32 h32{};
        std::memcpy(&h32,reply.data(),sizeof(h32));
        data=reinterpret_cast<uintptr_t>(h32.Data);
        ok=h32.Address==dest.Ipv4.sin_addr.s_addr && h32.Status==IP_SUCCESS &&
           h32.DataSize==nonce.size() && exactPayload(reply,data,nonce);
#endif
    }
    require(ok,"echo reply metadata/nonce did not match");
    auto changed=nonce;
    changed[0]^=0xff;
    require(!exactPayload(reply,data,changed),"altered nonce accepted");
    require(!exactPayload(reply,0,nonce),"invalid pointer accepted");
    std::cout << "ICMP_EXACT_IPV4_PASS bytes=" << nonce.size() << " source=127.0.0.1 dest=127.0.0.1\n";
}
int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2,2),&wsa)!=0) return 2;
    try {
        auto src=ipv4("127.0.0.1"), dst=ipv4("127.0.0.1");
        echo(src,dst);
        echo(src,dst);
        std::cout << "WINDOWS_ICMP_CAPABILITY_PASS ipv4_echo=2 exact_nonce=2 source_route=2 tcp_fallback=0 loopback_only=1\n";
    } catch (const std::exception& e) {
        std::cerr << "WINDOWS_ICMP_CAPABILITY_FAIL " << e.what() << "\n";
        WSACleanup();
        return 1;
    }
    WSACleanup();
    return 0;
}
