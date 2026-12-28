#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fwpmu.h>
#include <string>
#include <vector>
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <cwchar>
#pragma comment(lib,"fwpuclnt.lib")
namespace fs=std::filesystem;
static void check(bool b,const char* label){if(!b)throw std::runtime_error(label);std::cout<<"PASS "<<label<<"\n";}
struct Handle{
    HANDLE v=INVALID_HANDLE_VALUE;
    explicit Handle(const fs::path& p,DWORD access=FILE_READ_ATTRIBUTES):v(CreateFileW(p.c_str(),access,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,nullptr)){}
    ~Handle(){if(v!=INVALID_HANDLE_VALUE)CloseHandle(v);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
};
static BY_HANDLE_FILE_INFORMATION info(HANDLE h){
    BY_HANDLE_FILE_INFORMATION v{};
    if(h==INVALID_HANDLE_VALUE||GetFileType(h)!=FILE_TYPE_DISK||!GetFileInformationByHandle(h,&v))throw std::runtime_error("file identity");
    return v;
}
static bool same(const BY_HANDLE_FILE_INFORMATION& a,const BY_HANDLE_FILE_INFORMATION& b){
    return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow;
}
static std::wstring finalPath(HANDLE h){
    std::wstring buf(32768,L'\0');DWORD n=GetFinalPathNameByHandleW(h,buf.data(),(DWORD)buf.size(),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n||n>=buf.size())throw std::runtime_error("final path");
    buf.resize(n);return buf;
}
static std::vector<UINT8> appId(const fs::path& p){
    FWP_BYTE_BLOB* v=nullptr;DWORD status=FwpmGetAppIdFromFileName0(p.c_str(),&v);
    if(status||!v||!v->data||v->size<4||v->size>65536){if(v)FwpmFreeMemory0((void**)&v);throw std::runtime_error("native AppID");}
    std::vector<UINT8> result(v->data,v->data+v->size);FwpmFreeMemory0((void**)&v);return result;
}
int wmain(int argc,wchar_t**argv){
    if(argc!=2)return 2;
    try{
        const fs::path root=fs::absolute(argv[1])/L"app-scope";
        fs::create_directories(root/L"a");fs::create_directories(root/L"b");
        wchar_t self[32768]{};DWORD len=GetModuleFileNameW(nullptr,self,32768);
        if(!len||len>=32768)throw std::runtime_error("self path");
        const auto a=root/L"a"/L"client.exe",b=root/L"b"/L"client.exe",worker=root/L"worker.exe",alias=root/L"worker-alias.exe",old=root/L"a"/L"client.old";
        fs::copy_file(self,a);fs::copy_file(self,b);fs::copy_file(self,worker);
        BY_HANDLE_FILE_INFORMATION prior{};
        {
            Handle ha(a),hb(b),hw(worker);
            prior=info(ha.v);auto bi=info(hb.v),wi=info(hw.v);
            check((prior.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))==0,"regular local disk handle");
            check(!same(prior,bi),"same basename different file identities");
            check(_wcsicmp(finalPath(ha.v).c_str(),(L"\\\\?\\"+a.wstring()).c_str())==0,"normalized DOS final path");
            check(appId(a)!=appId(b),"same basename different WFP app IDs");
            check(appId(a)==appId(a),"exact WFP app ID repeatable");
            check(appId(a)!=appId(worker)&&!same(prior,wi),"selected and worker identities distinct");
            // Hardlinks cannot be created while the read-only sharing handle
            // denies writes/delete on some systems; test after handle closure.
        }
        check(CreateHardLinkW(alias.c_str(),worker.c_str(),nullptr)!=FALSE,"create isolated worker alias");
        {
            Handle hw(worker),hl(alias);
            check(same(info(hw.v),info(hl.v)),"hardlink alias same file identity");
            check(appId(worker)!=appId(alias),"hardlink path-specific WFP app ID");
        }
        {
            // Pin only our temporary executable copies. No WFP rules or
            // network operations. Attribute-only handles may not participate
            // in Windows share-access checks, so test actual GENERIC_READ.
            Handle ha(a,GENERIC_READ),hw(worker,GENERIC_READ);
            Handle hl(alias);
            check(same(prior,info(ha.v))&&same(info(hw.v),info(hl.v)),"read lease pins selected and worker file");
            const auto selectedId=appId(a);
            check(selectedId!=appId(worker),"AppID readable while scope held");
            const auto blockedOpen=[](const fs::path& p,DWORD access){
                HANDLE h=CreateFileW(p.c_str(),access,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                    nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
                DWORD err=GetLastError();
                if(h!=INVALID_HANDLE_VALUE){CloseHandle(h);return false;}
                return err==ERROR_SHARING_VIOLATION;
            };
            check(blockedOpen(a,GENERIC_WRITE),"selected write-open denied by lease");
            check(blockedOpen(worker,DELETE),"worker delete-open denied by lease");
            check(blockedOpen(alias,GENERIC_WRITE),"worker hardlink write-open denied by lease");
            check(!MoveFileExW(a.c_str(),old.c_str(),0)&&GetLastError()==ERROR_SHARING_VIOLATION,"selected rename denied by lease");
            check(same(prior,info(ha.v))&&appId(a)==selectedId,"held identity remains accessible");
        }
        check(MoveFileExW(a.c_str(),old.c_str(),0)!=FALSE,"rename succeeds after lease release");
        fs::copy_file(self,a);
        {
            Handle ha(a),ho(old);
            check(!same(prior,info(ha.v))&&same(prior,info(ho.v)),"replacement detected by file identity");
            check(appId(a)!=appId(old),"renamed executable has different WFP app ID");
        }
        fs::remove_all(root);
        check(!fs::exists(root),"isolated files removed");
        std::cout<<"ALL_ISOLATED_APP_ID_CHECKS_PASS\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<" lastError="<<GetLastError()<<"\n";return 1;}
}
