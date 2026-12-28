#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <aclapi.h>
#include <objbase.h>
#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>
#include <cstring>

struct Handle {
    HANDLE value{};
    explicit Handle(HANDLE h=nullptr):value(h){}
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE) CloseHandle(value);}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    bool ok() const { return value && value!=INVALID_HANDLE_VALUE; }
};
void require(bool b,const char* label){
    if(!b){std::cerr<<"FAIL "<<label<<" win32="<<GetLastError()<<"\n";throw std::runtime_error(label);}
}
void pass(const char* label){std::cout<<"PASS "<<label<<std::endl;}
using Bytes=std::vector<BYTE>;
Bytes bytes(const char* s){return Bytes(s,s+std::strlen(s));}
DATA_BLOB blob(Bytes& b){return {static_cast<DWORD>(b.size()),b.data()};}
Bytes seal(Bytes source, Bytes entropy){
    DATA_BLOB input=blob(source),extra=blob(entropy),out{};
    require(CryptProtectData(&input,L"isolated test",&extra,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out),"DPAPI seal");
    Bytes result(out.pbData,out.pbData+out.cbData);LocalFree(out.pbData);return result;
}
bool openBlob(Bytes source,Bytes entropy,Bytes expected){
    DATA_BLOB input=blob(source),extra=blob(entropy),out{};
    if(!CryptUnprotectData(&input,nullptr,&extra,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out))return false;
    bool match=out.cbData==expected.size() && std::equal(expected.begin(),expected.end(),out.pbData);
    SecureZeroMemory(out.pbData,out.cbData);LocalFree(out.pbData);return match;
}
Bytes readFile(const std::wstring& name){
    Handle h(CreateFileW(name.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    require(h.ok(),"read fixture file");
    BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(h.value,&info),"file info");
    require((info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))==0,"ordinary file");
    LARGE_INTEGER size{};require(GetFileSizeEx(h.value,&size)&&size.QuadPart>0&&size.QuadPart<=65536,"bounded file");
    Bytes data(static_cast<size_t>(size.QuadPart));DWORD n{};
    require(ReadFile(h.value,data.data(),static_cast<DWORD>(data.size()),&n,nullptr)&&n==data.size(),"exact read");
    return data;
}
void writeNew(const std::wstring& name,const Bytes& data){
    Handle h(CreateFileW(name.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
    require(h.ok(),"exclusive fixture temp file");DWORD n{};
    require(WriteFile(h.value,data.data(),static_cast<DWORD>(data.size()),&n,nullptr)&&n==data.size(),"exact write");
    require(FlushFileBuffers(h.value),"flush fixture file");
}
std::wstring tokenUser(){
    HANDLE raw{};require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw),"token");
    Handle token(raw);DWORD n{};
    GetTokenInformation(token.value,TokenUser,nullptr,0,&n);require(n>0,"token size");
    Bytes data(n);require(GetTokenInformation(token.value,TokenUser,data.data(),n,&n),"token user");
    LPWSTR sidstr{};require(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sidstr),"SID string");
    std::wstring s(sidstr);LocalFree(sidstr);return s;
}
std::wstring sddl(PSECURITY_DESCRIPTOR sd, SECURITY_INFORMATION mask){
    LPWSTR str{};require(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,mask,&str,nullptr),"canonical SDDL");
    std::wstring r(str);LocalFree(str);return r;
}
int wmain(int argc,wchar_t**argv){
    try{
        const Bytes secret=bytes("synthetic-fixture-pending-state-only");
        const Bytes next=bytes("synthetic-fixture-settled-state-only");
        const Bytes entropy=bytes("fixture-context-A-v1");
        if(argc==5 && std::wstring(argv[1])==L"--child"){
            require(openBlob(readFile(argv[4]),entropy,next),"child DPAPI");
            Handle mutex(OpenMutexW(SYNCHRONIZE|MUTEX_MODIFY_STATE,FALSE,argv[2]));
            Handle event(OpenEventW(EVENT_MODIFY_STATE,FALSE,argv[3]));
            require(mutex.ok()&&event.ok(),"child handles");
            require(WaitForSingleObject(mutex.value,5000)==WAIT_OBJECT_0,"child lock");
            require(SetEvent(event.value),"child ready");
            Sleep(60000); // parent terminates this isolated fixture process
            ReleaseMutex(mutex.value);
            return 9;
        }
        require(argc==2,"fixture output directory");
        GUID g{};require(SUCCEEDED(CoCreateGuid(&g)),"random names");
        wchar_t guid[40]{};require(StringFromGUID2(g,guid,40)>0,"guid");
        std::wstring suffix=guid;
        std::wstring dir=std::wstring(argv[1])+L"\\fixture-"+suffix;
        require(CreateDirectoryW(dir.c_str(),nullptr),"isolated directory");
        std::wstring file=dir+L"\\state.bin", temp=dir+L"\\state-new.bin";
        struct Cleanup {std::wstring dir,file,temp;~Cleanup(){DeleteFileW(temp.c_str());DeleteFileW(file.c_str());RemoveDirectoryW(dir.c_str());}} cleanup{dir,file,temp};
        auto encrypted=seal(secret,entropy), replacement=seal(next,entropy);
        require(std::search(encrypted.begin(),encrypted.end(),secret.begin(),secret.end())==encrypted.end(),"plaintext absent");pass("DPAPI encrypted");
        require(openBlob(encrypted,entropy,secret),"round trip");pass("DPAPI same entropy");
        require(!openBlob(encrypted,bytes("fixture-context-B-v1"),secret),"wrong entropy rejected");pass("DPAPI wrong entropy");
        Bytes changed=encrypted;changed[changed.size()/2]^=1;
        require(!openBlob(changed,entropy,secret),"tamper exact plaintext rejected");pass("DPAPI tamper");
        writeNew(file,encrypted);
        writeNew(temp,replacement);
        {
            Handle pinned(CreateFileW(file.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));
            require(pinned.ok(),"read handle");
            require(!MoveFileExW(temp.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH),"blocked replacement");
            require(openBlob(readFile(file),entropy,secret),"old data retained");
            pass("failed replacement preserves old journal");
        }
        require(MoveFileExW(temp.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH),"write-through replace");
        require(openBlob(readFile(file),entropy,next),"exact replacement");pass("replacement and read-back");
        std::wstring mutexName=L"Global\\IsolatedJournalFixture-"+suffix,eventName=L"Local\\IsolatedJournalReady-"+suffix;
        std::wstring rule=L"D:P(A;;0x1f0001;;;SY)(A;;0x1f0001;;;BA)(A;;0x1f0001;;;"+tokenUser()+L")";
        PSECURITY_DESCRIPTOR expected{};
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(rule.c_str(),SDDL_REVISION_1,&expected,nullptr),"mutex descriptor");
        SECURITY_ATTRIBUTES attr{sizeof(attr),expected,FALSE};
        SetLastError(ERROR_SUCCESS);
        Handle mutex(CreateMutexExW(&attr,mutexName.c_str(),0,READ_CONTROL|SYNCHRONIZE|MUTEX_MODIFY_STATE));
        require(mutex.ok()&&GetLastError()!=ERROR_ALREADY_EXISTS,"fresh exact mutex");
        PSECURITY_DESCRIPTOR actual{};PACL dacl{};
        require(GetSecurityInfo(mutex.value,SE_KERNEL_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&dacl,nullptr,&actual)==ERROR_SUCCESS,"mutex DACL readback");
        require(sddl(expected,DACL_SECURITY_INFORMATION)==sddl(actual,DACL_SECURITY_INFORMATION),"exact DACL");
        LocalFree(expected);LocalFree(actual);pass("protected mutex ACL readback");
        SetLastError(ERROR_SUCCESS);
        Handle event(CreateEventW(nullptr,TRUE,FALSE,eventName.c_str()));
        require(event.ok()&&GetLastError()!=ERROR_ALREADY_EXISTS,"fresh event");
        wchar_t exe[MAX_PATH]{};require(GetModuleFileNameW(nullptr,exe,MAX_PATH)>0,"self path");
        std::wstring command=L"\""+std::wstring(exe)+L"\" --child \""+mutexName+L"\" \""+eventName+L"\" \""+file+L"\"";
        STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
        require(CreateProcessW(exe,command.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&si,&pi),"spawn isolated child");
        Handle child(pi.hProcess),thread(pi.hThread);
        struct EndChild{HANDLE h;~EndChild(){if(WaitForSingleObject(h,0)==WAIT_TIMEOUT){TerminateProcess(h,13);WaitForSingleObject(h,5000);}}} endChild{child.value};
        HANDLE waits[]={event.value,child.value};
        require(WaitForMultipleObjects(2,waits,FALSE,10000)==WAIT_OBJECT_0,"child decrypted and acquired");
        pass("independent process DPAPI");
        require(WaitForSingleObject(mutex.value,200)==WAIT_TIMEOUT,"exclusive lock");pass("cross-process exclusion");
        require(TerminateProcess(child.value,13)&&WaitForSingleObject(child.value,5000)==WAIT_OBJECT_0,"isolated owner crash");
        require(WaitForSingleObject(mutex.value,5000)==WAIT_ABANDONED,"abandoned mutex reported");pass("kernel reports abandoned lock");
        // This is a read-back fixture only: no firewall action is permitted.
        require(openBlob(readFile(file),entropy,next),"journal reconciliation after crash");
        require(ReleaseMutex(mutex.value),"release after reconciliation");
        require(WaitForSingleObject(mutex.value,1000)==WAIT_OBJECT_0,"fresh acquisition");
        require(ReleaseMutex(mutex.value),"final release");
        pass("reconcile and reacquire");std::cout<<"ALL_ISOLATED_JOURNAL_LEASE_CHECKS_PASS"<<std::endl;return 0;
    } catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}
}
