// ==========================================
// License & Crack-Trace Checker - C++ Edition
// Ban hoan chinh: Admin check, doc key, quet KMS/WMI/Ticket/Port,
// don dep an toan (co backup). KHONG co co che tu bao ve/anti-kill.
// ==========================================
// QUAN TRONG cho MinGW: phai include winsock2.h TRUOC windows.h, va dinh nghia
// WIN32_LEAN_AND_MEAN de windows.h khong tu dong include winsock.h (cu) truoc,
// gay xung dot voi winsock2.h/iphlpapi.h phia sau. Neu khong lam theo thu tu
// nay, mot so ban MinGW (MSYS2, TDM-GCC, WinLibs) se bao loi redefinition.
// QUAN TRONG: dinh nghia UNICODE/_UNICODE truoc windows.h de cac macro nhu
// IDI_SHIELD, SE_SHUTDOWN_NAME... tro dung ve phien ban wide-char (LPCWSTR),
// khop voi cac ham ...W (LoadIconW, LookupPrivilegeValueW...) dang goi trong
// code. Neu thieu dong nay, macro se mac dinh ve ban ANSI (char) gay loi
// "cannot convert const char* to LPCWSTR" khi bien dich.
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <wbemidl.h>
#include <shlwapi.h>
#include <iphlpapi.h>
#include <softpub.h>
#include <wintrust.h>
#include <winevt.h>
#include <taskschd.h>
#include <fstream>
#include <sstream>
#include <netfw.h>
#include <psapi.h>
#include <bcrypt.h>
#include <lm.h>
#include <commctrl.h>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "comctl32.lib")

// mingw-w64 khong dinh nghia san du lieu GUID cho netfw (thieu trong libuuid.a
// nhu ben MSVC). guiddef.h da duoc include qua windows.h truoc do nen dat lai
// INITGUID khong con tac dung (bi include-guard chan). Giai phap chac chan:
// tu khai bao GUID cuc bo bang dung gia tri hex lay tu netfw.h, khong phu
// thuoc vao macro DEFINE_GUID/INITGUID cua thu vien nua.
static const GUID MY_CLSID_NetFwPolicy2 = { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a, 0xf6,0xf9,0x21,0x66,0xd7,0xdd } };
static const GUID MY_IID_INetFwPolicy2  = { 0x98325047, 0xc671, 0x4174, { 0x8d,0x81, 0xde,0xfc,0xd3,0xf0,0x31,0x86 } };
static const GUID MY_IID_INetFwRule     = { 0xaf230d27, 0xbaba, 0x4e42, { 0xac,0xed, 0xf5,0x24,0xf2,0x2c,0xfc,0xe2 } };

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "ws2_32.lib")

// Đã xóa hoàn toàn ComPtr ở đây
// ==========================================
// RAII: dam bao HANDLE/COM interface luon duoc giai phong dung luc, ke ca
// khi ham thoat som qua return/break (tranh ro ri handle/bo nho da xay ra
// o mot so nhanh loi truoc day).
// ==========================================
struct ScopedHandle {
    HANDLE h;
    ScopedHandle(HANDLE handle = nullptr) : h(handle) {}
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ~ScopedHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    operator HANDLE() const { return h; }
    ScopedHandle& operator=(HANDLE handle) {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = handle;
        return *this;
    }
};

// RAII cho COM interface. LUU Y KHI DUNG TRONG VONG LAP: phai khai bao bien
// AutoRelease<T> BEN TRONG than vong lap (khong khai bao 1 lan ben ngoai roi
// tai su dung qua nhieu vong), vi operator&() chi tra ve dia chi con tro de
// COM API ghi gia tri moi vao - no KHONG tu Release() con tro cu truoc do.
// Khai bao ben trong vong lap dam bao destructor chay (va Release dung) sau
// MOI vong lap, khong chi lan cuoi cung khi ham thoat.
template<typename T>
struct AutoRelease {
    T* ptr;
    AutoRelease(T* p = nullptr) : ptr(p) {}
    AutoRelease(const AutoRelease&) = delete;
    AutoRelease& operator=(const AutoRelease&) = delete;
    ~AutoRelease() { if (ptr) ptr->Release(); }
    T** operator&() { return &ptr; }
    T* operator->() { return ptr; }
    operator T*() const { return ptr; }
};

// ==========================================
// CACHE PID cua cac tien trinh can theo doi (sppsvc/osppsvc/winword). Cac ham
// quet bo nho (RWX/hash/orphan/hook/pattern) truoc day moi ham tu goi lai
// EnumProcesses+OpenProcess rieng - rat ton CPU khi goi lien tiep 6 lan cho
// cung 1 danh sach tien trinh khong doi trong suot 1 lan quet. Refresh() chi
// can goi 1 lan dau moi lan RunFullScan().
// ==========================================
struct TargetProcessCache {
    std::vector<DWORD> sppsvc_pids, osppsvc_pids, winword_pids;

    void Refresh() {
        sppsvc_pids.clear(); osppsvc_pids.clear(); winword_pids.clear();
        DWORD pids[2048], bytesReturned = 0;
        if (!EnumProcesses(pids, sizeof(pids), &bytesReturned)) return;

        DWORD count = bytesReturned / sizeof(DWORD);
        for (DWORD i = 0; i < count; i++) {
            if (pids[i] == 0) continue;
            ScopedHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]));
            if (!hProc) continue;

            wchar_t exeName[MAX_PATH] = L"";
            if (GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH) > 0) {
                if (_wcsicmp(exeName, L"sppsvc.exe") == 0) sppsvc_pids.push_back(pids[i]);
                else if (_wcsicmp(exeName, L"osppsvc.exe") == 0) osppsvc_pids.push_back(pids[i]);
                else if (_wcsicmp(exeName, L"winword.exe") == 0) winword_pids.push_back(pids[i]);
            }
        }
    }

    std::vector<DWORD> GetAllMonitoredPids() const {
        std::vector<DWORD> all = sppsvc_pids;
        all.insert(all.end(), osppsvc_pids.begin(), osppsvc_pids.end());
        all.insert(all.end(), winword_pids.begin(), winword_pids.end());
        return all;
    }
};
static TargetProcessCache g_ProcessCache;

// ==========================================================================
// AN TOAN KHI QUET RAM - bo loc truoc khi doc bo nho tien trinh khac:
//   Tang 1: Loai tru tien trinh loi/nhay cam cua he thong truoc khi quet
//   Tang 2: Kiem tra co bao ve trang bo nho (PAGE_GUARD/PAGE_NOACCESS) truoc
//           khi doc, tranh Access Violation lam crash chinh tool
//   Tang 3: MSVC dung SEH (__try/__except) tom gon loi phan cung con sot lai;
//           MinGW dua vao Tang 1+2 (kiem tra nghiem ngat truoc khi doc)
// Luu y: day la thao tac CHI DOC (PROCESS_VM_READ), khong the ghi/sua/lam
// hong tien trinh muc tieu du doc nham vao dau - muc dich cua lop nay la
// tranh CHINH TOOL bi crash, khong lien quan gi den viec "an toan hon ve
// mat chinh sach".
// ==========================================================================
static bool IsSensitiveSystemProcess(const std::wstring& exeName) {
    static const std::vector<std::wstring> excluded = {
        L"lsass.exe", L"csrss.exe", L"smss.exe", L"wininit.exe",
        L"services.exe", L"winlogon.exe", L"System",
        L"MsMpEng.exe", L"NisSrv.exe", L"SecurityHealthService.exe", L"MpDefenderCoreService.exe",
        L"avp.exe", L"avpui.exe",
        L"bdagent.exe", L"bdservicehost.exe", L"vsserv.exe",
        L"AvastSvc.exe", L"AvastUI.exe", L"AVGSvc.exe", L"AVGUI.exe",
        L"ekrn.exe", L"egui.exe",
        L"MBAMService.exe", L"mbam.exe",
        L"ccSvcHst.exe", L"NortonSecurity.exe", L"NSBU.exe",
        L"mcshield.exe", L"McAPExe.exe", L"wsc_proxy.exe",
        L"SavService.exe", L"SophosUI.exe",
        L"CSFalconService.exe", L"SentinelAgent.exe", L"SentinelServiceHost.exe",
    };
    for (auto& name : excluded) {
        if (_wcsicmp(exeName.c_str(), name.c_str()) == 0) return true;
    }
    return false;
}

static bool SafeReadProcessMemory(HANDLE hProc, LPCVOID addr, LPVOID buffer, SIZE_T size, SIZE_T* bytesRead) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & PAGE_NOACCESS) return false;
    if (mbi.Protect & PAGE_GUARD) return false;

#ifdef _MSC_VER
    __try {
        return ReadProcessMemory(hProc, addr, buffer, size, bytesRead) != FALSE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
#else
    return ReadProcessMemory(hProc, addr, buffer, size, bytesRead) != FALSE;
#endif
}

// ==========================================
// TIEN ICH REGISTRY
// ==========================================
std::wstring GetRegistryString(HKEY hKeyRoot, const std::wstring& subKey, const std::wstring& valueName) {
    HKEY hKey;
    std::wstring result = L"Unknown";
    if (RegOpenKeyExW(hKeyRoot, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        DWORD type = 0, size = 0;
        if (RegQueryValueExW(hKey, valueName.c_str(), NULL, &type, NULL, &size) == ERROR_SUCCESS && size >= sizeof(wchar_t) &&
            (type == REG_SZ || type == REG_MULTI_SZ || type == REG_EXPAND_SZ)) {
            std::wstring buffer(size / sizeof(wchar_t), L'\0');
            if (RegQueryValueExW(hKey, valueName.c_str(), NULL, NULL, reinterpret_cast<LPBYTE>(&buffer[0]), &size) == ERROR_SUCCESS) {
                size_t nullPos = buffer.find(L'\0');
                if (nullPos != std::wstring::npos) buffer.resize(nullPos);
                result = buffer;
            }
        }
        RegCloseKey(hKey);
    }
    return result;
}

std::vector<BYTE> GetRegistryBinary(HKEY hKeyRoot, const std::wstring& subKey, const std::wstring& valueName) {
    HKEY hKey;
    std::vector<BYTE> buffer;
    if (RegOpenKeyExW(hKeyRoot, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        DWORD type = 0, size = 0;
        if (RegQueryValueExW(hKey, valueName.c_str(), NULL, &type, NULL, &size) == ERROR_SUCCESS && type == REG_BINARY && size > 0) {
            buffer.resize(size);
            if (RegQueryValueExW(hKey, valueName.c_str(), NULL, NULL, buffer.data(), &size) != ERROR_SUCCESS) buffer.clear();
        }
        RegCloseKey(hKey);
    }
    return buffer;
}

// Lay thu muc chua file .exe dang chay (de tim cac file cau hinh ngoai nhu
// extra_hashes.txt/crack_signatures.txt cung thu muc, de nguoi dung khong
// can nho duong dan C:\ProgramData rieng)
std::wstring GetExeDirectory() {
    wchar_t exePath[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exePath, MAX_PATH);
    if (len == 0) return L"";
    std::wstring path(exePath);
    size_t pos = path.find_last_of(L'\\');
    return (pos != std::wstring::npos) ? path.substr(0, pos) : L"";
}

bool RegistryValueExists(HKEY hKeyRoot, const std::wstring& subKey, const std::wstring& valueName) {
    HKEY hKey;
    bool exists = false;
    if (RegOpenKeyExW(hKeyRoot, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        exists = (RegQueryValueExW(hKey, valueName.c_str(), NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        RegCloseKey(hKey);
    }
    return exists;
}

// ==========================================
// GIAI DOAN 1: ADMIN CHECK + OS INFO
// ==========================================
bool IsRunAsAdmin() {
    BOOL fIsRunAsAdmin = FALSE;
    PSID pAdministratorsGroup = NULL;
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &pAdministratorsGroup)) {
        CheckTokenMembership(NULL, pAdministratorsGroup, &fIsRunAsAdmin);
        FreeSid(pAdministratorsGroup);
    }
    return fIsRunAsAdmin == TRUE;
}

struct OsInfo {
    std::wstring name;
    std::wstring build;
    std::string arch;
};

OsInfo GetOsInfo() {
    OsInfo info;
    info.name = GetRegistryString(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)", L"ProductName");
    info.build = GetRegistryString(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)", L"CurrentBuild");

    int buildNumber = _wtoi(info.build.c_str());
    if (buildNumber >= 22000) {
        size_t pos = info.name.find(L"Windows 10");
        if (pos != std::wstring::npos) info.name.replace(pos, 10, L"Windows 11");
    }

    SYSTEM_INFO sysInfo;
    GetNativeSystemInfo(&sysInfo);
    info.arch = (sysInfo.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? "64-bit" : "32-bit";
    return info;
}

// ==========================================
// GIAI DOAN 2: GIAI MA PRODUCT KEY
// ==========================================
std::string DecodeProductKey(std::vector<BYTE> digitalProductId) {
    if (digitalProductId.size() < 67) return "";

    const int keyOffset = 52;
    const int isWin8Offset = 66;
    const std::string chars = "BCDFGHJKMPQRTVWXY2346789";

    BYTE isWin8OrUp = (digitalProductId[isWin8Offset] / 6) & 1;
    digitalProductId[isWin8Offset] = (BYTE)((digitalProductId[isWin8Offset] & 0xF7) | ((isWin8OrUp & 2) * 4));

    std::vector<char> decodedChars(29);
    int last = 0;
    for (int i = 24; i >= 0; i--) {
        int current = 0;
        for (int j = 14; j >= 0; j--) {
            current = (current * 256) ^ digitalProductId[j + keyOffset];
            digitalProductId[j + keyOffset] = (BYTE)(current / 24);
            current %= 24;
        }
        decodedChars[i] = chars[current];
        last = current;
    }

    std::string fullKey(decodedChars.begin(), decodedChars.begin() + 25);
    if (isWin8OrUp) {
        fullKey.insert(last, "N");
        if (fullKey.size() > 25) fullKey.resize(25);
    }

    std::string formattedKey;
    for (size_t i = 0; i < 25 && i < fullKey.size(); i++) {
        if (i > 0 && i % 5 == 0) formattedKey += "-";
        formattedKey += fullKey[i];
    }
    return formattedKey;
}

std::wstring GetBiosOemKey() {
    std::wstring result = L"NOT_FOUND";
    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return result;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = nullptr;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hres) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hres = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);
        
        if (SUCCEEDED(hres) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                               RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

            IEnumWbemClassObject* pEnum = nullptr;
            BSTR bstrLang = SysAllocString(L"WQL");
            BSTR bstrQuery = SysAllocString(L"SELECT OA3xOriginalProductKey FROM SoftwareLicensingService");
            hres = pSvc->ExecQuery(bstrLang, bstrQuery, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnum);
            SysFreeString(bstrLang);
            SysFreeString(bstrQuery);

            if (SUCCEEDED(hres) && pEnum) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                if (SUCCEEDED(pEnum->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vt;
                    VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(L"OA3xOriginalProductKey", 0, &vt, 0, 0)) && vt.vt == VT_BSTR && vt.bstrVal && SysStringLen(vt.bstrVal) > 0) {
                        result = vt.bstrVal;
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnum->Release();
            }
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
    return result;
}
// ==========================================
// GIAI DOAN 4: QUET DAU VET CRACK
// ==========================================
struct ScanResult {
    bool isCrack = false;
    bool kmsOk = true;       std::wstring kmsMsg = L"Khong phat hien may chu KMS gia mao.";
    bool officeKmsOk = true; std::wstring officeKmsMsg = L"Khong phat hien cau hinh KMS gia mao rieng cua Office.";
    bool port1688Ok = true;  std::wstring port1688Msg = L"Khong co tien trinh nao lang nghe cong 1688.";
    bool ifeoOk = true;      std::wstring ifeoMsg = L"Khong co IFEO hijack tren tien trinh ban quyen.";
    bool ticketOk = true;    std::wstring ticketMsg = L"Khong tim thay ticket gia trong thu muc Temp.";
    bool tokenStoreOk = true; std::wstring tokenStoreMsg = L"SPP token/data store (tokens.dat, data.dat) binh thuong.";
    bool wmiOk = true;       std::wstring wmiMsg = L"Khong tim thay WMI persistence.";
    bool sigOk = true;       std::wstring sigMsg = L"Chu ky so cac file ban quyen hop le.";
    bool clipEvtOk = true;   std::wstring clipEvtMsg = L"Khong tim thay su kien ClipSVC bat thuong.";
    bool ohookOk = true;     std::wstring ohookMsg = L"Khong phat hien Ohook (sppc.dll hop le).";
    bool taskOk = true;      std::wstring taskMsg = L"Khong tim thay tac vu an bat thuong nao.";
    bool hostsOk = true;     std::wstring hostsMsg = L"File hosts sach, khong co chuyen huong server Microsoft.";
    bool wmiLicOk = true;    std::wstring wmiLicMsg = L"Trang thai ban quyen WMI hop le.";
    bool servicesOk = true;  std::wstring servicesMsg = L"Khong phat hien dich vu ngam (Service) gia mao.";
    bool fwOk = true;        std::wstring fwMsg = L"Khong co rule Firewall dang ngo nao chan may chu Microsoft.";
    bool policyOk = true;    std::wstring policyMsg = L"Chinh sach Update/Telemetry/RegistryTools binh thuong.";
    bool breadcrumbOk = true; std::wstring breadcrumbMsg = L"Khong tim thay file cai dat crack trong Downloads/Desktop/Temp.";
    bool sppsvcInjOk = true; std::wstring sppsvcInjMsg = L"Khong phat hien DLL la (khong chu ky) trong sppsvc.exe.";
    bool rwxOk = true;       std::wstring rwxMsg = L"Khong co vung nho RWX khong file-backed trong tien trinh ban quyen.";
    bool memHashOk = true;   std::wstring memHashMsg = L"Hash code section (.text) trong RAM khop voi file tren dia.";
    bool orphanOk = true;    std::wstring orphanMsg = L"Khong tim thay module PE la ngoai danh sach Windows Loader.";
    bool apiHookOk = true;   std::wstring apiHookMsg = L"Khong phat hien Inline Hook tren cac API kiem tra chu ky so.";
    bool rwxPatternOk = true; std::wstring rwxPatternMsg = L"Khong phat hien pattern nghi ngo trong vung nho RWX.";
    bool taskHeuristicOk = true; std::wstring taskHeuristicMsg = L"Khong phat hien hanh vi dang ngo trong Task Scheduler.";
    bool slcLicensingOk = true; std::wstring slcLicensingMsg = L"Thong tin ban quyen Software Licensing (SLC) hop le.";
    bool memHookOk = true;   std::wstring memHookMsg = L"Khong phat hien inline hook tren cac ham export cua sppcomapi.dll trong RAM.";
    bool hwidTraceOk = true; std::wstring hwidTraceMsg = L"Khong tim thay dau vet HWID crack (gatherosstate.exe) trong Event Log.";
    bool zeroCidOk = true;   std::wstring zeroCidMsg = L"Khong phat hien ZeroCID bat thuong.";
    bool esuOk = true;       std::wstring esuMsg = L"Khong co dau hieu giay phep ESU bat thuong tren may ca nhan.";
    bool onlineKmsOk = true; std::wstring onlineKmsMsg = L"KMS host (neu co) khong nam trong danh sach Online-KMS cong khai cua crack tool.";
    bool maliciousHashOk = true;    std::wstring maliciousHashMsg = L"Khong tim thay file trung hash voi cong cu kich hoat lau da biet.";
    bool targetedKeywordOk = true;  std::wstring targetedKeywordMsg = L"Khong tim thay tu khoa nghi van trong log/registry khoi dong.";
    int suspicionScore = 0;
};

void ScanKMS(ScanResult& r) {
    std::wstring kmsServer = GetRegistryString(
        HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform)",
        L"KeyManagementServiceName"
    );
    if (kmsServer != L"Unknown" && !kmsServer.empty()) {
        // TOI UU: StrStrIW tim khong phan biet hoa/thuong truc tiep tren chuoi
        // goc, khong can copy + std::transform sang chu thuong moi lan quet
        if (StrStrIW(kmsServer.c_str(), L"127.0.0.1") || StrStrIW(kmsServer.c_str(), L"0.0.0.0") || StrStrIW(kmsServer.c_str(), L"kms.")) {
            r.kmsOk = false;
            r.kmsMsg = L"May chu KMS gia mao trong Registry: " + kmsServer;
            r.isCrack = true;
        } else {
            r.kmsMsg = L"May chu KMS cau hinh: " + kmsServer + L" (co the la KMS host that trong mang cong ty)";
        }
    }

    // NoGenTicket registry tamper
    if (RegistryValueExists(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform)", L"NoGenTicket")) {
        r.kmsOk = false;
        r.kmsMsg += L" | Phat hien khoa 'NoGenTicket' trong Registry.";
        r.isCrack = true;
    }
}

// Office (Volume License / C2R) dung mot registry key KMS RIENG voi Windows:
// SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform. Neu chi dung ScanKMS()
// (doc key cua Windows) thi se bo sot truong hop crack chi patch rieng KMS
// host cua Office qua ospp.vbs /sethst ma khong dung den registry Windows.
void ScanOfficeKMS(ScanResult& r) {
    std::wstring kmsServer = GetRegistryString(
        HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform)",
        L"KeyManagementServiceName"
    );
    if (kmsServer != L"Unknown" && !kmsServer.empty()) {
        if (StrStrIW(kmsServer.c_str(), L"127.0.0.1") || StrStrIW(kmsServer.c_str(), L"0.0.0.0") || StrStrIW(kmsServer.c_str(), L"kms.")) {
            r.officeKmsOk = false;
            r.officeKmsMsg = L"May chu KMS gia mao rieng cua Office trong Registry: " + kmsServer;
            r.isCrack = true;
        } else {
            r.officeKmsMsg = L"May chu KMS cua Office cau hinh: " + kmsServer + L" (co the la KMS host that trong mang cong ty)";
        }
    }

    // Office cung co the bi khoa NoGenTicket rieng, giong co che cua Windows
    if (RegistryValueExists(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Policies\Microsoft\OfficeSoftwareProtectionPlatform)", L"NoGenTicket")) {
        r.officeKmsOk = false;
        r.officeKmsMsg += L" | Phat hien khoa 'NoGenTicket' rieng cua Office trong Registry.";
        r.isCrack = true;
    }
}

void ScanPort1688(ScanResult& r) {
    PMIB_TCPTABLE2 pTcpTable = NULL;
    DWORD dwSize = 0;
    if (GetTcpTable2(NULL, &dwSize, TRUE) == ERROR_INSUFFICIENT_BUFFER) {
        pTcpTable = (PMIB_TCPTABLE2)malloc(dwSize);
        if (pTcpTable && GetTcpTable2(pTcpTable, &dwSize, TRUE) == NO_ERROR) {
            for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
                MIB_TCPROW2 row = pTcpTable->table[i];
                USHORT localPort = ntohs((u_short)row.dwLocalPort);
                if (localPort == 1688 && row.dwState == MIB_TCP_STATE_LISTEN) {
                    r.port1688Ok = false;
                    r.port1688Msg = L"Co tien trinh (PID " + std::to_wstring(row.dwOwningPid) + L") dang lang nghe cong 1688 (KMS).";
                    r.isCrack = true;
                }
            }
        }
        if (pTcpTable) free(pTcpTable);
    }
}

void ScanIFEO(ScanResult& r) {
    std::vector<std::wstring> targets = { L"sppsvc.exe", L"osppsvc.exe", L"slui.exe" };
    std::wstring hijacked;
    for (auto& t : targets) {
        std::wstring path = LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\)" + t;
        std::wstring dbg = GetRegistryString(HKEY_LOCAL_MACHINE, path, L"Debugger");
        if (dbg != L"Unknown" && !dbg.empty()) {
            hijacked += t + L" -> " + dbg + L"; ";
        }
    }
    if (!hijacked.empty()) {
        r.ifeoOk = false;
        r.ifeoMsg = L"IFEO Debugger hijack: " + hijacked;
        r.isCrack = true;
    }
}

void ScanTicketStore(ScanResult& r) {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring pattern = std::wstring(tempPath) + L"GenuineTicket*.xml";

    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &findData);
    if (hFind != INVALID_HANDLE_VALUE) {
        r.ticketOk = false;
        r.ticketMsg = L"Tim thay ticket gia trong Temp: " + std::wstring(findData.cFileName);
        r.isCrack = true;
        FindClose(hFind);
    }
}

// ==========================================
// Kiem tra truc tiep "physical store" (data.dat) va "token store" (tokens.dat)
// cua SPP - day chinh la 2 file ma TSforge ghi du lieu gia mao vao de vuot
// qua kiem tra kich hoat. Truoc gio chi CleanupCrackTraces() dung toi 2 file
// nay (de xoa), chua co Scan* nao kiem tra rieng.
//
// Khong dung "thoi gian sua doi gan day" lam dau hieu vi may sach van ghi
// lai token dinh ky khi gia han kich hoat (KMS renew ~180 ngay/lan, hoac
// license refresh khi khoi dong lai) - se bao nham hang loat. Thay vao do
// dung 2 tin hieu kho gia mao hon: kich thuoc bat thuong va thoi gian sua
// doi SOM HON ca ngay cai Windows (dau hieu file bi ghi de/timestomp tu
// ben ngoai, ve mat logic khong the xay ra voi file hop le).
// ==========================================
struct FileTimeInfo {
    bool ok = false;
    FILETIME lastWrite{};
    ULONGLONG size = 0;
};

static FileTimeInfo GetFileTimeAndSize(const std::wstring& path) {
    FileTimeInfo info;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
        info.ok = true;
        info.lastWrite = fad.ftLastWriteTime;
        info.size = ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    }
    return info;
}

// Doc InstallDate (Unix epoch, giay) tu Registry va quy doi sang Windows
// FILETIME (don vi 100ns tinh tu nam 1601) de co the so sanh voi LastWriteTime
static bool GetWindowsInstallFileTime(FILETIME& outFt) {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)",
                       0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD installDate = 0, size = sizeof(installDate), type = 0;
    bool ok = (RegQueryValueExW(hKey, L"InstallDate", NULL, &type, (LPBYTE)&installDate, &size) == ERROR_SUCCESS)
              && type == REG_DWORD;
    RegCloseKey(hKey);
    if (!ok) return false;

    ULONGLONG ull = (ULONGLONG)installDate * 10000000ULL + 116444736000000000ULL;
    outFt.dwLowDateTime = (DWORD)(ull & 0xFFFFFFFF);
    outFt.dwHighDateTime = (DWORD)(ull >> 32);
    return true;
}

void ScanTokenStoreIntegrity(ScanResult& r) {
    const std::wstring tokensPath = LR"(C:\Windows\System32\spp\store\2.0\tokens.dat)";
    const std::wstring dataPath   = LR"(C:\Windows\System32\spp\store\2.0\data.dat)";

    FileTimeInfo tokens = GetFileTimeAndSize(tokensPath);
    FileTimeInfo data   = GetFileTimeAndSize(dataPath);
    if (!tokens.ok && !data.ok) return; // Khong ton tai (he thong la) - bo qua

    std::wstring findings;

    // Nguong kich thuoc bat thuong: token/data store hop le thuong chi vai
    // chuc KB toi vai tram KB; TSforge nhoi nhieu ticket/license gia vao co
    // the lam file phinh to bat thuong
    const ULONGLONG SIZE_THRESHOLD = 5ULL * 1024 * 1024; // 5 MB

    if (tokens.ok && tokens.size > SIZE_THRESHOLD) {
        wchar_t buf[128];
        swprintf(buf, 128, L"tokens.dat qua lon bat thuong (%llu bytes); ", (unsigned long long)tokens.size);
        findings += buf;
    }
    if (data.ok && data.size > SIZE_THRESHOLD) {
        wchar_t buf[128];
        swprintf(buf, 128, L"data.dat qua lon bat thuong (%llu bytes); ", (unsigned long long)data.size);
        findings += buf;
    }

    FILETIME installFt;
    if (GetWindowsInstallFileTime(installFt)) {
        if (tokens.ok && CompareFileTime(&tokens.lastWrite, &installFt) < 0) {
            findings += L"tokens.dat co thoi gian sua doi SOM HON ngay cai Windows (nghi bi ghi de/timestomp); ";
        }
        if (data.ok && CompareFileTime(&data.lastWrite, &installFt) < 0) {
            findings += L"data.dat co thoi gian sua doi SOM HON ngay cai Windows (nghi bi ghi de/timestomp); ";
        }
    }

    if (!findings.empty()) {
        r.tokenStoreOk = false;
        r.tokenStoreMsg = L"SPP token/data store bat thuong (nghi TSforge): " + findings;
        r.isCrack = true;
    }
}

void ScanWMIPersistence(ScanResult& r) {
    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = nullptr;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hres) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\subscription");
        hres = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);
        
        if (SUCCEEDED(hres) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                               RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

            IEnumWbemClassObject* pEnum = nullptr;
            BSTR bstrLang = SysAllocString(L"WQL");
            BSTR bstrQuery = SysAllocString(L"SELECT * FROM CommandLineEventConsumer");
            hres = pSvc->ExecQuery(bstrLang, bstrQuery, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnum);
            SysFreeString(bstrLang);
            SysFreeString(bstrQuery);

            if (SUCCEEDED(hres) && pEnum) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                while (true) {
                    HRESULT hr = pEnum->Next(WBEM_INFINITE, 1, &pObj, &uReturn);
                    if (FAILED(hr) || uReturn == 0) break;
                    VARIANT vt;
                    VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(L"CommandLineTemplate", 0, &vt, 0, 0)) && vt.vt == VT_BSTR) {
                        std::wstring cmd(vt.bstrVal);
                        std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::towlower);
                        if (cmd.find(L"kms") != std::wstring::npos || cmd.find(L"slmgr") != std::wstring::npos ||
                            cmd.find(L"ospp") != std::wstring::npos || cmd.find(L"massgrave") != std::wstring::npos) {
                            r.wmiOk = false;
                            r.wmiMsg = L"WMI consumer dang ngo: " + cmd;
                            r.isCrack = true;
                        }
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnum->Release();
            }
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
}
// Forward declaration - dinh nghia day du o phan Office check ben duoi
std::wstring FindOsppPath();
std::vector<std::wstring> FindAllOsppPaths();

// Kiem tra chu ky so Authenticode cua mot file (dung cho sppsvc.exe, osppsvc.exe,
// slui.exe, sppcomapi.dll, sppobjs.dll - file bi TSforge patch truc tiep de vuot
// qua buoc kiem tra CID)
bool IsFileSignatureValid(const std::wstring& filePath) {
    if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return true; // File khong ton tai thi bo qua, khong tinh la loi
    }

    WINTRUST_FILE_INFO fileInfo;
    ZeroMemory(&fileInfo, sizeof(fileInfo));
    fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileInfo.pcwszFilePath = filePath.c_str();

    GUID actionGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA winTrustData;
    ZeroMemory(&winTrustData, sizeof(winTrustData));
    winTrustData.cbStruct = sizeof(winTrustData);
    winTrustData.dwUIChoice = WTD_UI_NONE;
    winTrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    winTrustData.dwUnionChoice = WTD_CHOICE_FILE;
    winTrustData.dwStateAction = WTD_STATEACTION_VERIFY;
    winTrustData.pFile = &fileInfo;

    LONG status = WinVerifyTrust(NULL, &actionGuid, &winTrustData);

    // Don dep trang thai (bat buoc theo tai lieu Microsoft)
    winTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &actionGuid, &winTrustData);

    return status == ERROR_SUCCESS;
}

void ScanFileSignatures(ScanResult& r) {
    std::vector<std::wstring> filesToCheck = {
        LR"(C:\Windows\System32\sppsvc.exe)",
        LR"(C:\Windows\System32\slui.exe)",
        LR"(C:\Windows\System32\sppcomapi.dll)",
        LR"(C:\Windows\System32\sppobjs.dll)"
    };

    // Kiem tra osppc.dll cua TAT CA cac ban Office tim thay (khong chi 1 ban) -
    // vi may co the co nhieu ban Office cai song song (MSI cu + C2R moi, hoac
    // cai o o dia khac C:).
    for (auto& osppPath : FindAllOsppPaths()) {
        size_t pos = osppPath.find_last_of(L'\\');
        if (pos != std::wstring::npos) {
            std::wstring osppcDll = osppPath.substr(0, pos) + L"\\osppc.dll";
            filesToCheck.push_back(osppcDll);
        }
    }

    std::wstring badFiles;
    for (auto& f : filesToCheck) {
        if (!IsFileSignatureValid(f)) {
            size_t pos = f.find_last_of(L'\\');
            std::wstring name = (pos != std::wstring::npos) ? f.substr(pos + 1) : f;
            badFiles += name + L"; ";
        }
    }

    if (!badFiles.empty()) {
        r.sigOk = false;
        r.sigMsg = L"Chu ky khong hop le tren: " + badFiles;
        r.isCrack = true;
    }
}

// Doc Event Log ClipSVC tim su kien nap ticket tu thu muc Temp (dau hieu TSforge)
void ScanClipSvcEventLog(ScanResult& r) {
    EVT_HANDLE hResults = EvtQuery(NULL, L"Microsoft-Windows-ClipSVC/Admin", L"*", EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hResults) {
        return; // Log co the khong ton tai/khong duoc bat tren mot so may - bo qua, khong bao loi
    }

    EVT_HANDLE events[20];
    DWORD returned = 0;
    bool suspicious = false;

    if (EvtNext(hResults, 20, events, INFINITE, 0, &returned)) {
        for (DWORD i = 0; i < returned && !suspicious; i++) {
            DWORD bufferUsed = 0, propertyCount = 0;
            EvtRender(NULL, events[i], EvtRenderEventXml, 0, NULL, &bufferUsed, &propertyCount);
            if (bufferUsed > 0) {
                std::vector<wchar_t> buffer(bufferUsed / sizeof(wchar_t) + 1);
                if (EvtRender(NULL, events[i], EvtRenderEventXml, bufferUsed, buffer.data(), &bufferUsed, &propertyCount)) {
                    std::wstring xml(buffer.data());
                    std::wstring lower = xml;
                    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                    if (lower.find(L"\\temp\\") != std::wstring::npos) {
                        suspicious = true;
                    }
                }
            }
            EvtClose(events[i]);
        }
    }
    EvtClose(hResults);

    if (suspicious) {
        r.clipEvtOk = false;
        r.clipEvtMsg = L"ClipSVC log cho thay ticket duoc nap tu thu muc Temp.";
        r.isCrack = true;
    }
}

// Ohook: ky thuat bypass Office C2R patch truc tiep sppc.dll (thuong nam ca
// trong thu muc cai dat chinh lan thu muc VFS ao cua Click-to-Run) de vo hieu
// hoa kiem tra ban quyen. Kiem tra chu ky so tren ca 2 vi tri.
void ScanOhook(ScanResult& r, const std::wstring& osppDir) {
    if (osppDir.empty()) return;

    std::vector<std::wstring> targets;
    targets.push_back(osppDir + L"\\sppc.dll");

    size_t pos = osppDir.find_last_of(L'\\');
    if (pos != std::wstring::npos) {
        std::wstring parentDir = osppDir.substr(0, pos);
        targets.push_back(parentDir + L"\\vfs\\System\\sppc.dll");
    }

    std::wstring badFiles;
    for (const auto& f : targets) {
        if (PathFileExistsW(f.c_str()) && !IsFileSignatureValid(f)) {
            badFiles += f + L"; ";
        }
    }

    if (!badFiles.empty()) {
        r.ohookOk = false;
        r.ohookMsg = L"Phat hien Ohook (sppc.dll bi xoa chu ky) tai: " + badFiles;
        r.isCrack = true;
    }
}

// Ham de quy duyet qua cac thu muc trong Task Scheduler tim task an co ten
// lien quan crack (AutoKMS, massgrave, sppextcomobjhook...)
void ScanTaskFolder(ITaskFolder* pFolder, bool& found, std::wstring& msg) {
    IRegisteredTaskCollection* pTaskCollection = nullptr;
    if (SUCCEEDED(pFolder->GetTasks(TASK_ENUM_HIDDEN, &pTaskCollection)) && pTaskCollection) {
        LONG numTasks = 0;
        pTaskCollection->get_Count(&numTasks);
        for (LONG i = 1; i <= numTasks; i++) {
            IRegisteredTask* pTask = nullptr;
            VARIANT vtIndex;
            VariantInit(&vtIndex);
            vtIndex.vt = VT_I4;
            vtIndex.lVal = i;

            if (SUCCEEDED(pTaskCollection->get_Item(vtIndex, &pTask)) && pTask) {
                BSTR name = nullptr;
                if (SUCCEEDED(pTask->get_Name(&name)) && name) {
                    std::wstring taskName(name);
                    std::wstring lower = taskName;
                    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

                    if (lower.find(L"autokms") != std::wstring::npos ||
                        lower.find(L"kmsconnection") != std::wstring::npos ||
                        lower.find(L"massgrave") != std::wstring::npos ||
                        lower.find(L"sppextcomobjhook") != std::wstring::npos ||
                        lower.find(L"kms-r@1n") != std::wstring::npos) {
                        found = true;
                        msg += taskName + L"; ";
                    }
                    SysFreeString(name);
                }
                pTask->Release();
            }
        }
        pTaskCollection->Release();
    }

    ITaskFolderCollection* pSubFolders = nullptr;
    if (SUCCEEDED(pFolder->GetFolders(0, &pSubFolders)) && pSubFolders) {
        LONG numFolders = 0;
        pSubFolders->get_Count(&numFolders);
        for (LONG i = 1; i <= numFolders; i++) {
            ITaskFolder* pSubFolder = nullptr;
            VARIANT vtIndex;
            VariantInit(&vtIndex);
            vtIndex.vt = VT_I4;
            vtIndex.lVal = i;

            if (SUCCEEDED(pSubFolders->get_Item(vtIndex, &pSubFolder)) && pSubFolder) {
                ScanTaskFolder(pSubFolder, found, msg);
                pSubFolder->Release();
            }
        }
        pSubFolders->Release();
    }
}

void ScanScheduledTasks(ScanResult& r) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);

    ITaskService* pService = nullptr;
    hr = CoCreateInstance(CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, IID_ITaskService, (void**)&pService);
    if (SUCCEEDED(hr) && pService) {
        VARIANT vtEmpty;
        VariantInit(&vtEmpty);
        hr = pService->Connect(vtEmpty, vtEmpty, vtEmpty, vtEmpty);
        if (SUCCEEDED(hr)) {
            ITaskFolder* pRootFolder = nullptr;
            BSTR rootPath = SysAllocString(L"\\");
            hr = pService->GetFolder(rootPath, &pRootFolder);
            SysFreeString(rootPath);

            if (SUCCEEDED(hr) && pRootFolder) {
                bool found = false;
                std::wstring msg;
                ScanTaskFolder(pRootFolder, found, msg);
                pRootFolder->Release();

                if (found) {
                    r.taskOk = false;
                    r.taskMsg = L"Phat hien tac vu an: " + msg;
                    r.isCrack = true;
                }
            }
        }
        pService->Release();
    }
    if (needUninit) CoUninitialize();
}

// Doc va phan tich file hosts tim dong chuyen huong may chu Microsoft ve local
void ScanHostsFile(ScanResult& r) {
    std::wstring hostsPath = LR"(C:\Windows\System32\drivers\etc\hosts)";
    std::ifstream file(hostsPath.c_str(), std::ios::in);
    if (!file.is_open()) return;

    std::string line;
    std::wstring suspiciousEntries;
    bool found = false;

    while (std::getline(file, line)) {
        size_t firstNonSpace = line.find_first_not_of(" \t");
        if (firstNonSpace == std::string::npos) continue;
        if (line[firstNonSpace] == '#') continue;

        std::string lowerLine = line;
        std::transform(lowerLine.begin(), lowerLine.end(), lowerLine.begin(), ::tolower);

        if (lowerLine.find("127.0.0.1") != std::string::npos || lowerLine.find("0.0.0.0") != std::string::npos) {
            if (lowerLine.find("microsoft") != std::string::npos ||
                lowerLine.find("activation") != std::string::npos ||
                lowerLine.find("validation") != std::string::npos ||
                lowerLine.find("wat") != std::string::npos ||
                lowerLine.find("kms") != std::string::npos) {
                found = true;
                std::wstring wline(line.begin(), line.end());
                suspiciousEntries += wline + L" | ";
            }
        }
    }
    file.close();

    if (found) {
        r.hostsOk = false;
        r.hostsMsg = L"Phat hien chan server MS trong hosts: " + suspiciousEntries;
        r.isCrack = true;
    }
}

// Truy van cheo qua WMI (SoftwareLicensingProduct + Win32_ComputerSystem) de
// phat hien KMS dang duoc dung tren may ca nhan (khong join Domain cong ty)
void ScanWMILicenseStatus(ScanResult& r) {
    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = nullptr;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hres) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hres = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);

        if (SUCCEEDED(hres) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

            BSTR bstrLang = SysAllocString(L"WQL");

            bool isDomainJoined = false;
            IEnumWbemClassObject* pEnumDomain = nullptr;
            BSTR bstrQueryDomain = SysAllocString(L"SELECT PartOfDomain FROM Win32_ComputerSystem");
            if (SUCCEEDED(pSvc->ExecQuery(bstrLang, bstrQueryDomain, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumDomain))) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                if (SUCCEEDED(pEnumDomain->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vt;
                    VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(L"PartOfDomain", 0, &vt, 0, 0)) && vt.vt == VT_BOOL) {
                        isDomainJoined = (vt.boolVal != VARIANT_FALSE);
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnumDomain->Release();
            }
            SysFreeString(bstrQueryDomain);

            IEnumWbemClassObject* pEnumLic = nullptr;
            BSTR bstrQueryLic = SysAllocString(L"SELECT Description, PartialProductKey FROM SoftwareLicensingProduct WHERE LicenseStatus = 1");
            if (SUCCEEDED(pSvc->ExecQuery(bstrLang, bstrQueryLic, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumLic))) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                while (SUCCEEDED(pEnumLic->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vtDesc, vtKey;
                    VariantInit(&vtDesc); VariantInit(&vtKey);

                    if (SUCCEEDED(pObj->Get(L"PartialProductKey", 0, &vtKey, 0, 0)) && vtKey.vt == VT_BSTR) {
                        if (SUCCEEDED(pObj->Get(L"Description", 0, &vtDesc, 0, 0)) && vtDesc.vt == VT_BSTR) {
                            std::wstring desc(vtDesc.bstrVal);
                            std::wstring lowerDesc = desc;
                            std::transform(lowerDesc.begin(), lowerDesc.end(), lowerDesc.begin(), ::towlower);

                            if (lowerDesc.find(L"kmsclient") != std::wstring::npos || lowerDesc.find(L"volume_kmsclient") != std::wstring::npos) {
                                if (!isDomainJoined) {
                                    r.wmiLicOk = false;
                                    r.wmiLicMsg = L"Phat hien kich hoat KMS tren may ca nhan (khong thuoc Domain).";
                                    r.isCrack = true;
                                } else {
                                    r.wmiLicMsg = L"Trang thai KMS hop le (may dang join Domain cong ty).";
                                }
                            }
                        }
                    }
                    VariantClear(&vtDesc);
                    VariantClear(&vtKey);
                    pObj->Release();
                }
                pEnumLic->Release();
            }
            SysFreeString(bstrQueryLic);
            SysFreeString(bstrLang);
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
}

// Quet cac dich vu Windows tim Local KMS Emulator (AutoKMS, KMS-R@1n...)
void ScanHiddenServices(ScanResult& r) {
    SC_HANDLE hSCM = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!hSCM) return;

    DWORD bytesNeeded = 0;
    DWORD servicesReturned = 0;
    DWORD resumeHandle = 0;

    EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        NULL, 0, &bytesNeeded, &servicesReturned, &resumeHandle, NULL);

    if (GetLastError() == ERROR_MORE_DATA) {
        std::vector<BYTE> buffer(bytesNeeded);
        LPENUM_SERVICE_STATUS_PROCESSW services = reinterpret_cast<LPENUM_SERVICE_STATUS_PROCESSW>(buffer.data());

        if (EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            buffer.data(), bytesNeeded, &bytesNeeded, &servicesReturned, &resumeHandle, NULL)) {

            std::wstring suspiciousServices;
            bool found = false;

            for (DWORD i = 0; i < servicesReturned; i++) {
                std::wstring svcName(services[i].lpServiceName);
                std::wstring lowerSvcName = svcName;
                std::transform(lowerSvcName.begin(), lowerSvcName.end(), lowerSvcName.begin(), ::towlower);

                if (lowerSvcName.find(L"autokms") != std::wstring::npos ||
                    lowerSvcName.find(L"kms-r@1n") != std::wstring::npos ||
                    lowerSvcName.find(L"kmsemulator") != std::wstring::npos ||
                    lowerSvcName.find(L"sppextcomobjhook") != std::wstring::npos) {
                    found = true;
                    suspiciousServices += svcName + L"; ";
                    continue;
                }

                SC_HANDLE hSvc = OpenServiceW(hSCM, svcName.c_str(), SERVICE_QUERY_CONFIG);
                if (hSvc) {
                    DWORD cbBufSize = 0;
                    QueryServiceConfigW(hSvc, NULL, 0, &cbBufSize);
                    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                        std::vector<BYTE> configBuf(cbBufSize);
                        LPQUERY_SERVICE_CONFIGW pConfig = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(configBuf.data());
                        if (QueryServiceConfigW(hSvc, pConfig, cbBufSize, &cbBufSize)) {
                            std::wstring binPath = pConfig->lpBinaryPathName ? pConfig->lpBinaryPathName : L"";
                            std::wstring lowerPath = binPath;
                            std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::towlower);

                            if ((lowerPath.find(L"\\temp\\") != std::wstring::npos ||
                                 lowerPath.find(L"\\programdata\\") != std::wstring::npos) &&
                                 lowerPath.find(L"kms") != std::wstring::npos) {
                                found = true;
                                suspiciousServices += svcName + L" (path bat thuong); ";
                            }
                        }
                    }
                    CloseServiceHandle(hSvc);
                }
            }

            if (found) {
                r.servicesOk = false;
                r.servicesMsg = L"Phat hien dich vu ngam (KMS emulator): " + suspiciousServices;
                r.isCrack = true;
            }
        }
    }
    CloseServiceHandle(hSCM);
}

// Quet Firewall Outbound Rules tim luat chan may chu Microsoft (ky thuat
// "Telemetry Silencer" cua MAS). Chi canh bao, khong ket luan chac chan vi
// phan mem bao mat khac cung co the tao rule tuong tu.
void ScanFirewallRules(ScanResult& r) {
    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return;

    INetFwPolicy2* pPolicy = nullptr;
    hres = CoCreateInstance(MY_CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, MY_IID_INetFwPolicy2, (void**)&pPolicy);
    if (SUCCEEDED(hres) && pPolicy) {
        INetFwRules* pRules = nullptr;
        if (SUCCEEDED(pPolicy->get_Rules(&pRules)) && pRules) {
            IUnknown* pEnumerator = nullptr;
            IEnumVARIANT* pVariant = nullptr;
            if (SUCCEEDED(pRules->get__NewEnum(&pEnumerator)) && pEnumerator) {
                if (SUCCEEDED(pEnumerator->QueryInterface(IID_IEnumVARIANT, (void**)&pVariant)) && pVariant) {
                    VARIANT var;
                    VariantInit(&var);
                    ULONG fetched = 0;
                    std::wstring suspiciousRules;
                    bool found = false;

                    while (pVariant->Next(1, &var, &fetched) == S_OK) {
                        if (var.vt == VT_DISPATCH && var.pdispVal) {
                            INetFwRule* pRule = nullptr;
                            if (SUCCEEDED(var.pdispVal->QueryInterface(MY_IID_INetFwRule, (void**)&pRule)) && pRule) {
                                NET_FW_RULE_DIRECTION dir;
                                NET_FW_ACTION action;
                                BSTR bstrName = nullptr;
                                BSTR bstrRemoteAddr = nullptr;

                                pRule->get_Direction(&dir);
                                pRule->get_Action(&action);
                                pRule->get_Name(&bstrName);
                                pRule->get_RemoteAddresses(&bstrRemoteAddr);

                                if (dir == NET_FW_RULE_DIR_OUT && action == NET_FW_ACTION_BLOCK) {
                                    std::wstring name = bstrName ? bstrName : L"";
                                    std::wstring remote = bstrRemoteAddr ? bstrRemoteAddr : L"";
                                    std::wstring lowerName = name;
                                    std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

                                    // Ten rule la ky tu ngau nhien/vo nghia (dau hieu tool tu sinh)
                                    // hoac RemoteAddresses nham thang vao dai IP cua Microsoft
                                    if (lowerName.find(L"microsoft") != std::wstring::npos ||
                                        lowerName.find(L"kms") != std::wstring::npos ||
                                        lowerName.find(L"activation") != std::wstring::npos ||
                                        lowerName.find(L"block") != std::wstring::npos) {
                                        found = true;
                                        suspiciousRules += name + L"; ";
                                    }
                                }
                                if (bstrName) SysFreeString(bstrName);
                                if (bstrRemoteAddr) SysFreeString(bstrRemoteAddr);
                                pRule->Release();
                            }
                        }
                        VariantClear(&var);
                    }

                    if (found) {
                        r.fwOk = false;
                        r.fwMsg = L"Rule Firewall dang ngo (can xem xet them, co the do phan mem khac tao): " + suspiciousRules;
                        r.isCrack = true;
                    }
                    pVariant->Release();
                }
                pEnumerator->Release();
            }
            pRules->Release();
        }
        pPolicy->Release();
    }
    if (needUninit) CoUninitialize();
}

// Quet Registry chinh sach Update/Telemetry/RegistryTools bi tat de tranh bi
// phat hien crack. Chi canh bao, vi mot so chinh sach IT doanh nghiep hop
// phap cung tat cac muc nay.
void ScanUpdatePolicy(ScanResult& r) {
    std::wstring flags;

    HKEY hKey;
    DWORD value = 0, size = sizeof(DWORD), type = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU)", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hKey, L"NoAutoUpdate", NULL, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS && value == 1) {
            flags += L"NoAutoUpdate=1; ";
        }
        RegCloseKey(hKey);
    }

    size = sizeof(DWORD);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Policies\Microsoft\Windows\DataCollection)", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hKey, L"AllowTelemetry", NULL, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS && value == 0) {
            flags += L"AllowTelemetry=0; ";
        }
        RegCloseKey(hKey);
    }

    size = sizeof(DWORD);
    if (RegOpenKeyExW(HKEY_CURRENT_USER, LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System)", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hKey, L"DisableRegistryTools", NULL, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS && value != 0) {
            flags += L"DisableRegistryTools; ";
        }
        RegCloseKey(hKey);
    }

    size = sizeof(DWORD);
    if (RegOpenKeyExW(HKEY_CURRENT_USER, LR"(SOFTWARE\Policies\Microsoft\Windows\System)", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hKey, L"DisableCMD", NULL, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS && value != 0) {
            flags += L"DisableCMD; ";
        }
        RegCloseKey(hKey);
    }

    if (!flags.empty()) {
        r.policyOk = false;
        r.policyMsg = L"Chinh sach bi thay doi (co the do IT cong ty hoac crack tu bao ve): " + flags;
        r.isCrack = true;
    }
}

// Quet "breadcrumb" - file cai dat crack con sot lai trong Downloads/Desktop/Temp.
// Chi so khop TEN file, khong dung hash/noi dung.
void ScanBreadcrumbFiles(ScanResult& r) {
    std::vector<std::wstring> knownNames = {
        L"mas_aio.cmd", L"kms_vl_all.cmd", L"microkms.exe", L"kmsauto.exe",
        L"kmspico.exe", L"kmspico_setup.exe", L"reloader.exe", L"hwidgen.exe",
        L"tsforge.cmd", L"tsforge.ps1"
    };

    wchar_t userProfile[MAX_PATH];
    DWORD len = GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH);
    if (len == 0) return;

    std::vector<std::wstring> foldersToScan = {
        std::wstring(userProfile) + L"\\Downloads",
        std::wstring(userProfile) + L"\\Desktop"
    };
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    foldersToScan.push_back(std::wstring(tempPath));

    std::wstring foundFiles;
    bool found = false;

    for (auto& folder : foldersToScan) {
        std::wstring pattern = folder + L"\\*";
        WIN32_FIND_DATAW findData;
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &findData);
        if (hFind == INVALID_HANDLE_VALUE) continue;

        do {
            std::wstring name = findData.cFileName;
            if (name == L"." || name == L"..") continue;
            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;

            std::wstring lowerName = name;
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

            for (auto& known : knownNames) {
                if (lowerName == known) {
                    found = true;
                    foundFiles += folder + L"\\" + name + L"; ";
                    break;
                }
            }
        } while (FindNextFileW(hFind, &findData));
        FindClose(hFind);
    }

    if (found) {
        r.breadcrumbOk = false;
        r.breadcrumbMsg = L"Tim thay file cai dat crack: " + foundFiles;
        r.isCrack = true;
    }
}

// Kiem tra DLL Injection vao sppsvc.exe (ky thuat "hardcore" nhat: patch
// truc tiep tren bo nho thay vi sua file tren o cung). Liet ke moi module
// da nap vao tien trinh, kiem tra chu ky so tung module.
void ScanSppsvcInjection(ScanResult& r) {
    DWORD pids[1024], bytesReturned;
    if (!EnumProcesses(pids, sizeof(pids), &bytesReturned)) return;

    DWORD sppsvcPid = 0;
    DWORD count = bytesReturned / sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (pids[i] == 0) continue;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
        if (hProc) {
            wchar_t exeName[MAX_PATH] = L"";
            if (GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH) > 0) {
                if (_wcsicmp(exeName, L"sppsvc.exe") == 0) {
                    sppsvcPid = pids[i];
                    CloseHandle(hProc);
                    break;
                }
            }
            CloseHandle(hProc);
        }
    }

    if (sppsvcPid == 0) return; // Service khong chay - bo qua, khong tinh la loi

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, sppsvcPid);
    if (!hProc) return;

    HMODULE hMods[1024];
    DWORD modBytesNeeded;
    std::wstring unsignedDlls;
    bool found = false;

    if (EnumProcessModules(hProc, hMods, sizeof(hMods), &modBytesNeeded)) {
        DWORD modCount = modBytesNeeded / sizeof(HMODULE);
        for (DWORD i = 0; i < modCount; i++) {
            wchar_t modPath[MAX_PATH] = L"";
            if (GetModuleFileNameExW(hProc, hMods[i], modPath, MAX_PATH) > 0) {
                std::wstring path(modPath);
                // Bo qua cac file he thong Windows chinh chu, chi kiem tra ky
                // ky ky (Windows tu ky moi file trong System32 nen se luon Valid,
                // nhung neu co DLL la o vi tri khac se lo ra o day)
                if (!IsFileSignatureValid(path)) {
                    found = true;
                    unsignedDlls += path + L"; ";
                }
            }
        }
    }
    CloseHandle(hProc);

    if (found) {
        r.sppsvcInjOk = false;
        r.sppsvcInjMsg = L"DLL khong chu ky nap vao sppsvc.exe (nghi ngo DLL injection): " + unsignedDlls;
        r.isCrack = true;
    }
}

// ==========================================
// GIAI DOAN 4B: KIEM TRA TOAN VEN BO NHO (In-memory tampering)
// Ba ky thuat nang cao: RWX khong file-backed, so sanh hash .text
// giua RAM va file dia, va module PE "la" ngoai su quan ly cua Loader.
// Ap dung cho danh sach tien trinh lien quan ban quyen ben duoi.
// ==========================================
static const std::vector<std::wstring> kMonitoredProcesses = {
    L"sppsvc.exe", L"osppsvc.exe", L"winword.exe"
};

// Tim tat ca PID co ten khop voi danh sach truyen vao
static std::vector<DWORD> FindPidsByNames(const std::vector<std::wstring>& names) {
    std::vector<DWORD> result;
    DWORD pids[2048], bytesReturned;
    if (!EnumProcesses(pids, sizeof(pids), &bytesReturned)) return result;
    DWORD count = bytesReturned / sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (pids[i] == 0) continue;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
        if (!hProc) continue;
        wchar_t exeName[MAX_PATH] = L"";
        if (GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH) > 0) {
            for (auto& n : names) {
                if (_wcsicmp(exeName, n.c_str()) == 0) { result.push_back(pids[i]); break; }
            }
        }
        CloseHandle(hProc);
    }
    return result;
}

// SHA-256 tren mot buffer, dung CNG/BCrypt (co san tu Windows Vista tro len)
static bool Sha256Buffer(const BYTE* data, DWORD len, std::vector<BYTE>& outHash) {
    if (len == 0) return false;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;
    outHash.assign(32, 0);

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            if (BCryptHashData(hHash, (PUCHAR)data, len, 0) == 0) {
                if (BCryptFinishHash(hHash, outHash.data(), 32, 0) == 0) ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

// Doc toan bo 1 file va tinh SHA-256, tra ve chuoi hex chu thuong (de so sanh
// truc tiep voi danh sach blacklist ma khong can transform chu hoa/thuong)
static std::wstring Sha256FileHex(const std::wstring& path) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return L"";

    LARGE_INTEGER size;
    if (!GetFileSizeEx(hFile, &size) || size.QuadPart <= 0 || size.QuadPart > 200LL * 1024 * 1024) {
        // Bo qua file qua lon (>200MB) - script/batch crack tool khong bao gio lon nhu vay
        CloseHandle(hFile);
        return L"";
    }

    std::vector<BYTE> buffer((size_t)size.QuadPart);
    DWORD bytesRead = 0;
    bool ok = ReadFile(hFile, buffer.data(), (DWORD)buffer.size(), &bytesRead, NULL) && bytesRead == buffer.size();
    CloseHandle(hFile);
    if (!ok) return L"";

    std::vector<BYTE> hash;
    if (!Sha256Buffer(buffer.data(), (DWORD)buffer.size(), hash)) return L"";

    wchar_t hex[65] = {0};
    for (int i = 0; i < 32; i++) swprintf(hex + i * 2, 3, L"%02x", hash[i]);
    return std::wstring(hex);
}

// ==========================================
// DANH SACH HASH SHA-256 CUA CAC SCRIPT KICH HOAT LAU DA BIET (hwid.cmd,
// ohook.bat, kms.bat, tsforge.bat) - nguon: bao cao phan tich file (dang
// VirusTotal "Basic properties"). Day la 4 hash "goc" da duoc gan nhan ro
// rang trong tai lieu goc.
//
// LUU Y: cac cong cu kich hoat lau nay thuong xuyen doi/tao lai script (repack)
// nen co RAT NHIEU bien the hash khac nhau theo thoi gian - danh sach cung
// (hardcode) 4 hash nay CHI bat duoc dung 4 file cu the do, khong bat duoc
// cac ban da sua doi. De mo rong, dung LoadExtraHashBlacklist() doc them hash
// tu file ngoai (moi dong 1 hash SHA-256, 64 ky tu hex) thay vi phai sua code
// va build lai moi lan co hash moi.
// ==========================================
static std::vector<std::wstring> g_HashBlacklist = {
    L"6828dcb2650fffde272b3af4a3c3ce1ca85130fd210232cb1f56c8299693ea2d", // hwid.cmd
    L"9c77ecce70a4c7161589dbbe20d9282a0b5071dba6260abb59ca35a765f475ef", // ohook.bat
    L"1d9ff5e5e43b05a1d6b31a5ccbcfcc43ef907ecba015b95ee301e98612cfcf97", // kms.bat
    L"23a619c0d64635a25aa64c978476bddc2d66bfaa09fe0fc51fc6e7764e0afbd9", // tsforge.bat
};

// Nap them hash tu file ngoai (neu co) - moi dong 1 hash SHA-256 64 ky tu hex,
// dong trong hoac bat dau bang '#' se bi bo qua. Cho phep cap nhat danh sach
// blacklist ma khong can sua code + build lai.
// Tra ve so hash MOI nap them duoc (0 neu khong tim thay file/file rong) -
// dung de bao cao ro rang cho nguoi dung thay duoc co dang dung file ngoai
// hay khong, thay vi im lang khong noi gi khien tuong la "khong hoat dong".
static int LoadExtraHashBlacklist(const std::wstring& path) {
    std::ifstream f(path.c_str(), std::ios::binary); // Doc nhi phan de tu xu ly BOM/encoding, tranh loi cua wifstream
    if (!f.is_open()) return 0;

    std::string raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    f.close();

    // Bo qua BOM UTF-8 (EF BB BF) neu co - Notepad tren Windows hay tu them
    // vao dau file, neu khong bo se lam hash dong dau tien bi sai (khong con
    // dung 64 ky tu hex nua) va bi loai bo mot cach am tham.
    size_t offset = 0;
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        offset = 3;
    }

    int loaded = 0;
    std::istringstream iss(raw.substr(offset));
    std::string lineA;
    while (std::getline(iss, lineA)) {
        size_t start = lineA.find_first_not_of(" \t\r\n");
        if (start == std::string::npos) continue;
        size_t end = lineA.find_last_not_of(" \t\r\n");
        lineA = lineA.substr(start, end - start + 1);

        if (lineA.empty() || lineA[0] == '#') continue;
        if (lineA.size() != 64) continue; // SHA-256 hex phai dung 64 ky tu

        bool validHex = true;
        for (char c : lineA) {
            if (!isxdigit((unsigned char)c)) { validHex = false; break; }
        }
        if (!validHex) continue;

        std::transform(lineA.begin(), lineA.end(), lineA.begin(), ::tolower);
        std::wstring wline(lineA.begin(), lineA.end());
        g_HashBlacklist.push_back(wline);
        loaded++;
    }
    return loaded;
}

// Quet cac thu muc "diem nong" (noi nguoi dung hay tai/chay script kich hoat
// lau: Downloads, Desktop, root C:\, Temp) tim file .bat/.cmd/.ps1 co hash
// SHA-256 khop voi blacklist. Khong quet toan bo o dia (vua cham vua de bao
// nham voi file nguoi dung tu viet).
void ScanMaliciousHashes(ScanResult& r) {
    // Thu ca 2 vi tri: canh file .exe (giong crack_signatures.txt, de nho hon)
    // VA C:\ProgramData\LicenseChecker\ (danh cho trien khai da nguoi dung/
    // khong can quyen ghi vao thu muc cai dat) - tranh nham lan ve viec dat
    // file o dau, la nguyen nhan pho bien khien tuong "hash khong hoat dong"
    // trong khi thuc ra file chi dang o sai vi tri.
    int loadedFromExeDir = LoadExtraHashBlacklist(GetExeDirectory() + L"\\extra_hashes.txt");
    int loadedFromProgramData = LoadExtraHashBlacklist(LR"(C:\ProgramData\LicenseChecker\extra_hashes.txt)");
    int totalLoaded = loadedFromExeDir + loadedFromProgramData;

    wchar_t userProfile[MAX_PATH] = L"";
    DWORD sz = GetEnvironmentVariableW(L"USERPROFILE", userProfile, MAX_PATH);
    std::wstring profile = (sz > 0) ? userProfile : L"";

    wchar_t tempPath[MAX_PATH] = L"";
    GetTempPathW(MAX_PATH, tempPath);

    std::vector<std::wstring> hotDirs;
    if (!profile.empty()) {
        hotDirs.push_back(profile + L"\\Downloads\\");
        hotDirs.push_back(profile + L"\\Desktop\\");
    }
    hotDirs.push_back(std::wstring(tempPath));
    hotDirs.push_back(LR"(C:\)"); // Khong de quy, chi quet file nam thang o goc o C:

    const wchar_t* extPatterns[] = { L"*.bat", L"*.cmd", L"*.ps1" };
    std::wstring findings;

    for (const auto& dir : hotDirs) {
        for (const wchar_t* ext : extPatterns) {
            std::wstring pattern = dir + ext;
            WIN32_FIND_DATAW fd;
            HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
            if (hFind == INVALID_HANDLE_VALUE) continue;

            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring fullPath = dir + fd.cFileName;
                std::wstring hashHex = Sha256FileHex(fullPath);
                if (hashHex.empty()) continue;

                for (const auto& bad : g_HashBlacklist) {
                    if (hashHex == bad) {
                        findings += fullPath + L" (SHA-256=" + hashHex + L"); ";
                        break;
                    }
                }
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }

    if (!findings.empty()) {
        r.maliciousHashOk = false;
        r.maliciousHashMsg = L"Phat hien file khop hash voi cong cu kich hoat lau da biet: " + findings;
        r.isCrack = true;
    } else if (totalLoaded > 0) {
        r.maliciousHashMsg = L"Da quet voi " + std::to_wstring(g_HashBlacklist.size()) + L" hash (co " +
                              std::to_wstring(totalLoaded) + L" hash tu file ngoai) - khong phat hien gi.";
    } else {
        r.maliciousHashMsg = L"Khong tim thay extra_hashes.txt (da thu ca thu muc .exe va C:\\ProgramData\\LicenseChecker\\) - "
                              L"chi dang dung " + std::to_wstring(g_HashBlacklist.size()) + L" hash mac dinh trong code.";
    }
}

// --- Quet keyword tai "diem nong" (targeted, khong quet toan bo o dia): log
// cai dat nang cao (setupact.log, setupapi.dev.log) va cac khoa Registry
// khoi dong (Run/RunOnce/Winlogon Userinit/Shell) tim ten cong cu kich hoat
// lau da biet. Chuan hoa ve chu thuong de tranh bi qua mat bang cach doi ten
// kieu chu hoa/thuong (VD: KMsPiCo, aUtOkMs). Day la tin hieu YEU (co the
// trung ten do trung hop hoac do file log cu), nen chi cong diem vao
// suspicionScore thay vi ket luan isCrack ngay.
void ScanTargetedKeywordHotspots(ScanResult& r) {
    static const std::vector<std::wstring> kKeywords = {
        L"kmspico", L"autokms", L"ohook", L"tsforge", L"massgrave",
        L"kms_vl_all", L"microsoft-activation-scripts", L"hwid activation"
    };

    int hitCount = 0;
    std::wstring findings;

    auto scanFile = [&](const std::wstring& path) {
        HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return;

        LARGE_INTEGER size;
        if (!GetFileSizeEx(hFile, &size) || size.QuadPart <= 0 || size.QuadPart > 50LL * 1024 * 1024) {
            CloseHandle(hFile);
            return; // Bo qua log qua lon (>50MB) de tranh cham
        }

        std::vector<char> buffer((size_t)size.QuadPart);
        DWORD bytesRead = 0;
        bool ok = ReadFile(hFile, buffer.data(), (DWORD)buffer.size(), &bytesRead, NULL) && bytesRead == buffer.size();
        CloseHandle(hFile);
        if (!ok) return;

        std::string content(buffer.begin(), buffer.end());
        std::transform(content.begin(), content.end(), content.begin(), ::tolower);

        for (const auto& kwWide : kKeywords) {
            std::string kw(kwWide.begin(), kwWide.end());
            if (content.find(kw) != std::string::npos) {
                hitCount++;
                findings += path + L" (chua tu khoa: " + kwWide + L"); ";
            }
        }
    };

    scanFile(LR"(C:\Windows\Panther\setupact.log)");
    scanFile(LR"(C:\Windows\inf\setupapi.dev.log)");

    // Cac khoa Registry khoi dong hay bi cong cu kich hoat lau dung de duy tri
    static const std::vector<std::pair<HKEY, std::wstring>> runKeys = {
        { HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\Run)" },
        { HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce)" },
        { HKEY_CURRENT_USER,  LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\Run)" },
        { HKEY_CURRENT_USER,  LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce)" },
    };
    for (const auto& rk : runKeys) {
        HKEY hKey;
        if (RegOpenKeyExW(rk.first, rk.second.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) continue;

        wchar_t valueName[16383];
        wchar_t valueData[16383];
        DWORD index = 0;
        while (true) {
            DWORD valueNameLen = 16383, valueDataLen = sizeof(valueData);
            DWORD type = 0;
            LSTATUS status = RegEnumValueW(hKey, index++, valueName, &valueNameLen, NULL, &type, (LPBYTE)valueData, &valueDataLen);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;

            std::wstring data(valueData);
            std::wstring lower = data;
            std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
            for (const auto& kw : kKeywords) {
                if (StrStrIW(lower.c_str(), kw.c_str())) {
                    hitCount++;
                    findings += L"Registry Run (" + std::wstring(valueName) + L"): " + data + L"; ";
                    break;
                }
            }
        }
        RegCloseKey(hKey);
    }

    // Winlogon Userinit/Shell - crack tool duy tri qua day co the danh dau
    // sua doi qua trinh dang nhap (nghiem trong hon Run binh thuong)
    HKEY hWinlogon;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon)", 0, KEY_READ | KEY_WOW64_64KEY, &hWinlogon) == ERROR_SUCCESS) {
        for (const wchar_t* valName : { L"Userinit", L"Shell" }) {
            wchar_t data[1024] = {0};
            DWORD dataLen = sizeof(data);
            DWORD type = 0;
            if (RegQueryValueExW(hWinlogon, valName, NULL, &type, (LPBYTE)data, &dataLen) == ERROR_SUCCESS) {
                std::wstring lower(data);
                std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                for (const auto& kw : kKeywords) {
                    if (StrStrIW(lower.c_str(), kw.c_str())) {
                        hitCount++;
                        findings += L"Winlogon " + std::wstring(valName) + L": " + std::wstring(data) + L"; ";
                        break;
                    }
                }
            }
        }
        RegCloseKey(hWinlogon);
    }

    if (hitCount > 0) {
        r.targetedKeywordOk = false;
        r.targetedKeywordMsg = L"Phat hien " + std::to_wstring(hitCount) + L" tu khoa nghi van tai cac diem nong: " + findings;
        // Khong ep isCrack=true o day - day la tin hieu YEU, chi cong diem
        // vao suspicionScore (xem ComputeSuspicionScore), tranh bao nham
        // tren log cai dat cu hoac trung hop ten bien/thu muc.
    }
}

// --- 1. Quet vung nho RWX khong file-backed (nghi shellcode / code chay "chui") ---
void ScanRWXMemory(ScanResult& r) {
    std::vector<DWORD> pids = g_ProcessCache.GetAllMonitoredPids(); // TOI UU: lay tu cache, khong goi lai EnumProcesses
    std::wstring findings;

    for (DWORD pid : pids) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;

        wchar_t exeName[MAX_PATH] = L"";
        GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH);
        if (IsSensitiveSystemProcess(exeName)) { CloseHandle(hProc); continue; }

        SYSTEM_INFO si; GetSystemInfo(&si);
        BYTE* addr = (BYTE*)si.lpMinimumApplicationAddress;
        BYTE* maxAddr = (BYTE*)si.lpMaximumApplicationAddress;

        MEMORY_BASIC_INFORMATION mbi;
        while (addr < maxAddr && VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.RegionSize == 0) break;

            if (mbi.State == MEM_COMMIT && mbi.Protect == PAGE_EXECUTE_READWRITE) {
                wchar_t mappedFile[MAX_PATH] = L"";
                DWORD mappedLen = GetMappedFileNameW(hProc, mbi.BaseAddress, mappedFile, MAX_PATH);
                if (mappedLen == 0) {
                    // Thuc thi + ghi duoc, nhung khong anh xa toi bat ky file nao tren dia
                    wchar_t buf[256];
                    swprintf(buf, 256, L"%s (PID %lu) tai 0x%p, kich thuoc 0x%zx; ",
                             exeName, pid, mbi.BaseAddress, (size_t)mbi.RegionSize);
                    findings += buf;
                }
            }
            addr = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        }
        CloseHandle(hProc);
    }

    if (!findings.empty()) {
        r.rwxOk = false;
        r.rwxMsg = L"Vung nho RWX khong file-backed (nghi shellcode/patch in-memory): " + findings;
        r.isCrack = true;
    }
}

// --- 2. So sanh hash code section (.text): RAM vs File tren dia ---
struct PeTextSection {
    bool ok = false;
    DWORD rva = 0;
    DWORD virtualSize = 0;
    DWORD rawOffset = 0;
    DWORD rawSize = 0;
};

// Doc header PE truc tiep tu file de lay vi tri section ".text" (khong dung
// LoadLibrary de tranh nap thuc thi file khong tin cay vao tien trinh cua ta)
static PeTextSection GetTextSectionFromFile(const std::wstring& path) {
    PeTextSection info;
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return info;

    IMAGE_DOS_HEADER dos;
    DWORD read = 0;
    if (!ReadFile(hFile, &dos, sizeof(dos), &read, NULL) || read != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        CloseHandle(hFile); return info;
    }
    if (SetFilePointer(hFile, dos.e_lfanew, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) { CloseHandle(hFile); return info; }

    DWORD ntSig = 0;
    if (!ReadFile(hFile, &ntSig, sizeof(ntSig), &read, NULL) || ntSig != IMAGE_NT_SIGNATURE) { CloseHandle(hFile); return info; }

    IMAGE_FILE_HEADER fileHeader;
    if (!ReadFile(hFile, &fileHeader, sizeof(fileHeader), &read, NULL) || read != sizeof(fileHeader)) { CloseHandle(hFile); return info; }

    // Bo qua Optional Header (khac nhau giua PE32/PE32+) roi nhay thang toi bang section
    SetFilePointer(hFile, fileHeader.SizeOfOptionalHeader, NULL, FILE_CURRENT);

    for (WORD i = 0; i < fileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER sec;
        if (!ReadFile(hFile, &sec, sizeof(sec), &read, NULL) || read != sizeof(sec)) break;
        if (memcmp(sec.Name, ".text", 5) == 0) {
            info.rva = sec.VirtualAddress;
            info.virtualSize = sec.Misc.VirtualSize;
            info.rawOffset = sec.PointerToRawData;
            info.rawSize = sec.SizeOfRawData;
            info.ok = (info.rawSize > 0);
            break;
        }
    }
    CloseHandle(hFile);
    return info;
}

void ScanMemoryDiskHash(ScanResult& r) {
    std::vector<DWORD> pids = g_ProcessCache.GetAllMonitoredPids(); // TOI UU: lay tu cache, khong goi lai EnumProcesses
    std::wstring findings;

    for (DWORD pid : pids) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;

        HMODULE hMods[1024];
        DWORD needed = 0;
        if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &needed, LIST_MODULES_ALL)) {
            DWORD modCount = needed / sizeof(HMODULE);
            for (DWORD i = 0; i < modCount; i++) {
                wchar_t modPath[MAX_PATH] = L"";
                if (GetModuleFileNameExW(hProc, hMods[i], modPath, MAX_PATH) == 0) continue;
                std::wstring path(modPath);

                // Chi kiem tra cac module loi lien quan truc tiep den ban quyen,
                // de giam false-positive va thoi gian quet
                std::wstring lower = path;
                std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                bool relevant = lower.find(L"sppsvc.exe") != std::wstring::npos ||
                                lower.find(L"osppsvc.exe") != std::wstring::npos ||
                                lower.find(L"winword.exe") != std::wstring::npos ||
                                lower.find(L"slc.dll") != std::wstring::npos ||
                                lower.find(L"sppc.dll") != std::wstring::npos ||
                                lower.find(L"sppobjs.dll") != std::wstring::npos ||
                                lower.find(L"sppcomapi.dll") != std::wstring::npos ||
                                lower.find(L"sppcommdlg.dll") != std::wstring::npos;
                if (!relevant) continue;

                PeTextSection sec = GetTextSectionFromFile(path);
                if (!sec.ok) continue;

                std::vector<BYTE> diskBytes(sec.rawSize);
                HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile == INVALID_HANDLE_VALUE) continue;
                SetFilePointer(hFile, sec.rawOffset, NULL, FILE_BEGIN);
                DWORD readBytes = 0;
                bool readOk = ReadFile(hFile, diskBytes.data(), sec.rawSize, &readBytes, NULL) && readBytes == sec.rawSize;
                CloseHandle(hFile);
                if (!readOk) continue;

                DWORD readLen = std::min(sec.rawSize, sec.virtualSize);
                if (readLen == 0) continue;
                std::vector<BYTE> memBytes(readLen);
                SIZE_T bytesRead = 0;
                BYTE* base = (BYTE*)hMods[i] + sec.rva;
                if (!SafeReadProcessMemory(hProc, base, memBytes.data(), readLen, &bytesRead) || bytesRead != readLen) continue;

                std::vector<BYTE> hashDisk, hashMem;
                if (!Sha256Buffer(diskBytes.data(), readLen, hashDisk)) continue;
                if (!Sha256Buffer(memBytes.data(), readLen, hashMem)) continue;

                if (hashDisk != hashMem) {
                    findings += path + L" (PID " + std::to_wstring(pid) + L"); ";
                }
            }
        }
        CloseHandle(hProc);
    }

    if (!findings.empty()) {
        r.memHashOk = false;
        r.memHashMsg = L"Hash code section (.text) trong RAM khac voi file tren dia (nghi patch runtime): " + findings;
        r.isCrack = true;
    }
}

// --- 3. Tim module PE "la" (khong nam trong danh sach Windows Loader quan ly) ---
// --- TOI UU: gop 3 luot duyet bo nho (RWX-khong-file-backed, module PE la,
// pattern signature) thanh 1 luot VirtualQueryEx duy nhat cho moi tien trinh.
// Truoc day 3 ham rieng (ScanRWXMemory, ScanOrphanedModules, ScanRwxPatternMatch)
// moi ham tu duyet toan bo dia chi ao cua CUNG mot tien trinh - lang phi vi
// VirtualQueryEx tren toan bo address space (~128TB tren x64) khong re, lam
// 3 lan lien tiep cho cung 1 du lieu khong doi la du thua.
// Ham tien ich: tim chuoi byte trong buffer (pattern matching don gian)
bool FindBytePattern(const std::vector<BYTE>& data, const std::vector<BYTE>& pattern) {
    if (pattern.empty() || data.size() < pattern.size()) return false;
    for (size_t i = 0; i <= data.size() - pattern.size(); ++i) {
        bool found = true;
        for (size_t j = 0; j < pattern.size(); ++j) {
            if (data[i + j] != pattern[j]) { found = false; break; }
        }
        if (found) return true;
    }
    return false;
}

void UnifiedMemoryRegionScan(ScanResult& r) {
    std::vector<DWORD> pids = g_ProcessCache.GetAllMonitoredPids();

    std::wstring rwxFindings, orphanFindings, patternFindings;

    struct MalwareSignature { std::wstring name; std::vector<BYTE> pattern; };
    std::vector<MalwareSignature> signatures = {
        // Cac pattern duoi day la VI DU, thay bang chu ky thuc te da xac minh
        { L"Example_Pattern_Placeholder", {0x90, 0x90, 0x90, 0x90, 0xE9} },
    };

    for (DWORD pid : pids) {
        ScopedHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
        if (!hProc) continue;

        wchar_t exeName[MAX_PATH] = L"";
        GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH);
        if (IsSensitiveSystemProcess(exeName)) continue;

        // Danh sach module hop le (dung chung cho phan kiem tra "module la")
        HMODULE hMods[1024];
        DWORD needed = 0;
        std::vector<BYTE*> knownBases;
        if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &needed, LIST_MODULES_ALL)) {
            DWORD modCount = needed / sizeof(HMODULE);
            for (DWORD i = 0; i < modCount; i++) knownBases.push_back((BYTE*)hMods[i]);
        }

        SYSTEM_INFO si; GetSystemInfo(&si);
        BYTE* addr = (BYTE*)si.lpMinimumApplicationAddress;
        BYTE* maxAddr = (BYTE*)si.lpMaximumApplicationAddress;
        int regionsScanned = 0;
        const int MAX_REGIONS = 20000; // Gioi han an toan, tranh treo tren tien trinh co address space qua phan manh

        MEMORY_BASIC_INFORMATION mbi;
        while (addr < maxAddr && regionsScanned++ < MAX_REGIONS &&
               VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.RegionSize == 0) break;

            if (mbi.State == MEM_COMMIT) {
                bool isExec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                bool isRWX = (mbi.Protect == PAGE_EXECUTE_READWRITE);

                // 1. RWX khong file-backed (nghi shellcode/patch in-memory)
                if (isRWX) {
                    wchar_t mappedFile[MAX_PATH] = L"";
                    if (GetMappedFileNameW(hProc, mbi.BaseAddress, mappedFile, MAX_PATH) == 0) {
                        wchar_t buf[256];
                        swprintf(buf, 256, L"%s (PID %lu) tai 0x%p, kich thuoc 0x%zx; ",
                                 exeName, pid, mbi.BaseAddress, (size_t)mbi.RegionSize);
                        rwxFindings += buf;
                    }
                }

                // 2. Module PE "la" ngoai danh sach Windows Loader
                if (isExec) {
                    WORD magic = 0;
                    SIZE_T bytesRead = 0;
                    if (SafeReadProcessMemory(hProc, mbi.BaseAddress, &magic, sizeof(magic), &bytesRead) &&
                        bytesRead == sizeof(magic) && magic == IMAGE_DOS_SIGNATURE) {
                        bool known = false;
                        for (auto* kb : knownBases) {
                            if (kb == (BYTE*)mbi.AllocationBase || kb == (BYTE*)mbi.BaseAddress) { known = true; break; }
                        }
                        if (!known) {
                            wchar_t buf[256];
                            swprintf(buf, 256, L"%s (PID %lu): module la tai 0x%p (ngoai danh sach Loader); ",
                                     exeName, pid, mbi.BaseAddress);
                            orphanFindings += buf;
                        }
                    }
                }

                // 3. Pattern/Signature (chi trong vung RWX, gioi han kich thuoc doc)
                if (isRWX && !signatures.empty() && mbi.RegionSize < 50 * 1024 * 1024) {
                    std::vector<BYTE> buffer(mbi.RegionSize);
                    SIZE_T bytesRead = 0;
                    if (SafeReadProcessMemory(hProc, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead) && bytesRead > 0) {
                        buffer.resize(bytesRead);
                        for (const auto& sig : signatures) {
                            if (FindBytePattern(buffer, sig.pattern)) {
                                wchar_t buf[256];
                                swprintf(buf, 256, L"[%s PID %lu]: Pattern %ls tai vung nho RWX; ", exeName, pid, sig.name.c_str());
                                patternFindings += buf;
                            }
                        }
                    }
                }
            }
            addr = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        }
    } // hProc tu dong dong tai day (ScopedHandle)

    if (!rwxFindings.empty()) {
        r.rwxOk = false;
        r.rwxMsg = L"Vung nho RWX khong file-backed (nghi shellcode/patch in-memory): " + rwxFindings;
        r.isCrack = true;
    }
    if (!orphanFindings.empty()) {
        r.orphanOk = false;
        r.orphanMsg = L"Phat hien module PE 'la' ngoai su quan ly cua Windows Loader (nghi Reflective DLL Injection): " + orphanFindings;
        r.isCrack = true;
    }
    if (!patternFindings.empty()) {
        r.rwxPatternOk = false;
        r.rwxPatternMsg = L"Phat hien pattern nghi ngo trong vung nho RWX: " + patternFindings;
        r.isCrack = true;
    }
}

// --- Kiem tra Inline API Hooking tren cac ham xac thuc chu ky so ---
// Ky thuat: DLL he thong (wintrust.dll, crypt32.dll) duoc nap o CUNG dia chi
// tren moi tien trinh (do ASLR chia se image co san trong he thong), nen dia
// chi ham lay tu chinh tool nay khop voi dia chi trong tien trinh muc tieu.
// Neu byte dau cua ham la E9 (JMP rel32) hoac FF 25 (JMP indirect) thay vi
// prologue that, do la bang chung truc tiep tien trinh do bi patch runtime
// de luon tra ve "chu ky hop le" gia - ky thuat Ohook/TSForge hay dung.
void ScanApiHooking(ScanResult& r) {
    std::vector<DWORD> pids = g_ProcessCache.GetAllMonitoredPids(); // TOI UU: lay tu cache, khong goi lai EnumProcesses
    std::wstring findings;

    HMODULE hWinTrust = LoadLibraryW(L"wintrust.dll");
    HMODULE hCrypt32 = LoadLibraryW(L"crypt32.dll");

    struct ApiTarget { HMODULE hMod; const char* funcName; };
    std::vector<ApiTarget> apiList = {
        { hWinTrust, "WinVerifyTrust" },
        { hWinTrust, "WinVerifyTrustEx" },
        { hCrypt32, "CryptVerifySignatureW" }
    };

    for (DWORD pid : pids) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;

        wchar_t exeName[MAX_PATH] = L"";
        GetModuleBaseNameW(hProc, NULL, exeName, MAX_PATH);
        if (IsSensitiveSystemProcess(exeName)) { CloseHandle(hProc); continue; }

        for (const auto& api : apiList) {
            if (!api.hMod) continue;
            FARPROC localAddr = GetProcAddress(api.hMod, api.funcName);
            if (!localAddr) continue;

            BYTE buffer[8] = { 0 };
            SIZE_T bytesRead = 0;
            if (SafeReadProcessMemory(hProc, (LPCVOID)localAddr, buffer, sizeof(buffer), &bytesRead) && bytesRead >= 2) {
                bool isHooked = (buffer[0] == 0xE9) || (buffer[0] == 0xFF && buffer[1] == 0x25);
                if (isHooked) {
                    wchar_t buf[256];
                    swprintf(buf, 256, L"%s (PID %lu): API %hs bi can thiep; ", exeName, pid, api.funcName);
                    findings += buf;
                }
            }
        }
        CloseHandle(hProc);
    }

    if (hWinTrust) FreeLibrary(hWinTrust);
    if (hCrypt32) FreeLibrary(hCrypt32);

    if (!findings.empty()) {
        r.apiHookOk = false;
        r.apiHookMsg = L"Phat hien API Hooking In-Memory (co the qua mat kiem tra chu ky so): " + findings;
        r.isCrack = true;
    }
}

// --- Quet Pattern (Signature) trong vung nho RWX ---
// LUU Y: da duoc gop vao UnifiedMemoryRegionScan() o tren, giu comment lai
// de tham khao ve gioi han cua ky thuat pattern-matching nay: cac hex pattern
// CHI LA VI DU MINH HOA cho khung quet, KHONG PHAI chu ky da xac minh cua bat
// ky malware/crack tool thuc te nao. Can tu thay the bang chuoi byte da xac
// nhan tu phan tich thuc te (vi du qua Ghidra) de giam false positive/negative.

// --- Phan tich hanh vi Task Scheduler theo Action/Arguments (khong chi ten) ---
// Khac voi ScanScheduledTasks (chi so ten task - de bi qua mat neu doi ten),
// ham nay doc thang duong dan thuc thi + tham so cua tung task de tim dau
// hieu: chay powershell/cmd voi co an/bypass/base64, hoac thuc thi tu Temp/
// ProgramData ma noi dung lien quan kms/spp.
void CheckFolderForActionHeuristics(ITaskFolder* pFolder, std::wstring& findings, int depth) {
    if (depth > 10 || !pFolder) return;

    IRegisteredTaskCollection* pTaskCollection = nullptr;
    if (SUCCEEDED(pFolder->GetTasks(TASK_ENUM_HIDDEN, &pTaskCollection)) && pTaskCollection) {
        LONG numTasks = 0;
        pTaskCollection->get_Count(&numTasks);

        for (LONG i = 1; i <= numTasks; i++) {
            IRegisteredTask* pTask = nullptr;
            VARIANT vtIndex; VariantInit(&vtIndex); vtIndex.vt = VT_I4; vtIndex.lVal = i;

            if (SUCCEEDED(pTaskCollection->get_Item(vtIndex, &pTask)) && pTask) {
                BSTR taskName = nullptr;
                pTask->get_Name(&taskName);

                ITaskDefinition* pDef = nullptr;
                pTask->get_Definition(&pDef);
                if (pDef) {
                    IActionCollection* pActions = nullptr;
                    pDef->get_Actions(&pActions);
                    if (pActions) {
                        LONG numActions = 0;
                        pActions->get_Count(&numActions);

                        for (LONG j = 1; j <= numActions; j++) {
                            IAction* pAction = nullptr;
                            pActions->get_Item(j, &pAction);
                            if (pAction) {
                                TASK_ACTION_TYPE actionType;
                                pAction->get_Type(&actionType);

                                if (actionType == TASK_ACTION_EXEC) {
                                    IExecAction* pExecAction = nullptr;
                                    pAction->QueryInterface(IID_IExecAction, (void**)&pExecAction);
                                    if (pExecAction) {
                                        BSTR path = nullptr, args = nullptr;
                                        pExecAction->get_Path(&path);
                                        pExecAction->get_Arguments(&args);

                                        std::wstring wPath = path ? path : L"";
                                        std::wstring wArgs = args ? args : L"";
                                        std::wstring lowerPath = wPath, lowerArgs = wArgs;
                                        std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::towlower);
                                        std::transform(lowerArgs.begin(), lowerArgs.end(), lowerArgs.begin(), ::towlower);

                                        bool isSuspicious = false;
                                        if (lowerPath.find(L"powershell") != std::wstring::npos || lowerPath.find(L"cmd.exe") != std::wstring::npos) {
                                            if (lowerArgs.find(L"bypass") != std::wstring::npos ||
                                                lowerArgs.find(L"hidden") != std::wstring::npos ||
                                                lowerArgs.find(L"-enc") != std::wstring::npos ||
                                                lowerArgs.find(L"kms") != std::wstring::npos) {
                                                isSuspicious = true;
                                            }
                                        } else if ((lowerPath.find(L"\\temp\\") != std::wstring::npos || lowerPath.find(L"\\programdata\\") != std::wstring::npos) &&
                                                   (lowerPath.find(L"kms") != std::wstring::npos || lowerPath.find(L"spp") != std::wstring::npos)) {
                                            isSuspicious = true;
                                        }

                                        if (isSuspicious) {
                                            std::wstring tName = taskName ? taskName : L"Unknown";
                                            findings += L"Task [" + tName + L"] thuc thi: " + wPath + L" " + wArgs + L"; ";
                                        }

                                        if (path) SysFreeString(path);
                                        if (args) SysFreeString(args);
                                        pExecAction->Release();
                                    }
                                }
                                pAction->Release();
                            }
                        }
                        pActions->Release();
                    }
                    pDef->Release();
                }
                if (taskName) SysFreeString(taskName);
                pTask->Release();
            }
        }
        pTaskCollection->Release();
    }

    ITaskFolderCollection* pSubFolders = nullptr;
    if (SUCCEEDED(pFolder->GetFolders(0, &pSubFolders)) && pSubFolders) {
        LONG numFolders = 0;
        pSubFolders->get_Count(&numFolders);
        for (LONG i = 1; i <= numFolders; i++) {
            ITaskFolder* pSubFolder = nullptr;
            VARIANT vtIndex; VariantInit(&vtIndex); vtIndex.vt = VT_I4; vtIndex.lVal = i;
            if (SUCCEEDED(pSubFolders->get_Item(vtIndex, &pSubFolder)) && pSubFolder) {
                CheckFolderForActionHeuristics(pSubFolder, findings, depth + 1);
                pSubFolder->Release();
            }
        }
        pSubFolders->Release();
    }
}

void ScanTaskHeuristics(ScanResult& r) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return;

    ITaskService* pService = nullptr;
    hr = CoCreateInstance(CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, IID_ITaskService, (void**)&pService);
    if (SUCCEEDED(hr) && pService) {
        VARIANT vtEmpty; VariantInit(&vtEmpty);
        hr = pService->Connect(vtEmpty, vtEmpty, vtEmpty, vtEmpty);
        if (SUCCEEDED(hr)) {
            ITaskFolder* pRootFolder = nullptr;
            BSTR rootPath = SysAllocString(L"\\");
            hr = pService->GetFolder(rootPath, &pRootFolder);
            SysFreeString(rootPath);

            if (SUCCEEDED(hr) && pRootFolder) {
                std::wstring findings;
                CheckFolderForActionHeuristics(pRootFolder, findings, 0);
                pRootFolder->Release();

                if (!findings.empty()) {
                    r.taskHeuristicOk = false;
                    r.taskHeuristicMsg = L"Hanh vi Task dang ngo (chay an/bypass/tu Temp): " + findings;
                    r.isCrack = true;
                }
            }
        }
        pService->Release();
    }
    if (needUninit) CoUninitialize();
}

// --- Kiem tra Software Licensing API (SLC) truc tiep + doi chieu KMS/Domain ---
// Goi thang SLIsGenuineLocal (thay vi qua WMI, kho bi "noi doi" hon mot chut
// vi khong phu thuoc winmgmt.exe), ket hop kiem tra: neu may KHONG join
// Domain cong ty ma lai dang dung KMS host (dac biet la KMS host tro ve
// localhost), do la dau hieu ro rang cua crack.
void ScanSlcAndKmsBehavior(ScanResult& r) {
    std::wstring findings;

    HMODULE hSlwga = LoadLibraryW(L"slwga.dll");
    if (hSlwga) {
        typedef HRESULT(WINAPI* pSLIsGenuineLocal)(const GUID*, UINT*, void*);
        auto SLIsGenuineLocal = reinterpret_cast<pSLIsGenuineLocal>(GetProcAddress(hSlwga, "SLIsGenuineLocal"));

        if (SLIsGenuineLocal) {
            const GUID WINDOWS_SLID = { 0x55c92734, 0xd682, 0x4d71, { 0x98,0x3e, 0xd6,0xec,0x3f,0x16,0x05,0x9f } };
            UINT genuineState = 0;
            if (SUCCEEDED(SLIsGenuineLocal(&WINDOWS_SLID, &genuineState, NULL))) {
                if (genuineState != 0) {
                    findings += L"[API] SLIsGenuineLocal bao Windows KHONG Genuine; ";
                }
            }
        }
        FreeLibrary(hSlwga);
    }

    bool isDomainJoined = false;
    LPWSTR nameBuffer = nullptr;
    NETSETUP_JOIN_STATUS bufferType;
    if (NetGetJoinInformation(NULL, &nameBuffer, &bufferType) == NERR_Success) {
        if (bufferType == NetSetupDomainName) isDomainJoined = true;
        if (nameBuffer) NetApiBufferFree(nameBuffer);
    }

    std::wstring kmsHost = GetRegistryString(
        HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform)",
        L"KeyManagementServiceName"
    );
    if (kmsHost != L"Unknown" && !kmsHost.empty()) {
        std::wstring lowerHost = kmsHost;
        std::transform(lowerHost.begin(), lowerHost.end(), lowerHost.begin(), ::towlower);

        if (lowerHost.find(L"127.0.0.1") != std::wstring::npos || lowerHost.find(L"0.0.0.0") != std::wstring::npos ||
            lowerHost.find(L"localhost") != std::wstring::npos) {
            findings += L"[KMS] May chu KMS ao (Emulator): " + kmsHost + L"; ";
        } else if (!isDomainJoined) {
            findings += L"[KMS] May ca nhan (khong Domain) nhung dung Volume License KMS: " + kmsHost + L"; ";
        }
    }

    if (!findings.empty()) {
        r.slcLicensingOk = false;
        r.slcLicensingMsg = findings;
        r.isCrack = true;
    }
}


// --- Integrity Check: doc TOAN BO export cua sppcomapi.dll trong RAM cua ---
// --- sppsvc.exe dang chay, so voi ban doc rieng file tren dia ---
// Khac voi ScanApiHooking (chi kiem tra 1-2 ham cu the nhu WinVerifyTrust),
// ham nay quet HET moi ham export cua sppcomapi.dll - toan dien hon vi
// khong can biet truoc ten ham noi bo nao (vd SppAccessCheck co the khong
// phai export cong khai nen GetProcAddress se khong lay duoc dia chi cua no).
std::vector<std::pair<std::string, DWORD>> GetExportedFunctionsRVA(HMODULE hModule) {
    std::vector<std::pair<std::string, DWORD>> result;
    BYTE* base = reinterpret_cast<BYTE*>(hModule);

    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return result;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return result;

    DWORD exportRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (exportRVA == 0 || exportSize == 0) return result;

    auto exportDir = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + exportRVA);
    auto names = reinterpret_cast<DWORD*>(base + exportDir->AddressOfNames);
    auto ordinals = reinterpret_cast<WORD*>(base + exportDir->AddressOfNameOrdinals);
    auto functions = reinterpret_cast<DWORD*>(base + exportDir->AddressOfFunctions);

    for (DWORD i = 0; i < exportDir->NumberOfNames; i++) {
        const char* name = reinterpret_cast<const char*>(base + names[i]);
        WORD ord = ordinals[i];
        DWORD funcRVA = functions[ord];
        result.push_back({ std::string(name), funcRVA });
    }
    return result;
}

void ScanMemoryIntegrity(ScanResult& r) {
    auto pids = FindPidsByNames({ L"sppsvc.exe" });
    if (pids.empty()) return; // Service khong chay - bo qua, khong tinh la loi

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[0]);
    if (!hProc) return;

    HMODULE hMods[1024];
    DWORD modBytesNeeded;
    HMODULE remoteModule = NULL;
    wchar_t remoteDllPath[MAX_PATH] = L"";

    if (EnumProcessModules(hProc, hMods, sizeof(hMods), &modBytesNeeded)) {
        DWORD modCount = modBytesNeeded / sizeof(HMODULE);
        for (DWORD i = 0; i < modCount; i++) {
            wchar_t modName[MAX_PATH] = L"";
            if (GetModuleBaseNameW(hProc, hMods[i], modName, MAX_PATH) > 0 && _wcsicmp(modName, L"sppcomapi.dll") == 0) {
                remoteModule = hMods[i];
                GetModuleFileNameExW(hProc, hMods[i], remoteDllPath, MAX_PATH);
                break;
            }
        }
    }
    if (!remoteModule) { CloseHandle(hProc); return; }

    // Nap CUNG FILE do o local chi de doc export table (khong chay DllMain
    // nho co DONT_RESOLVE_DLL_REFERENCES) - khong lien quan gi den tien
    // trinh dang chay, chi dung de lay danh sach RVA cac ham export.
    HMODULE hLocal = LoadLibraryExW(remoteDllPath, NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hLocal) { CloseHandle(hProc); return; }

    auto exports = GetExportedFunctionsRVA(hLocal);
    FreeLibrary(hLocal);

    std::wstring hookedFuncs;
    bool found = false;
    int checkedCount = 0;

    for (auto& exp : exports) {
        if (checkedCount++ > 200) break; // Gioi han de tranh qua cham

        BYTE* remoteAddr = reinterpret_cast<BYTE*>(remoteModule) + exp.second;
        BYTE buffer[8] = { 0 };
        SIZE_T bytesRead = 0;
        if (SafeReadProcessMemory(hProc, remoteAddr, buffer, sizeof(buffer), &bytesRead) && bytesRead >= 2) {
            bool isHooked = (buffer[0] == 0xE9) || (buffer[0] == 0xFF && buffer[1] == 0x25);
            if (isHooked) {
                found = true;
                std::wstring wname(exp.first.begin(), exp.first.end());
                hookedFuncs += wname + L"; ";
            }
        }
    }
    CloseHandle(hProc);

    if (found) {
        r.memHookOk = false;
        r.memHookMsg = L"Phat hien inline hook (JMP patch runtime) tren ham export sppcomapi.dll: " + hookedFuncs;
        r.isCrack = true;
    }
}

// --- Quet Event Log (Security, Event ID 4688 - Process Creation) tim dau vet ---
// --- cua phuong phap HWID crack (MAS): gatherosstate.exe chay tu thu muc Temp ---
// Luu y: can bat "Audit Process Creation" (auditpol) va chay Administrator thi
// kenh Security moi co du lieu 4688; neu khong co quyen/khong bat audit, ham
// nay se im lang bo qua (khong tinh la loi cua he thong).
void ScanHWIDTrace(ScanResult& r) {
    EVT_HANDLE hResults = EvtQuery(NULL, L"Security", L"*[System[(EventID=4688)]]", EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hResults) return; // Khong co quyen doc Security log, hoac audit chua bat - bo qua

    const DWORD BATCH = 10;
    EVT_HANDLE events[BATCH];
    DWORD returned = 0;
    bool found = false;
    int scanned = 0;
    const int MAX_SCAN = 5000; // Gioi han de tranh treo may voi log qua lon

    while (!found && scanned < MAX_SCAN && EvtNext(hResults, BATCH, events, INFINITE, 0, &returned)) {
        for (DWORD i = 0; i < returned; i++) {
            scanned++;
            DWORD bufferUsed = 0, propertyCount = 0;
            EvtRender(NULL, events[i], EvtRenderEventXml, 0, NULL, &bufferUsed, &propertyCount);
            if (bufferUsed > 0) {
                std::vector<wchar_t> buffer(bufferUsed / sizeof(wchar_t) + 1);
                if (EvtRender(NULL, events[i], EvtRenderEventXml, bufferUsed, buffer.data(), &bufferUsed, &propertyCount)) {
                    std::wstring xml(buffer.data());
                    std::wstring lower = xml;
                    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

                    if (lower.find(L"gatherosstate.exe") != std::wstring::npos) {
                        if (lower.find(L"\\temp\\") != std::wstring::npos ||
                            lower.find(L"\\appdata\\local\\temp") != std::wstring::npos) {
                            found = true;
                        }
                    }
                }
            }
            EvtClose(events[i]);
        }
        if (found) break;
    }
    EvtClose(hResults);

    if (found) {
        r.hwidTraceOk = false;
        r.hwidTraceMsg = L"Phat hien gatherosstate.exe duoc chay tu thu muc Temp trong Security log (dau hieu HWID crack cua MAS).";
        r.isCrack = true;
    }
}

// --- Quet ZeroCID va giay phep ESU bat thuong qua WMI (SoftwareLicensingProduct) ---
// Gop chung 1 truy van vi ca hai deu doc tu cung mot class WMI.
void ScanTSforgeWMI(ScanResult& r) {
    // LUU Y: danh sach ZeroCID blacklist duoc de TRONG co chu dich. Cac chuoi
    // vi du trong tai lieu goc (VD mot doan hex ngan 8 ky tu) qua ngan de lam
    // signature dang tin cay - dung substring-match voi chuoi ngan se khop
    // nham voi rat nhieu CID that. Chi nen dien vao day khi co CID gia da
    // duoc xac minh cu the (day du, khong rut gon).
    std::vector<std::wstring> cidBlacklist = {
        // VD: cidBlacklist.push_back(L"<CID gia da xac minh, du 32+ ky tu>");
    };

    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = nullptr;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hres) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hres = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);

        if (SUCCEEDED(hres) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
            BSTR bstrLang = SysAllocString(L"WQL");

            bool isDomainJoined = false;
            IEnumWbemClassObject* pEnumDomain = nullptr;
            BSTR bstrQueryDomain = SysAllocString(L"SELECT PartOfDomain FROM Win32_ComputerSystem");
            if (SUCCEEDED(pSvc->ExecQuery(bstrLang, bstrQueryDomain, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumDomain))) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                if (SUCCEEDED(pEnumDomain->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vt; VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(L"PartOfDomain", 0, &vt, 0, 0)) && vt.vt == VT_BOOL) {
                        isDomainJoined = (vt.boolVal != VARIANT_FALSE);
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnumDomain->Release();
            }
            SysFreeString(bstrQueryDomain);

            IEnumWbemClassObject* pEnumLic = nullptr;
            BSTR bstrQueryLic = SysAllocString(L"SELECT Name, Description, OfflineInstallationId FROM SoftwareLicensingProduct WHERE LicenseStatus = 1");
            if (SUCCEEDED(pSvc->ExecQuery(bstrLang, bstrQueryLic, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumLic))) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                while (SUCCEEDED(pEnumLic->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vtName, vtDesc, vtCID;
                    VariantInit(&vtName); VariantInit(&vtDesc); VariantInit(&vtCID);
                    pObj->Get(L"Name", 0, &vtName, 0, 0);
                    pObj->Get(L"Description", 0, &vtDesc, 0, 0);
                    pObj->Get(L"OfflineInstallationId", 0, &vtCID, 0, 0);

                    std::wstring nameStr = (vtName.vt == VT_BSTR && vtName.bstrVal) ? vtName.bstrVal : L"";
                    std::wstring descStr = (vtDesc.vt == VT_BSTR && vtDesc.bstrVal) ? vtDesc.bstrVal : L"";
                    std::wstring cidStr  = (vtCID.vt  == VT_BSTR && vtCID.bstrVal)  ? vtCID.bstrVal  : L"";
                    std::transform(nameStr.begin(), nameStr.end(), nameStr.begin(), ::towlower);
                    std::transform(descStr.begin(), descStr.end(), descStr.begin(), ::towlower);

                    if (!cidStr.empty()) {
                        for (const auto& badCid : cidBlacklist) {
                            if (cidStr.find(badCid) != std::wstring::npos) {
                                r.zeroCidOk = false;
                                r.zeroCidMsg = L"Phat hien ZeroCID trong blacklist: " + cidStr;
                                r.isCrack = true;
                                break;
                            }
                        }
                    }

                    if (nameStr.find(L"esu") != std::wstring::npos || descStr.find(L"extended security") != std::wstring::npos) {
                        if (!isDomainJoined) {
                            r.esuOk = false;
                            r.esuMsg = L"Phat hien giay phep ESU (Extended Security Updates) tren may ca nhan khong Domain. Nghi TSforge bypass.";
                            r.isCrack = true;
                        }
                    }

                    VariantClear(&vtName); VariantClear(&vtDesc); VariantClear(&vtCID);
                    pObj->Release();
                }
                pEnumLic->Release();
            }
            SysFreeString(bstrQueryLic);
            SysFreeString(bstrLang);
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
}

// --- Doi chieu KMS host dang cau hinh (qua WMI SoftwareLicensingService) voi ---
// --- danh sach cac may chu Online-KMS cong khai ma MAS/crack tool hay dung. ---
// Khac voi ScanSlcAndKmsBehavior (doc registry, chi bat KMS local/emulator),
// ham nay bat truong hop "Online KMS": script tro KMS sang mot may chu cong
// khai tren Internet (thay vi may chu doanh nghiep noi bo), la ky thuat cac
// ban MAS hien dai hay dung de qua mat kiem tra "khong co KMS local".
void ScanOnlineKMSBlacklist(ScanResult& r) {
    // Danh sach domain KMS cong khai duoc biet la do cong dong MAS/crack duy
    // tri de kich hoat "online", KHONG phai may chu KMS doanh nghiep hop le.
    static const std::vector<std::wstring> kOnlineKmsBlacklist = {
        L"kms.msguides.com", L"kms8.msguides.com", L"kms9.msguides.com",
        L"kms.loli.net", L"kms.digiboy.ir"
    };

    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hres);
    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) return;

    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = nullptr;
    hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hres) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hres = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);

        if (SUCCEEDED(hres) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
            BSTR bstrLang = SysAllocString(L"WQL");
            BSTR bstrQuery = SysAllocString(L"SELECT KeyManagementServiceMachine FROM SoftwareLicensingService");

            IEnumWbemClassObject* pEnum = nullptr;
            if (SUCCEEDED(pSvc->ExecQuery(bstrLang, bstrQuery, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnum))) {
                IWbemClassObject* pObj = nullptr;
                ULONG uReturn = 0;
                while (SUCCEEDED(pEnum->Next(WBEM_INFINITE, 1, &pObj, &uReturn)) && uReturn > 0) {
                    VARIANT vt; VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(L"KeyManagementServiceMachine", 0, &vt, 0, 0)) && vt.vt == VT_BSTR && vt.bstrVal) {
                        std::wstring kmsServer(vt.bstrVal);
                        std::wstring lower = kmsServer;
                        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                        for (const auto& bad : kOnlineKmsBlacklist) {
                            if (lower.find(bad) != std::wstring::npos) {
                                r.onlineKmsOk = false;
                                r.onlineKmsMsg = L"May chu KMS dang dung nam trong danh sach Online-KMS cong khai cua crack tool: " + kmsServer;
                                r.isCrack = true;
                                break;
                            }
                        }
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnum->Release();
            }
            SysFreeString(bstrQuery);
            SysFreeString(bstrLang);
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
}

// --- Weighted Scoring: gan trong so cho tung dau hieu thay vi logic nhi ---
// --- phan don thuan, bat duoc ca to hop hanh vi chua tung dinh nghia san ---
// Mot dau hieu don le co the la false positive (vd firewall rule do phan
// mem khac tao), nhung nhieu dau hieu cung luc thi gan nhu chac chan la
// crack - ke ca voi ky thuat hoan toan moi chua duoc viet thanh 1 muc quet
// rieng, vi ban chat no van phai the hien qua cac hanh vi da liet ke.
void ComputeSuspicionScore(ScanResult& r) {
    int score = 0;
    if (!r.kmsOk)            score += 5;
    if (!r.officeKmsOk)      score += 5;
    if (!r.port1688Ok)       score += 5;
    if (!r.ifeoOk)           score += 4;
    if (!r.ticketOk)         score += 4;
    if (!r.tokenStoreOk)     score += 4;
    if (!r.wmiOk)            score += 4;
    if (!r.sigOk)            score += 4;
    if (!r.clipEvtOk)        score += 3;
    if (!r.ohookOk)          score += 5;
    if (!r.taskOk)           score += 4;
    if (!r.hostsOk)          score += 3;
    if (!r.wmiLicOk)         score += 4;
    if (!r.servicesOk)       score += 5;
    if (!r.fwOk)             score += 2; // Tin hieu yeu - co the do phan mem khac
    if (!r.policyOk)         score += 1; // Tin hieu yeu - co the do chinh sach IT
    if (!r.breadcrumbOk)     score += 2; // Tin hieu yeu - chi la file ton tai
    if (!r.sppsvcInjOk)      score += 5;
    if (!r.rwxOk)            score += 4;
    if (!r.memHashOk)        score += 5;
    if (!r.orphanOk)         score += 4;
    if (!r.apiHookOk)        score += 6; // Bang chung manh - hook truc tiep ham xac thuc
    if (!r.rwxPatternOk)     score += 3; // Tuy do tin cay cua signature (hien la vi du)
    if (!r.taskHeuristicOk)  score += 3;
    if (!r.slcLicensingOk)   score += 5;
    if (!r.memHookOk)        score += 6; // Bang chung manh - patch runtime truc tiep
    if (!r.hwidTraceOk)      score += 5;
    if (!r.zeroCidOk)        score += 6; // Bang chung manh - ZeroCID xac dinh
    if (!r.esuOk)            score += 3; // Tin hieu trung binh - co the co ngoai le hop le
    if (!r.onlineKmsOk)      score += 6; // Bang chung manh - khop domain crack da biet
    if (!r.maliciousHashOk)  score += 8; // Bang chung rat manh - hash SHA-256 khop chinh xac voi mau da biet
    if (!r.targetedKeywordOk) score += 4; // Tin hieu yeu - chi la tu khoa trong log/registry, can ket hop voi dau hieu khac

    r.suspicionScore = score;
}

ScanResult RunFullScan() {
    ScanResult r;
    g_ProcessCache.Refresh(); // TOI UU: quet PID 1 lan duy nhat, dung chung cho ca 5 ham quet bo nho ben duoi

    ScanKMS(r);
    ScanPort1688(r);
    ScanIFEO(r);
    ScanTicketStore(r);
    ScanTokenStoreIntegrity(r);
    ScanWMIPersistence(r);
    ScanFileSignatures(r);
    ScanClipSvcEventLog(r);

    ScanScheduledTasks(r);
    ScanHostsFile(r);
    ScanWMILicenseStatus(r);
    ScanHiddenServices(r);
    ScanFirewallRules(r);
    ScanUpdatePolicy(r);
    ScanBreadcrumbFiles(r);
    ScanSppsvcInjection(r);
    UnifiedMemoryRegionScan(r); // TOI UU: gop RWX + Orphaned Module + Pattern Scan thanh 1 luot duyet bo nho
    ScanMemoryDiskHash(r);
    ScanApiHooking(r);
    ScanTaskHeuristics(r);
    ScanSlcAndKmsBehavior(r);
    ScanMemoryIntegrity(r);
    ScanHWIDTrace(r);
    ScanTSforgeWMI(r);
    ScanOnlineKMSBlacklist(r);
    ScanMaliciousHashes(r);
    ScanTargetedKeywordHotspots(r);
    ComputeSuspicionScore(r);
    return r;
}

void PrintScanReport(const ScanResult& r) {
    std::wcout << L"==================================================\n";
    std::wcout << L"[SYSTEM CRACK-TRACE SCAN]\n";
    auto line = [](int idx, const wchar_t* name, bool ok, const std::wstring& msg) {
        std::wcout << (ok ? L"[+] " : L"[-] ") << idx << L". " << name << L": " << msg << L"\n";
    };
    line(1, L"KMS registry     ", r.kmsOk, r.kmsMsg);
    line(2, L"Port 1688 (KMS)  ", r.port1688Ok, r.port1688Msg);
    line(3, L"IFEO hijack      ", r.ifeoOk, r.ifeoMsg);
    line(4, L"Ticket store     ", r.ticketOk, r.ticketMsg);
    line(5, L"SPP data/token store", r.tokenStoreOk, r.tokenStoreMsg);
    line(6, L"WMI persistence  ", r.wmiOk, r.wmiMsg);
    line(7, L"Chu ky so file   ", r.sigOk, r.sigMsg);
    line(8, L"ClipSVC event log", r.clipEvtOk, r.clipEvtMsg);
    line(9, L"Task Scheduler   ", r.taskOk, r.taskMsg);
    line(10, L"Hosts file      ", r.hostsOk, r.hostsMsg);
    line(11, L"WMI License     ", r.wmiLicOk, r.wmiLicMsg);
    line(12, L"Windows Services", r.servicesOk, r.servicesMsg);
    line(13, L"Firewall rules  ", r.fwOk, r.fwMsg);
    line(14, L"Update/Telemetry", r.policyOk, r.policyMsg);
    line(15, L"Breadcrumb files", r.breadcrumbOk, r.breadcrumbMsg);
    line(16, L"sppsvc.exe DLLs ", r.sppsvcInjOk, r.sppsvcInjMsg);
    line(17, L"RWX memory      ", r.rwxOk, r.rwxMsg);
    line(18, L"Mem/Disk .text  ", r.memHashOk, r.memHashMsg);
    line(19, L"Orphaned module ", r.orphanOk, r.orphanMsg);
    line(20, L"API Hooking     ", r.apiHookOk, r.apiHookMsg);
    line(21, L"RWX Pattern Scan", r.rwxPatternOk, r.rwxPatternMsg);
    line(22, L"Task Heuristics ", r.taskHeuristicOk, r.taskHeuristicMsg);
    line(23, L"Licensing API   ", r.slcLicensingOk, r.slcLicensingMsg);
    line(24, L"Memory Integrity", r.memHookOk, r.memHookMsg);
    line(25, L"HWID Trace (Evt)", r.hwidTraceOk, r.hwidTraceMsg);
    line(26, L"ZeroCID         ", r.zeroCidOk, r.zeroCidMsg);
    line(27, L"ESU License     ", r.esuOk, r.esuMsg);
    line(28, L"Online-KMS List ", r.onlineKmsOk, r.onlineKmsMsg);
    line(29, L"Hash Blacklist  ", r.maliciousHashOk, r.maliciousHashMsg);
    line(30, L"Keyword Hotspots", r.targetedKeywordOk, r.targetedKeywordMsg);
    std::wcout << L"==================================================\n";
    std::wcout << L"[WEIGHTED SUSPICION SCORE] " << r.suspicionScore << L" diem\n";
    if (r.suspicionScore >= 10) {
        std::wcout << L"  -> Muc do: CAO - rat co kha nang he thong dang bi crack.\n";
    } else if (r.suspicionScore >= 6) {
        std::wcout << L"  -> Muc do: TRUNG BINH - to hop nhieu dau hieu, can xem xet ky.\n";
    } else if (r.suspicionScore >= 1) {
        std::wcout << L"  -> Muc do: THAP - co the chi la 1 dau hieu don le/false positive.\n";
    } else {
        std::wcout << L"  -> Muc do: SACH - khong co dau hieu nao.\n";
    }
    std::wcout << L"==================================================\n";
    if (r.isCrack) {
        std::wcout << L"[KET LUAN] Phat hien dau vet crack. Xem chi tiet o tren.\n\n";
    } else {
        std::wcout << L"[KET LUAN] Sach: khong phat hien dau vet crack nao trong pham vi quet.\n\n";
    }
}

// ==========================================
// GIAI DOAN 5: DON DEP AN TOAN (co backup)
// ==========================================
bool ControlWindowsService(const std::wstring& serviceName, bool start) {
    SC_HANDLE hSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCManager) return false;
    SC_HANDLE hService = OpenServiceW(hSCManager, serviceName.c_str(), SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
    if (!hService) { CloseServiceHandle(hSCManager); return false; }

    bool result = false;
    if (start) {
        result = StartServiceW(hService, 0, NULL);
    } else {
        SERVICE_STATUS status;
        result = ControlService(hService, SERVICE_CONTROL_STOP, &status);
        Sleep(1500);
    }
    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);
    return result;
}

void SafeDeleteWithBackup(const std::wstring& filePath) {
    if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcout << L"  [+] Khong ton tai (bo qua): " << filePath << L"\n";
        return;
    }
    std::wstring backupPath = filePath + L".bak";
    if (CopyFileW(filePath.c_str(), backupPath.c_str(), FALSE)) {
        std::wcout << L"  [+] Da sao luu: " << backupPath << L"\n";
        SetFileAttributesW(filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(filePath.c_str())) {
            std::wcout << L"  [+] Da xoa ban goc an toan: " << filePath << L"\n";
        } else {
            std::wcout << L"  [-] Khong the xoa ban goc (co the dang bi chiem dung).\n";
        }
    } else {
        std::wcout << L"  [-] LOI: Khong the sao luu! HUY thao tac xoa de bao ve Windows: " << filePath << L"\n";
    }
}

void CleanupCrackTraces() {
    std::wcout << L"\n==================================================\n";
    std::wcout << L"[*] BAT DAU DON DEP HE THONG\n";
    std::wcout << L"==================================================\n";

    std::wcout << L"[*] Dang xoa key hien tai va gia han (slmgr)...\n";
    system("cscript //Nologo %windir%\\system32\\slmgr.vbs /upk");
    system("cscript //Nologo %windir%\\system32\\slmgr.vbs /cpky");

    std::wcout << L"[*] Dang dung dich vu ClipSVC...\n";
    ControlWindowsService(L"ClipSVC", false);

    std::wcout << L"[*] Dang xu ly tokens.dat (co backup)...\n";
    SafeDeleteWithBackup(LR"(C:\Windows\System32\spp\store\2.0\tokens.dat)");

    std::wcout << L"[*] Dang xu ly data.dat (co backup)...\n";
    SafeDeleteWithBackup(LR"(C:\Windows\System32\spp\store\2.0\data.dat)");

    std::wcout << L"[*] Dang don dep thu muc GenuineTicket (ProgramData)...\n";
    std::wstring ticketDir = LR"(C:\ProgramData\Microsoft\Windows\ClipSVC\GenuineTicket\)";
    std::wstring pattern = ticketDir + L"*.xml";
    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &findData);
    if (hFind != INVALID_HANDLE_VALUE) {
        do { SafeDeleteWithBackup(ticketDir + findData.cFileName); } while (FindNextFileW(hFind, &findData) != 0);
        FindClose(hFind);
    } else {
        std::wcout << L"  [+] Khong co ticket nao trong thu muc.\n";
    }

    std::wcout << L"[*] Dang khoi dong lai dich vu ClipSVC...\n";
    ControlWindowsService(L"ClipSVC", true);

    std::wcout << L"[*] Dang rearm (slmgr /rearm)...\n";
    system("cscript //Nologo %windir%\\system32\\slmgr.vbs /rearm");

    std::wcout << L"\n[+] HOAN TAT! File goc da duoc sao luu (.bak). Khoi dong lai may de ap dung.\n";
    std::wcout << L"==================================================\n\n";
}

// ==========================================
// CHAY TIEN TRINH CON VA BAT OUTPUT (dung cho cscript ospp.vbs)
// ==========================================
std::wstring RunCommandCaptureOutput(const std::wstring& cmdLine) {
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = NULL;

    HANDLE hReadPipe, hWritePipe;
    if (!CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) return L"";
    SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(STARTUPINFOW));
    si.cb = sizeof(STARTUPINFOW);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWritePipe;
    si.hStdError = hWritePipe;
    si.hStdInput = NULL;

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(PROCESS_INFORMATION));
    std::wstring mutableCmd = cmdLine; // CreateProcessW can modify the buffer
    BOOL ok = CreateProcessW(NULL, &mutableCmd[0], NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(hWritePipe);

    std::string rawOutput;
    if (ok) {
        char buffer[4096];
        DWORD bytesRead;
        while (ReadFile(hReadPipe, buffer, sizeof(buffer) - 1, &bytesRead, NULL) && bytesRead > 0) {
            buffer[bytesRead] = '\0';
            rawOutput.append(buffer, bytesRead);
        }
        WaitForSingleObject(pi.hProcess, 10000); // toi da cho 10 giay
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(hReadPipe);

    // cscript thuong xuat ra OEM codepage, khong phai UTF-8
    int wlen = MultiByteToWideChar(CP_OEMCP, 0, rawOutput.c_str(), (int)rawOutput.size(), NULL, 0);
    std::wstring wideOutput(wlen, L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, rawOutput.c_str(), (int)rawOutput.size(), &wideOutput[0], wlen);
    return wideOutput;
}

// Tim ospp.vbs trong cac thu muc cai Office pho bien (de quy toi da 4 cap)
bool FindOsppPathRecursive(const std::wstring& dir, int depth, std::wstring& result) {
    if (depth > 4) return false;
    std::wstring pattern = dir + L"\\*";
    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &findData);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    bool found = false;
    do {
        std::wstring name = findData.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring fullPath = dir + L"\\" + name;
        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (FindOsppPathRecursive(fullPath, depth + 1, result)) { found = true; break; }
        } else if (_wcsicmp(name.c_str(), L"ospp.vbs") == 0) {
            result = fullPath;
            found = true;
            break;
        }
    } while (FindNextFileW(hFind, &findData));
    FindClose(hFind);
    return found;
}

struct OfficeInfo {
    std::wstring products;
    std::wstring version;
    std::wstring installPath;
};

OfficeInfo GetOfficeInfoReg() {
    OfficeInfo info;
    std::wstring regPath = LR"(SOFTWARE\Microsoft\Office\ClickToRun\Configuration)";
    info.products = GetRegistryString(HKEY_LOCAL_MACHINE, regPath, L"ProductReleaseIds");
    info.version = GetRegistryString(HKEY_LOCAL_MACHINE, regPath, L"VersionToReport");
    info.installPath = GetRegistryString(HKEY_LOCAL_MACHINE, regPath, L"ClientFolder");
    return info;
}

std::wstring FindOsppPath() {
    // 1. Tim thong minh qua Registry truoc (chinh xac cho ban Click-to-Run)
    OfficeInfo info = GetOfficeInfoReg();
    if (info.installPath != L"Unknown" && !info.installPath.empty()) {
        std::wstring ospp = info.installPath + L"\\ospp.vbs";
        if (PathFileExistsW(ospp.c_str())) return ospp;
    }

    // 2. Fallback: quet thu cong cac thu muc cai dat (danh cho ban MSI cu)
    std::vector<std::wstring> roots = {
        LR"(C:\Program Files\Microsoft Office)",
        LR"(C:\Program Files (x86)\Microsoft Office)"
    };
    std::wstring result;
    for (auto& root : roots) {
        if (PathFileExistsW(root.c_str()) && FindOsppPathRecursive(root, 0, result)) return result;
    }
    return L"";
}

// Liet ke tat ca cac o dia co dinh (fixed drive - loai tru CD-ROM/removable/
// network) de quet Office cai o o dia khac ngoai C:
std::vector<std::wstring> GetFixedDriveRoots() {
    std::vector<std::wstring> drives;
    DWORD driveMask = GetLogicalDrives();
    for (int i = 0; i < 26; i++) {
        if (driveMask & (1 << i)) {
            std::wstring root;
            root += (wchar_t)(L'A' + i);
            root += L":\\";
            if (GetDriveTypeW(root.c_str()) == DRIVE_FIXED) {
                drives.push_back(root);
            }
        }
    }
    return drives;
}

// Tim TAT CA duong dan ospp.vbs tren may (khac voi FindOsppPath() chi tra ve
// 1 ket qua dau tien) - can thiet vi may co the co nhieu ban Office cung luc:
// vi du Office MSI cu + Office 365 C2R song song, hoac Office cai o o D:/E:
// thay vi C:. Neu chi kiem tra 1 ban, ban con lai co the dang bi Ohook ma
// khong bao gio duoc quet toi.
std::vector<std::wstring> FindAllOsppPaths() {
    std::vector<std::wstring> found;

    auto addIfNew = [&](const std::wstring& path) {
        if (path.empty()) return;
        for (auto& existing : found) {
            if (_wcsicmp(existing.c_str(), path.c_str()) == 0) return; // Da co, bo qua trung
        }
        found.push_back(path);
    };

    // 1. Uu tien Registry C2R (chinh xac nhat, khong phu thuoc o dia nao)
    OfficeInfo info = GetOfficeInfoReg();
    if (info.installPath != L"Unknown" && !info.installPath.empty()) {
        std::wstring ospp = info.installPath + L"\\ospp.vbs";
        if (PathFileExistsW(ospp.c_str())) addIfNew(ospp);
    }

    // 2. Quet moi o dia co dinh (khong chi rieng C:) cho ca 2 duong dan
    // Program Files va Program Files (x86), bat ban MSI cu hoac Office
    // duoc cai dat tuy chinh sang o khac.
    for (auto& drive : GetFixedDriveRoots()) {
        std::vector<std::wstring> roots = {
            drive + L"Program Files\\Microsoft Office",
            drive + L"Program Files (x86)\\Microsoft Office"
        };
        for (auto& root : roots) {
            if (PathFileExistsW(root.c_str())) {
                std::wstring result;
                if (FindOsppPathRecursive(root, 0, result)) addIfNew(result);
            }
        }
    }

    return found;
}

struct OfficeRecord {
    std::wstring skuId, name, desc, status, lastFive;
};

std::vector<OfficeRecord> ParseOfficeStatus(const std::wstring& output) {
    std::vector<std::wstring> lines;
    size_t start = 0;
    for (size_t i = 0; i <= output.size(); i++) {
        if (i == output.size() || output[i] == L'\n') {
            std::wstring line = output.substr(start, i - start);
            while (!line.empty() && (line.back() == L'\r' || line.back() == L' ')) line.pop_back();
            size_t firstNonSpace = line.find_first_not_of(L' ');
            if (firstNonSpace != std::wstring::npos) line = line.substr(firstNonSpace);
            lines.push_back(line);
            start = i + 1;
        }
    }

    auto isDashLine = [](const std::wstring& l) {
        if (l.size() < 5) return false;
        for (wchar_t c : l) if (c != L'-') return false;
        return true;
    };
    auto fieldValue = [](const std::wstring& line, const std::wstring& prefix) -> std::wstring {
        if (line.size() > prefix.size() && line.compare(0, prefix.size(), prefix) == 0) {
            std::wstring v = line.substr(prefix.size());
            size_t p = v.find_first_not_of(L' ');
            return (p == std::wstring::npos) ? L"" : v.substr(p);
        }
        return L"";
    };

    std::vector<OfficeRecord> records;
    OfficeRecord current;
    bool hasData = false;

    auto flush = [&]() {
        if (hasData && (!current.skuId.empty() || !current.name.empty() || !current.status.empty())) {
            records.push_back(current);
        }
        current = OfficeRecord();
        hasData = false;
    };

    for (auto& line : lines) {
        if (line.empty()) continue;
        if (isDashLine(line)) { flush(); continue; }

        std::wstring v;
        if (!(v = fieldValue(line, L"SKU ID:")).empty()) { current.skuId = v; hasData = true; }
        else if (!(v = fieldValue(line, L"LICENSE NAME:")).empty()) { current.name = v; hasData = true; }
        else if (!(v = fieldValue(line, L"LICENSE DESCRIPTION:")).empty()) { current.desc = v; hasData = true; }
        else if (!(v = fieldValue(line, L"LICENSE STATUS:")).empty()) { current.status = v; hasData = true; }
        else if (line.find(L"Last 5 characters of installed product key:") != std::wstring::npos) {
            size_t pos = line.find(L":");
            if (pos != std::wstring::npos) {
                std::wstring val = line.substr(pos + 1);
                size_t p = val.find_first_not_of(L' ');
                if (p != std::wstring::npos) { current.lastFive = val.substr(p); hasData = true; }
            }
        }
    }
    flush();
    return records;
}

ScanResult ShowOfficeCheck() {
    std::wcout << L"\n[*] Dang doc thong tin Office qua Registry...\n\n";

    OfficeInfo info = GetOfficeInfoReg();
    std::wcout << L"==================================================\n";
    std::wcout << L"            OFFICE INSTALLATION INFO\n";
    std::wcout << L"==================================================\n";
    std::wcout << L"  San pham (C2R) : " << (info.products != L"Unknown" ? info.products : L"Khong tim thay / Khong phai C2R") << L"\n";
    std::wcout << L"  Phien ban      : " << (info.version != L"Unknown" ? info.version : L"N/A") << L"\n";
    std::wcout << L"  Duong dan      : " << (info.installPath != L"Unknown" ? info.installPath : L"N/A") << L"\n";
    std::wcout << L"==================================================\n\n";

    std::wcout << L"[*] Dang quet toan bo o dia co dinh de tim moi ban Office...\n";
    auto osppPaths = FindAllOsppPaths();

    if (osppPaths.empty()) {
        std::wcout << L"[-] Khong tim thay ospp.vbs o bat ky dau. Office co the chua duoc cai dat\n";
        std::wcout << L"    hoac cai tu Microsoft Store.\n\n";
        return ScanResult();
    }

    std::wcout << L"[+] Tim thay " << osppPaths.size() << L" ban cai dat Office:\n";
    for (auto& p : osppPaths) std::wcout << L"    - " << p << L"\n";
    std::wcout << L"\n";

    // ScanResult dung chung cho toan bo cac ban Office tim thay - neu BAT KY
    // ban nao bi crack thi ket qua tong the van bao dong, khong bi "ban sach"
    // ghi de len "ban ban" khi lap qua nhieu install.
    ScanResult r;
    ScanKMS(r);
    ScanOfficeKMS(r);
    ScanWMIPersistence(r);

    int installIdx = 1;
    for (auto& osppPath : osppPaths) {
        std::wcout << L"==================================================\n";
        std::wcout << L"     OFFICE INSTALL #" << installIdx << L" - " << osppPath << L"\n";
        std::wcout << L"==================================================\n";
        std::wcout << L"[*] Dang truy van trang thai license (/dstatus)...\n\n";

        std::wstring cmd = L"cscript //Nologo \"" + osppPath + L"\" /dstatus";
        std::wstring output = RunCommandCaptureOutput(cmd);

        if (output.empty()) {
            std::wcout << L"[-] Khong nhan duoc du lieu cho ban nay. Thu chay lai voi quyen\n";
            std::wcout << L"    Administrator, hoac kiem tra dich vu 'osppsvc' co dang chay khong.\n\n";
        } else {
            auto records = ParseOfficeStatus(output);
            if (records.empty()) {
                std::wcout << L"Khong tim thay thong tin san pham Office nao cho ban nay.\n\n";
            } else {
                int i = 1;
                for (auto& rec : records) {
                    std::wcout << L"----- Product #" << i << L" -----\n";
                    if (!rec.name.empty())     std::wcout << L"  Ten license      : " << rec.name << L"\n";
                    if (!rec.desc.empty())     std::wcout << L"  Mo ta            : " << rec.desc << L"\n";
                    if (!rec.skuId.empty())    std::wcout << L"  SKU ID           : " << rec.skuId << L"\n";
                    if (!rec.lastFive.empty()) std::wcout << L"  5 ky tu cuoi key : " << rec.lastFive << L"\n";
                    if (!rec.status.empty()) {
                        std::wstring s = rec.status;
                        if (s.find(L"LICENSED") != std::wstring::npos && s.find(L"NON_GENUINE") == std::wstring::npos)
                            std::wcout << L"  Trang thai       : DA KICH HOAT (Licensed)\n";
                        else if (s.find(L"NOTIFICATIONS") != std::wstring::npos)
                            std::wcout << L"  Trang thai       : CHUA KICH HOAT (Notification)\n";
                        else if (s.find(L"NON_GENUINE") != std::wstring::npos)
                            std::wcout << L"  Trang thai       : CANH BAO - Non-genuine grace\n";
                        else
                            std::wcout << L"  Trang thai       : " << s << L"\n";
                    }
                    std::wcout << L"\n";
                    i++;
                }
            }
        }

        // Ohook check rieng cho TUNG ban Office (tuy vi tri cai dat khac nhau)
        std::wstring osppDir;
        size_t pos = osppPath.find_last_of(L'\\');
        if (pos != std::wstring::npos) osppDir = osppPath.substr(0, pos);

        ScanResult perInstall;
        ScanOhook(perInstall, osppDir);
        if (!perInstall.ohookOk) {
            r.ohookOk = false;
            r.ohookMsg += L"[Install #" + std::to_wstring(installIdx) + L"] " + perInstall.ohookMsg + L" ";
            r.isCrack = true;
        }

        std::wcout << L"[Ohook check ban nay]: " << (perInstall.ohookOk ? L"OK - sach" : L"CANH BAO - " + perInstall.ohookMsg) << L"\n\n";
        installIdx++;
    }

    // TSforge + cac dau vet lien quan Office - truoc day cac ham nay chi duoc
    // goi trong RunFullScan() (menu Windows check), menu Office check khong
    // bao gio hien ket qua cua chung du chung co kiem tra ca phan Office
    // (token store OSPP, ZeroCID/ESU qua WMI, hash tool crack da biet...).
    ScanTokenStoreIntegrity(r);
    ScanTSforgeWMI(r);
    ScanMaliciousHashes(r);
    ScanOnlineKMSBlacklist(r);

    std::wcout << L"==================================================\n";
    std::wcout << L"[TONG HOP - OFFICE CRACK-TRACE SCAN]\n";
    auto line = [](int idx, const wchar_t* name, bool ok, const std::wstring& msg) {
        std::wcout << (ok ? L"[+] " : L"[-] ") << idx << L". " << name << L": " << msg << L"\n";
    };
    line(1, L"Ohook bypass (tat ca ban)", r.ohookOk, r.ohookOk ? L"Khong phat hien Ohook o ban nao." : r.ohookMsg);
    line(2, L"KMS registry (Win)", r.kmsOk, r.kmsMsg);
    line(3, L"KMS registry (Office)", r.officeKmsOk, r.officeKmsMsg);
    line(4, L"WMI persistence  ", r.wmiOk, r.wmiMsg);
    line(5, L"TSforge - Token Store", r.tokenStoreOk, r.tokenStoreMsg);
    line(6, L"TSforge - ZeroCID/ESU", r.zeroCidOk && r.esuOk, r.zeroCidMsg + L" " + r.esuMsg);
    line(7, L"Online KMS Blacklist", r.onlineKmsOk, r.onlineKmsMsg);
    line(8, L"Known File Hash  ", r.maliciousHashOk, r.maliciousHashMsg);
    std::wcout << L"==================================================\n";

    if (r.isCrack) {
        std::wcout << L"[KET LUAN] Phat hien dau vet be khoa Office! Xem chi tiet o tren.\n\n";
    } else {
        std::wcout << L"[KET LUAN] Sach: khong phat hien ma doc Ohook hay KMS gia tren " << osppPaths.size() << L" ban Office da quet.\n\n";
    }
    return r;
}


ScanResult ShowWindowsCheck() {
    std::wcout << L"\n[*] Dang doc thong tin Windows...\n\n";

    OsInfo os = GetOsInfo();
    std::vector<BYTE> dpid = GetRegistryBinary(HKEY_LOCAL_MACHINE, LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion)", L"DigitalProductId");
    std::string key = DecodeProductKey(dpid);
    std::wstring biosKey = GetBiosOemKey();

    std::wcout << L"==================================================\n";
    std::wcout << L"            WINDOWS LICENSE CHECK RESULT\n";
    std::wcout << L"==================================================\n";
    std::wcout << L"  OS         : " << os.name << L" (" << os.arch.c_str() << L")\n";
    std::wcout << L"  Build      : " << os.build << L"\n";
    std::wcout << L"  Key         : " << (key.empty() ? L"Not found" : std::wstring(key.begin(), key.end())) << L"\n";
    std::wcout << L"  BIOS Key    : " << biosKey << L"\n";
    std::wcout << L"==================================================\n\n";

    ScanResult r = RunFullScan();
    PrintScanReport(r);
    return r;
}

// ==========================================================================
// PHAN GUI (Win32 API thuan) - theo file y tuong "PHAN 2 & 3"
// Giao dien chia 3 tab (SysTabControl32): Windows check / Office check /
// Nhap key hop le. Cac ham nghiep vu (ShowWindowsCheck, ShowOfficeCheck,
// CleanupCrackTraces...) o phia tren KHONG bi sua doi logic, chi doi 2 ham
// Show*Check() sang tra ve ScanResult de GUI biet to mau icon xanh/do.
// ==========================================================================

// --------------------------------------------------------------------
// Redirect std::wcout -> Edit control log, chay real-time tu luong phu.
// Khong dung buffer: moi lan ghi (xsputn) hoac tung ky tu don (overflow)
// deu PostMessage ngay ve luong UI chinh - PostMessage la thread-safe nen
// khong can critical section rieng.
// --------------------------------------------------------------------
#define WM_APP_LOG          (WM_APP + 1)
#define WM_APP_SCAN_DONE    (WM_APP + 2)
#define WM_APP_KEY_DONE     (WM_APP + 3)
#define WM_APP_CLEANUP_DONE (WM_APP + 4)

static HWND g_hMain = NULL;
static HWND g_hTab = NULL;
static HWND g_hBtnScan = NULL;
static HWND g_hStatusIcon = NULL;
static HWND g_hStatusText = NULL;
static HWND g_hProgress = NULL;
static HWND g_hLogEdit = NULL;
static HWND g_hKeyLabel = NULL;
static HWND g_hKeyEdit = NULL;
static HWND g_hKeyBtn = NULL;
static HWND g_hRadioNow = NULL;
static HWND g_hRadioLater = NULL;
static int  g_currentTab = 0;
static bool g_busy = false; // chan bam nut 2 lan trong luc dang quet/xu ly

enum { TAB_WINDOWS = 0, TAB_OFFICE = 1, TAB_KEY = 2 };

enum {
    IDC_TAB = 100,
    IDC_BTN_SCAN,
    IDC_STATUS_ICON,
    IDC_STATUS_TEXT,
    IDC_PROGRESS,
    IDC_LOG_EDIT,
    IDC_KEY_LABEL,
    IDC_KEY_EDIT,
    IDC_KEY_BTN,
    IDC_RADIO_NOW,
    IDC_RADIO_LATER
};

class WideLogStreambuf : public std::wstreambuf {
protected:
    std::streamsize xsputn(const wchar_t* s, std::streamsize count) override {
        if (count <= 0 || !g_hMain) return count;
        std::wstring* buf = new std::wstring(s, s + (size_t)count);
        PostMessageW(g_hMain, WM_APP_LOG, 0, (LPARAM)buf);
        return count;
    }
    int_type overflow(int_type c) override {
        if (c != WEOF && g_hMain) {
            std::wstring* buf = new std::wstring(1, (wchar_t)c);
            PostMessageW(g_hMain, WM_APP_LOG, 0, (LPARAM)buf);
        }
        return c;
    }
};
static WideLogStreambuf g_logStreambuf;

// --------------------------------------------------------------------
// GIAI DOAN 3: Xac thuc + nhap Key hop le qua WMI (SoftwareLicensingService)
// Dung chung khung COM/WMI da co san trong GetBiosOemKey() phia tren.
// --------------------------------------------------------------------
HRESULT InstallAndValidateKey(const std::wstring& productKey) {
    HRESULT hr = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return hr;
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    HRESULT result = E_FAIL;
    IWbemLocator* pLoc = nullptr;
    hr = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hr) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hr = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);

        if (SUCCEEDED(hr) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                               RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

            BSTR MethodName = SysAllocString(L"InstallProductKey");
            BSTR ClassName = SysAllocString(L"SoftwareLicensingService");

            IWbemClassObject* pClass = NULL;
            if (SUCCEEDED(pSvc->GetObject(ClassName, 0, NULL, &pClass, NULL)) && pClass) {
                IWbemClassObject* pInParamsDefinition = NULL;
                pClass->GetMethod(MethodName, 0, &pInParamsDefinition, NULL);
                if (pInParamsDefinition) {
                    IWbemClassObject* pClassInstance = NULL;
                    pInParamsDefinition->SpawnInstance(0, &pClassInstance);
                    if (pClassInstance) {
                        VARIANT varKey;
                        VariantInit(&varKey);
                        varKey.vt = VT_BSTR;
                        varKey.bstrVal = SysAllocString(productKey.c_str());
                        pClassInstance->Put(L"Key", 0, &varKey, 0);

                        IWbemClassObject* pOutParams = NULL;
                        result = pSvc->ExecMethod(ClassName, MethodName, 0, NULL, pClassInstance, &pOutParams, NULL);

                        if (pOutParams) pOutParams->Release();
                        VariantClear(&varKey);
                        pClassInstance->Release();
                    }
                    pInParamsDefinition->Release();
                }
                pClass->Release();
            }
            SysFreeString(MethodName);
            SysFreeString(ClassName);
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
    return result;
}

// Kich hoat lai trang thai ban quyen sau khi don crack, theo dung buoc
// "Goi WMI RefreshLicenseStatus" trong so do trang thai o file y tuong.
static HRESULT RefreshLicenseStatusWMI() {
    HRESULT hr = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return hr;
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    HRESULT result = E_FAIL;
    IWbemLocator* pLoc = nullptr;
    hr = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pLoc));
    if (SUCCEEDED(hr) && pLoc) {
        IWbemServices* pSvc = nullptr;
        BSTR bstrNs = SysAllocString(L"ROOT\\CIMV2");
        hr = pLoc->ConnectServer(bstrNs, NULL, NULL, NULL, 0, NULL, 0, &pSvc);
        SysFreeString(bstrNs);
        if (SUCCEEDED(hr) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                               RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
            BSTR MethodName = SysAllocString(L"RefreshLicenseStatus");
            BSTR ClassName = SysAllocString(L"SoftwareLicensingService");
            IWbemClassObject* pOutParams = NULL;
            result = pSvc->ExecMethod(ClassName, MethodName, 0, NULL, NULL, &pOutParams, NULL);
            if (pOutParams) pOutParams->Release();
            SysFreeString(MethodName);
            SysFreeString(ClassName);
            pSvc->Release();
        }
        pLoc->Release();
    }
    if (needUninit) CoUninitialize();
    return result;
}

// --------------------------------------------------------------------
// Cac ham chay tren luong phu (CreateThread) de UI khong bi "dơ".
// --------------------------------------------------------------------
static DWORD WINAPI ScanThreadProc(LPVOID param) {
    int tab = (int)(intptr_t)param;
    ScanResult r;
    if (tab == TAB_WINDOWS) r = ShowWindowsCheck();
    else                    r = ShowOfficeCheck();
    ScanResult* heapR = new ScanResult(r);
    PostMessageW(g_hMain, WM_APP_SCAN_DONE, (WPARAM)tab, (LPARAM)heapR);
    return 0;
}

static DWORD WINAPI KeyThreadProc(LPVOID param) {
    wchar_t* key = (wchar_t*)param;
    std::wstring keyStr(key);
    delete[] key;
    HRESULT hr = InstallAndValidateKey(keyStr);
    PostMessageW(g_hMain, WM_APP_KEY_DONE, 0, (LPARAM)hr);
    return 0;
}

static DWORD WINAPI CleanupThreadProc(LPVOID) {
    CleanupCrackTraces();
    RefreshLicenseStatusWMI();
    PostMessageW(g_hMain, WM_APP_CLEANUP_DONE, 0, 0);
    return 0;
}

static void DoRestartNow() {
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        TOKEN_PRIVILEGES tkp;
        tkp.PrivilegeCount = 1;
        LookupPrivilegeValueW(NULL, SE_SHUTDOWN_NAME, &tkp.Privileges[0].Luid);
        tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tkp, 0, NULL, NULL);
        CloseHandle(hToken);
    }
    ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_MAINTENANCE | SHTDN_REASON_FLAG_PLANNED);
}

// --------------------------------------------------------------------
// Layout / hien-an control theo tab dang chon
// --------------------------------------------------------------------
static void LayoutControls(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left, h = rc.bottom - rc.top;

    MoveWindow(g_hTab, 0, 0, w, h, TRUE);
    RECT tabArea = { 0, 0, w, h };
    TabCtrl_AdjustRect(g_hTab, FALSE, &tabArea);

    int x = tabArea.left + 12, y = tabArea.top + 12;
    int contentW = tabArea.right - tabArea.left - 24;

    if (g_currentTab == TAB_KEY) {
        MoveWindow(g_hKeyLabel, x, y, contentW, 20, TRUE); y += 26;
        MoveWindow(g_hKeyEdit, x, y, contentW - 110, 26, TRUE);
        MoveWindow(g_hKeyBtn, x + contentW - 100, y, 100, 26, TRUE); y += 36;
        MoveWindow(g_hRadioNow, x, y, contentW, 22, TRUE); y += 26;
        MoveWindow(g_hRadioLater, x, y, contentW, 22, TRUE); y += 32;
    } else {
        MoveWindow(g_hBtnScan, x, y, 220, 28, TRUE); y += 36;
    }

    MoveWindow(g_hStatusIcon, x, y, 32, 32, TRUE);
    MoveWindow(g_hStatusText, x + 40, y + 6, contentW - 40, 22, TRUE); y += 40;
    MoveWindow(g_hProgress, x, y, contentW, 18, TRUE); y += 28;
    MoveWindow(g_hLogEdit, x, y, contentW, tabArea.bottom - y - 12, TRUE);
}

static void ResetStatus() {
    SendMessageW(g_hStatusIcon, STM_SETICON, (WPARAM)LoadIconW(NULL, IDI_SHIELD), 0);
    SetWindowTextW(g_hStatusText, L"San sang.");
    SetWindowLongPtrW(g_hStatusText, GWLP_USERDATA, 0); // 0 = trung tinh
    InvalidateRect(g_hStatusText, NULL, TRUE);
    SetWindowTextW(g_hLogEdit, L"");
}

static void ShowTab(int tab) {
    g_currentTab = tab;
    bool isKeyTab = (tab == TAB_KEY);

    ShowWindow(g_hBtnScan, isKeyTab ? SW_HIDE : SW_SHOW);
    ShowWindow(g_hKeyLabel, isKeyTab ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hKeyEdit, isKeyTab ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hKeyBtn, isKeyTab ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hRadioNow, SW_HIDE);
    ShowWindow(g_hRadioLater, SW_HIDE);

    SetWindowTextW(g_hBtnScan, tab == TAB_WINDOWS ? L"Quet ban quyen Windows" : L"Quet ban quyen Office");

    ResetStatus();
    LayoutControls(g_hMain);
}

// --------------------------------------------------------------------
// WndProc chinh
// --------------------------------------------------------------------
LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        HINSTANCE hInst = ((LPCREATESTRUCTW)lParam)->hInstance;

        g_hTab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                  0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_TAB, hInst, NULL);
        TCITEMW tie{};
        tie.mask = TCIF_TEXT;
        tie.pszText = (LPWSTR)L"Ban quyen Windows"; TabCtrl_InsertItem(g_hTab, 0, &tie);
        tie.pszText = (LPWSTR)L"Ban quyen Office";   TabCtrl_InsertItem(g_hTab, 1, &tie);
        tie.pszText = (LPWSTR)L"Nhap key hop le";    TabCtrl_InsertItem(g_hTab, 2, &tie);

        g_hBtnScan = CreateWindowExW(0, L"BUTTON", L"Quet ban quyen Windows", WS_CHILD | WS_VISIBLE,
                                      0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_BTN_SCAN, hInst, NULL);

        g_hStatusIcon = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ICON,
                                         0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_STATUS_ICON, hInst, NULL);
        g_hStatusText = CreateWindowExW(0, L"STATIC", L"San sang.", WS_CHILD | WS_VISIBLE,
                                         0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_STATUS_TEXT, hInst, NULL);

        g_hProgress = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_MARQUEE,
                                       0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_PROGRESS, hInst, NULL);

        g_hLogEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                      0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_LOG_EDIT, hInst, NULL);
        HFONT hMono = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY,
                                   FIXED_PITCH, L"Consolas");
        SendMessageW(g_hLogEdit, WM_SETFONT, (WPARAM)hMono, TRUE);

        g_hKeyLabel = CreateWindowExW(0, L"STATIC", L"Nhap Product Key hop le (Microsoft):", WS_CHILD,
                                       0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_KEY_LABEL, hInst, NULL);
        g_hKeyEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_UPPERCASE | ES_AUTOHSCROLL,
                                      0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_KEY_EDIT, hInst, NULL);
        g_hKeyBtn = CreateWindowExW(0, L"BUTTON", L"Xac thuc", WS_CHILD,
                                     0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_KEY_BTN, hInst, NULL);

        g_hRadioNow = CreateWindowExW(0, L"BUTTON", L"Khoi dong lai ngay", WS_CHILD | BS_AUTORADIOBUTTON,
                                       0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_RADIO_NOW, hInst, NULL);
        g_hRadioLater = CreateWindowExW(0, L"BUTTON", L"Toi se khoi dong lai sau", WS_CHILD | BS_AUTORADIOBUTTON,
                                         0, 0, 0, 0, hwnd, (HMENU)(INT_PTR)IDC_RADIO_LATER, hInst, NULL);

        ShowTab(TAB_WINDOWS);
        return 0;
    }

    case WM_SIZE:
        LayoutControls(hwnd);
        return 0;

    case WM_NOTIFY: {
        LPNMHDR nm = (LPNMHDR)lParam;
        if (nm->hwndFrom == g_hTab && nm->code == TCN_SELCHANGE) {
            if (!g_busy) ShowTab(TabCtrl_GetCurSel(g_hTab));
            else MessageBoxW(hwnd, L"Dang xu ly , vui long doi truoc khi chuyen tab.", L"Dang ban", MB_ICONINFORMATION);
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);

        if (id == IDC_BTN_SCAN && code == BN_CLICKED) {
            if (g_busy) return 0;
            g_busy = true;
            ResetStatus();
            EnableWindow(g_hBtnScan, FALSE);
            SendMessageW(g_hProgress, PBM_SETMARQUEE, TRUE, 50);
            CreateThread(NULL, 0, ScanThreadProc, (LPVOID)(intptr_t)g_currentTab, 0, NULL);
        }
        else if (id == IDC_KEY_BTN && code == BN_CLICKED) {
            if (g_busy) return 0;
            wchar_t buf[64] = L"";
            GetWindowTextW(g_hKeyEdit, buf, 64);
            std::wstring keyStr(buf);
            if (keyStr.empty()) {
                MessageBoxW(hwnd, L"Vui long nhap Product Key.", L"Thieu key", MB_ICONWARNING);
                return 0;
            }
            g_busy = true;
            ResetStatus();
            EnableWindow(g_hKeyBtn, FALSE);
            EnableWindow(g_hKeyEdit, FALSE);
            SendMessageW(g_hProgress, PBM_SETMARQUEE, TRUE, 50);
            wchar_t* heapKey = new wchar_t[64];
            heapKey[0] = 0;
#if defined(_MSC_VER)
            wcsncpy_s(heapKey, 64, buf, _TRUNCATE);
#else
            wcsncpy(heapKey, buf, 63); heapKey[63] = 0;
#endif
            CreateThread(NULL, 0, KeyThreadProc, heapKey, 0, NULL);
        }
        else if (id == IDC_RADIO_NOW && code == BN_CLICKED) {
            if (MessageBoxW(hwnd, L"May se khoi dong lai ngay bay gio. Tiep tuc ?", L"Xac nhan khoi dong lai",
                             MB_YESNO | MB_ICONQUESTION) == IDYES) {
                DoRestartNow();
            }
        }
        else if (id == IDC_RADIO_LATER && code == BN_CLICKED) {
            MessageBoxW(hwnd, L"Duoc. Hay khoi dong lai may thu cong sau khi thay doi.", L"Da ghi nhan", MB_ICONINFORMATION);
            ShowTab(TAB_WINDOWS);
        }
        return 0;
    }

    case WM_APP_LOG: {
        std::wstring* buf = (std::wstring*)lParam;
        std::wstring text;
        text.reserve(buf->size() * 2);
        for (wchar_t ch : *buf) {
            if (ch == L'\n') text += L"\r\n";
            else text += ch;
        }
        int len = GetWindowTextLengthW(g_hLogEdit);
        SendMessageW(g_hLogEdit, EM_SETSEL, (WPARAM)len, (LPARAM)len);
        SendMessageW(g_hLogEdit, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());
        delete buf;
        return 0;
    }

    case WM_APP_SCAN_DONE: {
        int tab = (int)wParam;
        ScanResult* r = (ScanResult*)lParam;
        SendMessageW(g_hProgress, PBM_SETMARQUEE, FALSE, 0);
        SendMessageW(g_hStatusIcon, STM_SETICON, (WPARAM)LoadIconW(NULL, r->isCrack ? IDI_ERROR : IDI_SHIELD), 0);
        SetWindowTextW(g_hStatusText, r->isCrack ? L"Phat hien dau vet crack xem log ben duoi."
                                                  : L"Khong phat hien dau vet crack may sach.");
        SetWindowLongPtrW(g_hStatusText, GWLP_USERDATA, r->isCrack ? 2 : 1);
        InvalidateRect(g_hStatusText, NULL, TRUE);
        EnableWindow(g_hBtnScan, TRUE);
        delete r;
        (void)tab;
        g_busy = false;
        return 0;
    }

    case WM_APP_KEY_DONE: {
        HRESULT hr = (HRESULT)lParam;
        SendMessageW(g_hProgress, PBM_SETMARQUEE, FALSE, 0);
        EnableWindow(g_hKeyBtn, TRUE);
        EnableWindow(g_hKeyEdit, TRUE);

        if (SUCCEEDED(hr)) {
            SendMessageW(g_hStatusIcon, STM_SETICON, (WPARAM)LoadIconW(NULL, IDI_SHIELD), 0);
            SetWindowTextW(g_hStatusText, L"Key hop le.");
            SetWindowLongPtrW(g_hStatusText, GWLP_USERDATA, 1);
            InvalidateRect(g_hStatusText, NULL, TRUE);

            if (MessageBoxW(hwnd,
                    L"Key hop le! Ban co muon don ban quyen trai phep (neu co) ngay bay gio khong?",
                    L"Key hop le", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                g_busy = true;
                SetWindowTextW(g_hLogEdit, L"");
                EnableWindow(g_hKeyBtn, FALSE);
                EnableWindow(g_hKeyEdit, FALSE);
                SendMessageW(g_hProgress, PBM_SETMARQUEE, TRUE, 50);
                CreateThread(NULL, 0, CleanupThreadProc, NULL, 0, NULL);
            } else {
                g_busy = false;
            }
        } else {
            SendMessageW(g_hStatusIcon, STM_SETICON, (WPARAM)LoadIconW(NULL, IDI_ERROR), 0);
            SetWindowTextW(g_hStatusText, L"Key hop le.");
            SetWindowLongPtrW(g_hStatusText, GWLP_USERDATA, 2);
            InvalidateRect(g_hStatusText, NULL, TRUE);
            MessageBoxW(hwnd, L"Key khong hop le hoac bi Microsoft tu choi. Vui long kiem tra lai.",
                        L"Key khong hop le", MB_ICONERROR);
            g_busy = false;
        }
        return 0;
    }

    case WM_APP_CLEANUP_DONE: {
        SendMessageW(g_hProgress, PBM_SETMARQUEE, FALSE, 0);
        MessageBoxW(hwnd, L"Hoan tat! File goc da duoc sao luu(.bak). Khoi dong lai may de ap dụng.",
                    L"Hoan tat", MB_ICONINFORMATION);
        ShowWindow(g_hRadioNow, SW_SHOW);
        ShowWindow(g_hRadioLater, SW_SHOW);
        LayoutControls(hwnd);
        g_busy = false;
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wParam;
        HWND hCtl = (HWND)lParam;
        if (hCtl == g_hStatusText) {
            LONG_PTR state = GetWindowLongPtrW(hCtl, GWLP_USERDATA);
            SetBkMode(hdc, TRANSPARENT);
            if (state == 1)      SetTextColor(hdc, RGB(0, 128, 0));   // xanh la - sach
            else if (state == 2) SetTextColor(hdc, RGB(200, 0, 0));   // do - phat hien crack
            else                 SetTextColor(hdc, RGB(0, 0, 0));
            return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
        }
        break;
    }

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow) {
    SetConsoleOutputCP(CP_UTF8);
    std::wcout.rdbuf(&g_logStreambuf); // moi std::wcout trong toan bo chuong trinh se chay ra Edit control

    if (!IsRunAsAdmin()) {
        MessageBoxW(NULL, L"Vui long chay lai chuong trinh Administrator.",
                    L"Can quyen Administrator", MB_ICONWARNING | MB_OK);
        return 1;
    }

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"LicenseCheckerMainWnd";
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.hIcon = LoadIconW(NULL, IDI_SHIELD);
    RegisterClassW(&wc);

    g_hMain = CreateWindowExW(0, wc.lpszClassName, L"License & Crack-Trace Checker",
                               WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 760, 580,
                               NULL, NULL, hInstance, NULL);
    if (!g_hMain) return 1;

    ShowWindow(g_hMain, nCmdShow);
    UpdateWindow(g_hMain);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
