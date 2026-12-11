#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <new>
#include <string>
#include <vector>

#include "guid.h"

#ifndef NEGOSSP_NAME_A
#define NEGOSSP_NAME_A "Negotiate"
#endif

static LONG g_cDllRef = 0;

void DllAddRef() { InterlockedIncrement(&g_cDllRef); }
void DllRelease() { InterlockedDecrement(&g_cDllRef); }

// Field descriptors shown on the Windows Lock Screen tile
enum BIO_FIELD_ID {
    BFI_TILEIMAGE = 0,
    BFI_LABEL = 1,
    BFI_STATUS = 2,
    BFI_NUM_FIELDS = 3
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_rgFieldDescriptors[] = {
    { BFI_TILEIMAGE, CPFT_TILE_IMAGE, const_cast<LPWSTR>(L"BioUnlock"), GUID_NULL },
    { BFI_LABEL,     CPFT_LARGE_TEXT, const_cast<LPWSTR>(L"BioUnlock"), GUID_NULL },
    { BFI_STATUS,    CPFT_SMALL_TEXT, const_cast<LPWSTR>(L"Status"),    GUID_NULL },
};

static const CREDENTIAL_PROVIDER_FIELD_STATE g_rgFieldStates[] = {
    CPFS_DISPLAY_IN_BOTH,
    CPFS_DISPLAY_IN_BOTH,
    CPFS_DISPLAY_IN_SELECTED_TILE,
};

static std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), &out[0], len);
    return out;
}

static HRESULT DupCoTaskStr(const wchar_t* src, LPWSTR* ppDst) {
    if (!ppDst) return E_POINTER;
    *ppDst = nullptr;
    size_t len = wcslen(src);
    size_t bytes = (len + 1) * sizeof(wchar_t);
    LPWSTR dst = (LPWSTR)CoTaskMemAlloc(bytes);
    if (!dst) return E_OUTOFMEMORY;
    memcpy(dst, src, bytes);
    *ppDst = dst;
    return S_OK;
}

static HRESULT LookupNegotiatePackage(ULONG* pulAuthPackage) {
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != 0) return HRESULT_FROM_NT(status);

    LSA_STRING pkgName;
    pkgName.Buffer = const_cast<PCHAR>(NEGOSSP_NAME_A);
    pkgName.Length = (USHORT)strlen(NEGOSSP_NAME_A);
    pkgName.MaximumLength = pkgName.Length;

    ULONG pkgId = 0;
    status = LsaLookupAuthenticationPackage(hLsa, &pkgName, &pkgId);
    LsaDeregisterLogonProcess(hLsa);

    if (status != 0) return HRESULT_FROM_NT(status);
    *pulAuthPackage = pkgId;
    return S_OK;
}

// Packs KERB_INTERACTIVE_UNLOCK_LOGON with relative UNICODE_STRING offsets for LsaLogonUser / LogonUI
static HRESULT PackKerbUnlockLogon(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& password,
    BYTE** prgb,
    DWORD* pcb)
{
    std::wstring resolvedDomain = domain;
    if (resolvedDomain.empty() || resolvedDomain == L".") {
        wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(compName, &compLen)) {
            resolvedDomain = compName;
        }
    }

    const size_t cbDomain = resolvedDomain.size() * sizeof(wchar_t);
    const size_t cbUser   = username.size() * sizeof(wchar_t);
    const size_t cbPass   = password.size() * sizeof(wchar_t);
    const size_t cbHeader = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    const size_t cbTotal  = cbHeader + cbDomain + cbUser + cbPass;

    BYTE* pBuf = (BYTE*)CoTaskMemAlloc(cbTotal);
    if (!pBuf) return E_OUTOFMEMORY;
    ZeroMemory(pBuf, cbTotal);

    auto* pkiul = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(pBuf);
    pkiul->Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION)
        ? KerbWorkstationUnlockLogon
        : KerbInteractiveLogon;

    BYTE* pCur = pBuf + cbHeader;

    auto writeUnicodeStr = [&](UNICODE_STRING& us, const std::wstring& s, size_t cb) {
        us.Length = (USHORT)cb;
        us.MaximumLength = (USHORT)cb;
        if (cb > 0) {
            memcpy(pCur, s.data(), cb);
            // Relative offset from start of serialized structure
            us.Buffer = reinterpret_cast<PWSTR>(pCur - pBuf);
            pCur += cb;
        } else {
            us.Buffer = nullptr;
        }
    };

    writeUnicodeStr(pkiul->Logon.LogonDomainName, resolvedDomain, cbDomain);
    writeUnicodeStr(pkiul->Logon.UserName, username, cbUser);
    writeUnicodeStr(pkiul->Logon.Password, password, cbPass);

    *prgb = pBuf;
    *pcb = (DWORD)cbTotal;
    return S_OK;
}

class CBioUnlockCredential : public ICredentialProviderCredential {
public:
    CBioUnlockCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus)
        : m_cRef(1), m_cpus(cpus), m_hasCreds(false)
    {
        InitializeCriticalSection(&m_cs);
        DllAddRef();
    }

    ~CBioUnlockCredential() {
        ClearCredentials();
        DeleteCriticalSection(&m_cs);
        DllRelease();
    }

    void SetRemoteCredentials(const std::wstring& domain, const std::wstring& user, const std::wstring& pass) {
        EnterCriticalSection(&m_cs);
        m_domain = domain;
        m_username = user;
        m_password = pass;
        m_hasCreds = true;
        LeaveCriticalSection(&m_cs);
    }

    bool HasRemoteCredentials() {
        EnterCriticalSection(&m_cs);
        bool has = m_hasCreds;
        LeaveCriticalSection(&m_cs);
        return has;
    }

    void ClearCredentials() {
        EnterCriticalSection(&m_cs);
        if (!m_password.empty()) {
            SecureZeroMemory(&m_password[0], m_password.size() * sizeof(wchar_t));
            m_password.clear();
        }
        m_domain.clear();
        m_username.clear();
        m_hasCreds = false;
        LeaveCriticalSection(&m_cs);
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_cRef);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProviderCredential)) {
            *ppv = static_cast<ICredentialProviderCredential*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents*) override { return S_OK; }
    IFACEMETHODIMP UnAdvise() override { return S_OK; }
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        if (pbAutoLogon) *pbAutoLogon = HasRemoteCredentials() ? TRUE : FALSE;
        return S_OK;
    }
    IFACEMETHODIMP SetDeselected() override { return S_OK; }

    IFACEMETHODIMP GetFieldState(
        DWORD dwFieldID,
        CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override
    {
        if (dwFieldID >= BFI_NUM_FIELDS) return E_INVALIDARG;
        *pcpfs = g_rgFieldStates[dwFieldID];
        *pcpfis = CPFIS_NONE;
        return S_OK;
    }

    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) override {
        if (dwFieldID == BFI_LABEL) {
            return DupCoTaskStr(L"BioUnlock (Телефон)", ppwsz);
        }
        if (dwFieldID == BFI_STATUS) {
            return DupCoTaskStr(L"Откройте BioUnlock на телефоне и приложите палец", ppwsz);
        }
        return E_INVALIDARG;
    }

    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP* phbmp) override {
        *phbmp = nullptr;
        return E_NOTIMPL;
    }

    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, LPCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        ZeroMemory(pcpcs, sizeof(*pcpcs));
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        std::wstring domain, user, pass;
        EnterCriticalSection(&m_cs);
        bool has = m_hasCreds;
        if (has) {
            domain = m_domain;
            user = m_username;
            pass = m_password;
        }
        LeaveCriticalSection(&m_cs);

        if (!has) {
            if (ppwszOptionalStatusText) {
                DupCoTaskStr(L"Ожидание подтверждения отпечатком пальца с телефона...", ppwszOptionalStatusText);
            }
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
            return S_OK;
        }

        ULONG authPkg = 0;
        HRESULT hr = LookupNegotiatePackage(&authPkg);
        if (FAILED(hr)) {
            ClearCredentials();
            return hr;
        }

        BYTE* pBuf = nullptr;
        DWORD cbBuf = 0;
        hr = PackKerbUnlockLogon(m_cpus, domain, user, pass, &pBuf, &cbBuf);

        // Always wipe temporary password copy and stored credential immediately
        if (!pass.empty()) SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
        ClearCredentials();

        if (FAILED(hr)) return hr;

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_BioUnlockCredentialProvider;
        pcpcs->rgbSerialization = pBuf;
        pcpcs->cbSerialization = cbBuf;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(
        NTSTATUS,
        NTSTATUS,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
        return S_OK;
    }

private:
    LONG m_cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus;
    CRITICAL_SECTION m_cs;
    std::wstring m_domain;
    std::wstring m_username;
    std::wstring m_password;
    bool m_hasCreds;
};

class CBioUnlockProvider : public ICredentialProvider {
public:
    CBioUnlockProvider()
        : m_cRef(1)
        , m_cpus(CPUS_INVALID)
        , m_pCredential(nullptr)
        , m_pEvents(nullptr)
        , m_upAdviseContext(0)
        , m_hStopEvent(nullptr)
        , m_hPipeThread(nullptr)
    {
        DllAddRef();
    }

    ~CBioUnlockProvider() {
        StopPipeThread();
        if (m_pCredential) { m_pCredential->Release(); m_pCredential = nullptr; }
        if (m_pEvents) { m_pEvents->Release(); m_pEvents = nullptr; }
        DllRelease();
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_cRef);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProvider)) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) {
            return E_NOTIMPL;
        }
        m_cpus = cpus;
        if (!m_pCredential) {
            m_pCredential = new (std::nothrow) CBioUnlockCredential(cpus);
            if (!m_pCredential) return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        StopPipeThread();
        if (m_pEvents) { m_pEvents->Release(); m_pEvents = nullptr; }
        if (pcpe) {
            m_pEvents = pcpe;
            m_pEvents->AddRef();
            m_upAdviseContext = upAdviseContext;
            StartPipeThread();
        }
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        StopPipeThread();
        if (m_pEvents) { m_pEvents->Release(); m_pEvents = nullptr; }
        m_upAdviseContext = 0;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        *pdwCount = BFI_NUM_FIELDS;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (dwIndex >= BFI_NUM_FIELDS || !ppcpfd) return E_INVALIDARG;
        auto* pfd = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!pfd) return E_OUTOFMEMORY;
        *pfd = g_rgFieldDescriptors[dwIndex];
        HRESULT hr = DupCoTaskStr(g_rgFieldDescriptors[dwIndex].pszLabel, &pfd->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(pfd);
            return hr;
        }
        *ppcpfd = pfd;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        *pdwCount = m_pCredential ? 1 : 0;
        *pdwDefault = m_pCredential ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = (m_pCredential && m_pCredential->HasRemoteCredentials()) ? TRUE : FALSE;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (dwIndex != 0 || !m_pCredential || !ppcpc) return E_INVALIDARG;
        *ppcpc = m_pCredential;
        m_pCredential->AddRef();
        return S_OK;
    }

private:
    void StartPipeThread() {
        m_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (m_hStopEvent) {
            m_hPipeThread = CreateThread(nullptr, 0, PipeThreadProc, this, 0, nullptr);
        }
    }

    void StopPipeThread() {
        if (m_hStopEvent) {
            SetEvent(m_hStopEvent);
        }
        if (m_hPipeThread) {
            CancelSynchronousIo(m_hPipeThread);
            WaitForSingleObject(m_hPipeThread, 3000);
            CloseHandle(m_hPipeThread);
            m_hPipeThread = nullptr;
        }
        if (m_hStopEvent) {
            CloseHandle(m_hStopEvent);
            m_hStopEvent = nullptr;
        }
    }

    static DWORD WINAPI PipeThreadProc(LPVOID lpParam) {
        auto* self = static_cast<CBioUnlockProvider*>(lpParam);
        self->PipeLoop();
        return 0;
    }

    void PipeLoop() {
        while (WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) {
            HANDLE hPipe = CreateFileW(
                BIOUNLOCK_PIPE_NAME,
                GENERIC_READ | GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                nullptr);

            if (hPipe == INVALID_HANDLE_VALUE) {
                WaitForSingleObject(m_hStopEvent, 1500);
                continue;
            }

            std::string lineBuf;
            char chunk[1024];
            OVERLAPPED ov = {};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

            while (ov.hEvent && WaitForSingleObject(m_hStopEvent, 0) != WAIT_OBJECT_0) {
                ResetEvent(ov.hEvent);
                DWORD bytesRead = 0;
                BOOL ok = ReadFile(hPipe, chunk, sizeof(chunk), &bytesRead, &ov);
                if (!ok) {
                    DWORD err = GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        HANDLE waits[2] = { m_hStopEvent, ov.hEvent };
                        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                        if (wr == WAIT_OBJECT_0) {
                            CancelIoEx(hPipe, &ov);
                            break;
                        }
                        if (!GetOverlappedResult(hPipe, &ov, &bytesRead, FALSE)) {
                            break;
                        }
                    } else {
                        break;
                    }
                }

                if (bytesRead == 0) break;
                lineBuf.append(chunk, bytesRead);

                size_t nl;
                while ((nl = lineBuf.find('\n')) != std::string::npos) {
                    std::string line = lineBuf.substr(0, nl);
                    lineBuf.erase(0, nl + 1);
                    ProcessLine(line);
                    SecureZeroMemory(&line[0], line.size());
                }
            }

            if (ov.hEvent) CloseHandle(ov.hEvent);
            CloseHandle(hPipe);
            WaitForSingleObject(m_hStopEvent, 1000);
        }
    }

    void ProcessLine(const std::string& line) {
        // Expected: UNLOCK\t<domain>\t<username>\t<password>
        const std::string prefix = "UNLOCK\t";
        if (line.rfind(prefix, 0) != 0) return;

        size_t p1 = prefix.size();
        size_t p2 = line.find('\t', p1);
        if (p2 == std::string::npos) return;
        size_t p3 = line.find('\t', p2 + 1);
        if (p3 == std::string::npos) return;

        std::string domainUtf8 = line.substr(p1, p2 - p1);
        std::string userUtf8   = line.substr(p2 + 1, p3 - (p2 + 1));
        std::string passUtf8   = line.substr(p3 + 1);

        if (m_pCredential && m_pEvents) {
            m_pCredential->SetRemoteCredentials(
                Utf8ToWide(domainUtf8),
                Utf8ToWide(userUtf8),
                Utf8ToWide(passUtf8));
            // Trigger LogonUI to re-query GetCredentialCount -> auto-logon!
            m_pEvents->CredentialsChanged(m_upAdviseContext);
        }

        if (!passUtf8.empty()) SecureZeroMemory(&passUtf8[0], passUtf8.size());
    }

    LONG m_cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus;
    CBioUnlockCredential* m_pCredential;
    ICredentialProviderEvents* m_pEvents;
    UINT_PTR m_upAdviseContext;
    HANDLE m_hStopEvent;
    HANDLE m_hPipeThread;
};

class CBioUnlockClassFactory : public IClassFactory {
public:
    CBioUnlockClassFactory() : m_cRef(1) { DllAddRef(); }
    ~CBioUnlockClassFactory() { DllRelease(); }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        ULONG c = InterlockedDecrement(&m_cRef);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* pProvider = new (std::nothrow) CBioUnlockProvider();
        if (!pProvider) return E_OUTOFMEMORY;
        HRESULT hr = pProvider->QueryInterface(riid, ppv);
        pProvider->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) DllAddRef(); else DllRelease();
        return S_OK;
    }

private:
    LONG m_cRef;
};

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() {
    return (g_cDllRef == 0) ? S_OK : S_FALSE;
}

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!IsEqualCLSID(rclsid, CLSID_BioUnlockCredentialProvider)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    auto* pFactory = new (std::nothrow) CBioUnlockClassFactory();
    if (!pFactory) return E_OUTOFMEMORY;
    HRESULT hr = pFactory->QueryInterface(riid, ppv);
    pFactory->Release();
    return hr;
}

BOOL WINAPI DllMain(HINSTANCE hinstDll, DWORD dwReason, LPVOID) {
    if (dwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDll);
    }
    return TRUE;
}
