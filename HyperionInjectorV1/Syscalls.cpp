#include "syscalls.hpp"
#include <Windows.h>
#include <vector>
#include <iostream>

typedef LONG NTSTATUS;
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)


typedef struct _UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING, * PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES
{
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID
{
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID, * PCLIENT_ID;


DWORD GetSyscallId(const char* name)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    BYTE* stub = (BYTE*)GetProcAddress(ntdll, name);
    if (!stub) return 0;

    // Look for MOV EAX, imm32
    for (int i = 0; i < 30; i++)
    {
        if (stub[i] == 0xB8)
            return *(DWORD*)(stub + i + 1);
    }

    return 0;
}


template<typename Fn>
Fn MakeStub(DWORD syscall_id)
{
    unsigned char syscall_stub[] =
    {
        0x4C, 0x8B, 0xD1,               // mov r10, rcx
        0xB8, 0x00, 0x00, 0x00, 0x00,   // mov eax, syscall_id
        0x0F, 0x05,                     // syscall
        0xC3                            // ret
    };

    BYTE* stub = (BYTE*)VirtualAlloc(nullptr, sizeof(syscall_stub),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE);

    if (!stub) return nullptr;

    memcpy(stub, syscall_stub, sizeof(syscall_stub));
    *(DWORD*)(stub + 4) = syscall_id;

    return reinterpret_cast<Fn>(stub);
}


typedef NTSTATUS(NTAPI* pNtOpenProcess)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
typedef NTSTATUS(NTAPI* pNtOpenThread)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
typedef NTSTATUS(NTAPI* pNtReadVM)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* pNtWriteVM)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* pNtAllocVM)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS(NTAPI* pNtFreeVM)(HANDLE, PVOID*, PSIZE_T, ULONG);
typedef NTSTATUS(NTAPI* pNtSuspendThread)(HANDLE, PULONG);
typedef NTSTATUS(NTAPI* pNtGetContextThread)(HANDLE, PCONTEXT);


pNtOpenProcess      g_NtOpenProcess = nullptr;
pNtOpenThread       g_NtOpenThread = nullptr;
pNtReadVM           g_NtReadVM = nullptr;
pNtWriteVM          g_NtWriteVM = nullptr;
pNtAllocVM          g_NtAllocVM = nullptr;
pNtFreeVM           g_NtFreeVM = nullptr;
pNtSuspendThread    g_NtSuspendThread = nullptr;
pNtGetContextThread g_NtGetCtx = nullptr;

std::vector<PVOID> stubs;

// ============================= Init =============================
bool InitSyscalls()
{
    DWORD idOpenProc = GetSyscallId("NtOpenProcess");
    DWORD idOpenThread = GetSyscallId("NtOpenThread");
    DWORD idRead = GetSyscallId("NtReadVirtualMemory");
    DWORD idWrite = GetSyscallId("NtWriteVirtualMemory");
    DWORD idAlloc = GetSyscallId("NtAllocateVirtualMemory");
    DWORD idFree = GetSyscallId("NtFreeVirtualMemory");
    DWORD idSuspend = GetSyscallId("NtSuspendThread");
    DWORD idGetCtx = GetSyscallId("NtGetContextThread");

    if (!idOpenProc || !idRead || !idWrite || !idAlloc ||
        !idFree || !idOpenThread || !idSuspend || !idGetCtx)
        return false;

    g_NtOpenProcess = MakeStub<pNtOpenProcess>(idOpenProc);
    g_NtOpenThread = MakeStub<pNtOpenThread>(idOpenThread);
    g_NtReadVM = MakeStub<pNtReadVM>(idRead);
    g_NtWriteVM = MakeStub<pNtWriteVM>(idWrite);
    g_NtAllocVM = MakeStub<pNtAllocVM>(idAlloc);
    g_NtFreeVM = MakeStub<pNtFreeVM>(idFree);
    g_NtSuspendThread = MakeStub<pNtSuspendThread>(idSuspend);
    g_NtGetCtx = MakeStub<pNtGetContextThread>(idGetCtx);

    stubs = {
        (PVOID)g_NtOpenProcess, (PVOID)g_NtOpenThread, (PVOID)g_NtReadVM,
        (PVOID)g_NtWriteVM, (PVOID)g_NtAllocVM, (PVOID)g_NtFreeVM,
        (PVOID)g_NtSuspendThread, (PVOID)g_NtGetCtx
    };

    return true;
}


void CleanupSyscalls()
{
    for (auto s : stubs)
        VirtualFree(s, 0, MEM_RELEASE);
}


HANDLE MyOpenProcess(DWORD access, BOOL inherit, DWORD pid)
{
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa{};
    CLIENT_ID cid{};

    oa.Length = sizeof(oa);
    cid.UniqueProcess = (HANDLE)pid;
    cid.UniqueThread = nullptr;

    if (!NT_SUCCESS(g_NtOpenProcess(&h, access, &oa, &cid)))
        return nullptr;

    return h;
}

BOOL MyReadProcessMemory(HANDLE hProc, LPCVOID addr, LPVOID buf, SIZE_T size, SIZE_T* out)
{
    return NT_SUCCESS(g_NtReadVM(hProc, (PVOID)addr, buf, size, out));
}

BOOL MyWriteProcessMemory(HANDLE hProc, LPVOID addr, LPCVOID buf, SIZE_T size, SIZE_T* out)
{
    return NT_SUCCESS(g_NtWriteVM(hProc, addr, (PVOID)buf, size, out));
}

LPVOID MyVirtualAllocEx(HANDLE hProc, LPVOID addr, SIZE_T size, DWORD type, DWORD protect)
{
    PVOID base = addr;
    SIZE_T region = size;

    if (!NT_SUCCESS(g_NtAllocVM(hProc, &base, 0, &region, type, protect)))
        return nullptr;

    return base;
}

BOOL MyVirtualFreeEx(HANDLE hProc, LPVOID addr, SIZE_T size, DWORD type)
{
    PVOID base = addr;
    SIZE_T region = size;

    return NT_SUCCESS(g_NtFreeVM(hProc, &base, &region, type));
}

HANDLE MyOpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    HANDLE h = nullptr;
    OBJECT_ATTRIBUTES oa{};
    CLIENT_ID cid{};

    oa.Length = sizeof(oa);
    cid.UniqueThread = (HANDLE)tid;

    if (!NT_SUCCESS(g_NtOpenThread(&h, access, &oa, &cid)))
        return nullptr;

    return h;
}

DWORD MySuspendThread(HANDLE hThread)
{
    ULONG count{};
    if (!NT_SUCCESS(g_NtSuspendThread(hThread, &count)))
        return (DWORD)-1;

    return count;
}

BOOL MyGetThreadContext(HANDLE hThread, PCONTEXT ctx)
{
    return NT_SUCCESS(g_NtGetCtx(hThread, ctx));
}
