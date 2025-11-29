#pragma once
#include <Windows.h>



HANDLE MyOpenProcess(DWORD access, BOOL inherit, DWORD pid);
BOOL   MyReadProcessMemory(HANDLE hProc, LPCVOID addr, LPVOID buf, SIZE_T size, SIZE_T* out);
BOOL   MyWriteProcessMemory(HANDLE hProc, LPVOID addr, LPCVOID buf, SIZE_T size, SIZE_T* out);

LPVOID MyVirtualAllocEx(HANDLE hProc, LPVOID addr, SIZE_T size, DWORD type, DWORD protect);
BOOL   MyVirtualFreeEx(HANDLE hProc, LPVOID addr, SIZE_T size, DWORD type);

HANDLE MyOpenThread(DWORD access, BOOL inherit, DWORD tid);
DWORD  MySuspendThread(HANDLE hThread);
BOOL   MyGetThreadContext(HANDLE hThread, PCONTEXT ctx);

bool InitSyscalls();
void CleanupSyscalls();


#define OpenProcess(access, inherit, pid) \
        MyOpenProcess((access), (inherit), (pid))

#define ReadProcessMemory(h, addr, buf, size, out) \
        MyReadProcessMemory((h), (addr), (buf), (size), (out))




#define VirtualAllocEx(hProc, addr, size, type, protect) \
        MyVirtualAllocEx((hProc), (addr), (size), (type), (protect))

#define VirtualFreeEx(hProc, addr, size, type) \
        MyVirtualFreeEx((hProc), (addr), (size), (type))


#define OpenThread(access, inherit, tid) \
        MyOpenThread((access), (inherit), (tid))

#define SuspendThread(hThread) \
        MySuspendThread((hThread))

#define GetThreadContext(hThread, ctx) \
        MyGetThreadContext((hThread), (ctx))

