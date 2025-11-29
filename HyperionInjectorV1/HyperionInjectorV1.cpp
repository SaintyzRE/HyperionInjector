#pragma once

#include <Windows.h>
#include <iostream>
#include <fstream>
#include <TlHelp32.h>
#include <stdio.h>
#include <string>
#include <shlwapi.h>

#include "syscalls.hpp"
#include "ntdll.h"

using f_LoadLibraryA = HINSTANCE(WINAPI*)(const char* lpLibFilename);
using f_GetProcAddress = FARPROC(WINAPI*)(HMODULE hModule, LPCSTR lpProcName);
using f_DLL_ENTRY_POINT = BOOL(WINAPI*)(void* hDll, DWORD dwReason, void* pReserved);

#ifdef _WIN64
using f_RtlAddFunctionTable = BOOL(WINAPIV*)(PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount, DWORD64 BaseAddress);
#endif

struct MANUAL_MAPPING_DATA
{
    f_LoadLibraryA pLoadLibraryA;
    f_GetProcAddress pGetProcAddress;
#ifdef _WIN64
    f_RtlAddFunctionTable pRtlAddFunctionTable;
#endif
    BYTE* pbase;
    HINSTANCE hMod;
    DWORD fdwReasonParam;
    LPVOID reservedParam;
    BOOL SEHSupport;
};

// Note: Exception support only x64 with build params /EHa or /EHc
bool ManualMapDll(HANDLE hProc, BYTE* pSrcData, SIZE_T FileSize, bool ClearHeader = true, bool ClearNonNeededSections = true, bool AdjustProtections = true, bool SEHExceptionSupport = true, DWORD fdwReason = DLL_PROCESS_ATTACH, LPVOID lpReserved = 0);
void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData);

#if defined(DISABLE_OUTPUT)
#define ILog(data, ...)
#else
#define ILog(text, ...) printf(text, __VA_ARGS__);
#endif

#ifdef _WIN64
#define CURRENT_ARCH IMAGE_FILE_MACHINE_AMD64
#else
#define CURRENT_ARCH IMAGE_FILE_MACHINE_I386
#endif

DWORD GetProcessIdByName(const std::wstring& processName) {
    PROCESSENTRY32 entry;
    entry.dwSize = sizeof(PROCESSENTRY32);

    // Take a snapshot of all running processes
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("Failed to take a snapshot of processes.");
    }

    DWORD pid = 0;
    if (Process32First(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, processName.c_str()) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);

    if (pid == 0) {
        throw std::runtime_error("Process not found.");
    }

    return pid;
}





bool ManualMapDll(HANDLE hProc, BYTE* pSrcData, SIZE_T FileSize, bool ClearHeader, bool ClearNonNeededSections, bool AdjustProtections, bool SEHExceptionSupport, DWORD fdwReason, LPVOID lpReserved) {
    IMAGE_NT_HEADERS* pOldNtHeader = nullptr;
    IMAGE_OPTIONAL_HEADER* pOldOptHeader = nullptr;
    IMAGE_FILE_HEADER* pOldFileHeader = nullptr;
    BYTE* pTargetBase = nullptr;

    if (reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_magic != 0x5A4D) { //"MZ"
        ILog("Invalid file\n");
        return false;
    }

    pOldNtHeader = reinterpret_cast<IMAGE_NT_HEADERS*>(pSrcData + reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_lfanew);
    pOldOptHeader = &pOldNtHeader->OptionalHeader;
    pOldFileHeader = &pOldNtHeader->FileHeader;

    if (pOldFileHeader->Machine != CURRENT_ARCH) {
        ILog("Invalid platform\n");
        return false;
    }

    ILog("File ok\n");

    SIZE_T allocationSize = pOldOptHeader->SizeOfImage;
    pTargetBase = reinterpret_cast<BYTE*>(VirtualAllocEx(hProc, nullptr, allocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!pTargetBase) {
        ILog("VirtualAllocEx for pTargetBase failed, error: 0x%X\n", GetLastError());
        return false;
    }
    else {
        ILog("Allocated target base at: %p, size: 0x%X\n", pTargetBase, allocationSize);
    }



    DWORD oldp = 0;
    if (!VirtualProtectEx(hProc, pTargetBase, allocationSize, PAGE_EXECUTE_READWRITE, &oldp)) {
        ILog("VirtualProtectEx for pTargetBase failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("Set protections to PAGE_EXECUTE_READWRITE for pTargetBase\n");
    }


    MANUAL_MAPPING_DATA data{ 0 };
    data.pLoadLibraryA = LoadLibraryA;
    data.pGetProcAddress = GetProcAddress;
#ifdef _WIN64
    data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)RtlAddFunctionTable;
#else
    SEHExceptionSupport = false;
#endif
    data.pbase = pTargetBase;
    data.fdwReasonParam = fdwReason;
    data.reservedParam = lpReserved;
    data.SEHSupport = SEHExceptionSupport;

    // File header
    if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, pOldOptHeader->SizeOfHeaders, nullptr)) {
        ILog("WriteProcessMemory for file header failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("File header written successfully at: %p, size: 0x%X\n", pTargetBase, pOldOptHeader->SizeOfHeaders);
    }


    IMAGE_SECTION_HEADER* pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader) {
        if (pSectionHeader->SizeOfRawData) {
            if (!WriteProcessMemory(hProc, pTargetBase + pSectionHeader->VirtualAddress, pSrcData + pSectionHeader->PointerToRawData, pSectionHeader->SizeOfRawData, nullptr)) {
                ILog("WriteProcessMemory for section %s failed, error: 0x%X\n", pSectionHeader->Name, GetLastError());
                VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
                return false;
            }
            else {
                ILog("Section %s written successfully at: %p, size: 0x%X\n", pSectionHeader->Name, pTargetBase + pSectionHeader->VirtualAddress, pSectionHeader->SizeOfRawData);
            }

        }
    }

    // Mapping params
    BYTE* MappingDataAlloc = reinterpret_cast<BYTE*>(VirtualAllocEx(hProc, nullptr, sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!MappingDataAlloc) {
        ILog("VirtualAllocEx for MappingDataAlloc failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("Allocated MappingDataAlloc at: %p, size: 0x%X\n", MappingDataAlloc, sizeof(MANUAL_MAPPING_DATA));
    }


    if (!WriteProcessMemory(hProc, MappingDataAlloc, &data, sizeof(MANUAL_MAPPING_DATA), nullptr)) {
        ILog("WriteProcessMemory for MappingDataAlloc failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("Mapping data written successfully at: %p\n", MappingDataAlloc);
    }


    // Shell code
    void* pShellcode = VirtualAllocEx(hProc, nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pShellcode) {
        ILog("VirtualAllocEx for pShellcode failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("Allocated pShellcode at: %p, size: 0x4000\n", pShellcode);
    }


    if (!WriteProcessMemory(hProc, pShellcode, Shellcode, 0x1000, nullptr)) {
        ILog("WriteProcessMemory for pShellcode failed, error: 0x%X\n", GetLastError());
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }
    else {
        ILog("Shellcode written successfully at: %p, size: 0x1000\n", pShellcode);
    }


    ILog("Mapped DLL at %p\n", pTargetBase);
    ILog("Mapping info at %p\n", MappingDataAlloc);
    ILog("Shell code at %p\n", pShellcode);

    ILog("Data allocated\n");

    const wchar_t* targetProcess = L"RobloxPlayerBeta.exe";

    DWORD processId = GetProcessIdByName(targetProcess);

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetProcessIdByName(targetProcess));

    MODULEENTRY32W currentModule{};
    currentModule.dwSize = sizeof(currentModule);

    PVOID win32uBase{};
    if (Module32FirstW(hSnap, &currentModule)) {
        do {
            char moduleName[MAX_PATH];
            size_t convertedChars = 0;
            wcstombs_s(&convertedChars, moduleName, MAX_PATH, currentModule.szModule, MAX_PATH - 1);

            if (std::strcmp(moduleName, "win32u.dll") == 0) {
                win32uBase = reinterpret_cast<PVOID>(currentModule.modBaseAddr);
            }
        } while (Module32NextW(hSnap, &currentModule));
    }
    else {
        std::printf("MODULE ITERATION FAILED!\n");
    }

    CloseHandle(hSnap);

    HWND rbx = FindWindowA(NULL, "Roblox");

    DWORD pid = 0;
    DWORD tid = GetWindowThreadProcessId(rbx, &pid);
    std::uintptr_t baseText = (std::uintptr_t)win32uBase + 0x1000;

    unsigned char shellcode[] = {
        0x48, 0xB9,                                     // mov rcx, <pData>
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Placeholder for pData (8 bytes)
        0x48, 0xB8,                                     // mov rax, <pShellcode>
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Placeholder for pShellcode (8 bytes)
        0xFF, 0xD0,                                     // call rax
        0x48, 0xB8,                                     // mov rax, <oldReturnValue>
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Placeholder for oldReturnValue (8 bytes)
        0xFF, 0xE0                                      // jmp rax
    };


    HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
    std::printf("Hijacking thread: %d\n", tid);

    DWORD result = SuspendThread(hThread);
    if (result == -1) {
        std::printf("Failed to suspend thread!\n");
    }
    else {
        CONTEXT threadCtx{};
        threadCtx.ContextFlags = CONTEXT_ALL;

        if (!GetThreadContext(hThread, &threadCtx)) {
            std::printf("Failed to get thread context!\n");
            CloseHandle(hThread);
            return false;
        }

        // Retrieve old return value off the stack
        std::uintptr_t oldReturnValue = 0;
        if (!ReadProcessMemory(hProc, (PVOID)threadCtx.Rsp, &oldReturnValue, sizeof(oldReturnValue), nullptr)) {
            ILog("ReadProcessMemory for oldReturnValue failed, error: 0x%X\n", GetLastError());
            CloseHandle(hThread);
            return false;
        }
        else {
            ILog("Read oldReturnValue: 0x%p\n", oldReturnValue);
        }

        if (!WriteProcessMemory(hProc, (PVOID)threadCtx.Rsp, &baseText, sizeof(baseText), nullptr)) {
            ILog("Failed to write the original return address to RSP: 0x%X\n", GetLastError());
            CloseHandle(hThread);
            VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
            return false;
        }
        else {
            ILog("Successfully wrote the original return address to RSP: %p\n", &baseText);
        }



        *(std::uintptr_t*)(&shellcode[2]) = reinterpret_cast<std::uintptr_t>(MappingDataAlloc); // pData
        *(std::uintptr_t*)(&shellcode[12]) = reinterpret_cast<std::uintptr_t>(pShellcode);        // pShellcode
        *(std::uintptr_t*)(&shellcode[24]) = oldReturnValue;
        if (!WriteProcessMemory(hProc, (PVOID)baseText, shellcode, sizeof(shellcode), nullptr)) {
            ILog("Failed to write the final shellcode at baseText: 0x%X\n", GetLastError());
            VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
            CloseHandle(hThread);
            return false;
        }
        else {
            ILog("Final shellcode written successfully at baseText: %p\n", baseText);
        }



        ResumeThread(hThread);
    }

    //CloseHandle(hThread);
    HINSTANCE hCheck = NULL;
    const int TIMEOUT_MS = 5000; // 5 seconds
    int elapsed = 0;
    const int interval = 10; // Check every 10 ms

    while (!hCheck && elapsed < TIMEOUT_MS) {
        DWORD exitcode = 0;
        GetExitCodeProcess(hProc, &exitcode);
        if (exitcode != STILL_ACTIVE) {
            ILog("Process crashed, exit code: %d\n", exitcode);
            TerminateProcess(hProc, 0);
            return false;
        }

        MANUAL_MAPPING_DATA data_checked{ 0 };
        ReadProcessMemory(hProc, MappingDataAlloc, &data_checked, sizeof(data_checked), nullptr);
        hCheck = data_checked.hMod;

        if (hCheck == (HINSTANCE)0x404040) {
            ILog("Wrong mapping ptr\n");
            VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
            return false;
        }
        else if (hCheck == (HINSTANCE)0x505050) {
            ILog("WARNING: Exception support failed!\n");
        }

        Sleep(interval);
        elapsed += interval;
    }

    if (!hCheck) {
        ILog("Timeout waiting for DLL mapping to complete.\n");
        // Handle cleanup
        VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        return false;
    }


    BYTE* emptyBuffer = (BYTE*)malloc(1024 * 1024 * 25); 
    if (emptyBuffer == nullptr) {
        ILog("Unable to allocate memory\n");
        return false;
    }
    memset(emptyBuffer, 0, 1024 * 1024 * 20);

    //CLEAR PE HEAD
    if (ClearHeader) {
        if (!WriteProcessMemory(hProc, pTargetBase, emptyBuffer, 0x1000, nullptr)) {
            ILog("WARNING!: Can't clear HEADER\n");
        }
    }
    //END CLEAR PE HEAD

    if (ClearNonNeededSections) {
        pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
        for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader) {
            if (pSectionHeader->Misc.VirtualSize) {
                if ((SEHExceptionSupport ? 0 : strcmp((char*)pSectionHeader->Name, ".pdata") == 0) ||
                    strcmp((char*)pSectionHeader->Name, ".rsrc") == 0 ||
                    strcmp((char*)pSectionHeader->Name, ".reloc") == 0) {
                    ILog("Processing %s removal\n", pSectionHeader->Name);
                    if (!WriteProcessMemory(hProc, pTargetBase + pSectionHeader->VirtualAddress, emptyBuffer, pSectionHeader->Misc.VirtualSize, nullptr)) {
                        ILog("Can't clear section %s: 0x%x\n", pSectionHeader->Name, GetLastError());
                    }
                }
            }
        }
    }

    if (AdjustProtections) {
        pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
        for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader) {
            if (pSectionHeader->Misc.VirtualSize) {
                DWORD old = 0;
                DWORD newP = PAGE_READONLY;

                if ((pSectionHeader->Characteristics & IMAGE_SCN_MEM_WRITE) > 0) {
                    newP = PAGE_READWRITE;
                }
                else if ((pSectionHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE) > 0) {
                    newP = PAGE_EXECUTE_READ;
                }
                if (VirtualProtectEx(hProc, pTargetBase + pSectionHeader->VirtualAddress, pSectionHeader->Misc.VirtualSize, newP, &old)) {
                    ILog("section %s set as %lX\n", (char*)pSectionHeader->Name, newP);
                }
                else {
                    ILog("FAIL: section %s not set as %lX\n", (char*)pSectionHeader->Name, newP);
                }
            }
        }
        DWORD old = 0;
        VirtualProtectEx(hProc, pTargetBase, IMAGE_FIRST_SECTION(pOldNtHeader)->VirtualAddress, PAGE_READONLY, &old);
    }

    Sleep(1000);
    if (!WriteProcessMemory(hProc, pShellcode, emptyBuffer, 0x1000, nullptr)) {
        ILog("WARNING: Can't clear shellcode\n");
    }
    if (!VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE)) {
        ILog("WARNING: can't release shell code memory\n");
    }
    if (!VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE)) {
        ILog("WARNING: can't release mapping data memory\n");
    }
    free(emptyBuffer);


    return true;
}

#define RELOC_FLAG32(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_HIGHLOW)
#define RELOC_FLAG64(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_DIR64)

#ifdef _WIN64
#define RELOC_FLAG RELOC_FLAG64
#else
#define RELOC_FLAG RELOC_FLAG32
#endif

#pragma runtime_checks( "", off )
#pragma optimize( "", off )
void __stdcall Shellcode(MANUAL_MAPPING_DATA* pData) {
    if (!pData) {
        pData->hMod = (HINSTANCE)0x404040;
        return;
    }

    BYTE* pBase = pData->pbase;
    auto* pOpt = &reinterpret_cast<IMAGE_NT_HEADERS*>(pBase + reinterpret_cast<IMAGE_DOS_HEADER*>((uintptr_t)pBase)->e_lfanew)->OptionalHeader;

    auto _LoadLibraryA = pData->pLoadLibraryA;
    auto _GetProcAddress = pData->pGetProcAddress;
#ifdef _WIN64
    auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
#endif
    auto _DllMain = reinterpret_cast<f_DLL_ENTRY_POINT>(pBase + pOpt->AddressOfEntryPoint);

    // Handle base relocations
    BYTE* LocationDelta = pBase - pOpt->ImageBase;
    if (LocationDelta && pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        auto* pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
        const auto* pRelocEnd = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<uintptr_t>(pRelocData) + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
        while (pRelocData < pRelocEnd && pRelocData->SizeOfBlock) {
            UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            WORD* pRelativeInfo = reinterpret_cast<WORD*>(pRelocData + 1);

            for (UINT i = 0; i != AmountOfEntries; ++i, ++pRelativeInfo) {
                if (RELOC_FLAG(*pRelativeInfo)) {
                    UINT_PTR* pPatch = reinterpret_cast<UINT_PTR*>(pBase + pRelocData->VirtualAddress + ((*pRelativeInfo) & 0xFFF));
                    *pPatch += reinterpret_cast<UINT_PTR>(LocationDelta);
                }
            }
            pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<BYTE*>(pRelocData) + pRelocData->SizeOfBlock);
        }
    }

    // Resolve imports
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* pImportDescr = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (pImportDescr->Name) {
            char* szMod = reinterpret_cast<char*>(pBase + pImportDescr->Name);
            HINSTANCE hDll = _LoadLibraryA(szMod);

            ULONG_PTR* pThunkRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->OriginalFirstThunk);
            ULONG_PTR* pFuncRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->FirstThunk);

            if (!pThunkRef)
                pThunkRef = pFuncRef;

            for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, reinterpret_cast<char*>(*pThunkRef & 0xFFFF));
                }
                else {
                    auto* pImport = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(pBase + (*pThunkRef));
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
                }
            }
            ++pImportDescr;
        }
    }

    // Execute TLS callbacks
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        auto* pTLS = reinterpret_cast<IMAGE_TLS_DIRECTORY*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        auto* pCallback = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(pTLS->AddressOfCallBacks);
        for (; pCallback && *pCallback; ++pCallback)
            (*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    bool ExceptionSupportFailed = false;

#ifdef _WIN64

    if (pData->SEHSupport) {
        auto excep = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excep.Size) {
            if (!_RtlAddFunctionTable(
                reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(pBase + excep.VirtualAddress),
                excep.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY), (DWORD64)pBase)) {
                ExceptionSupportFailed = true;
            }
        }
    }

#endif

    // Call DllMain
    _DllMain(pBase, pData->fdwReasonParam, pData->reservedParam);

    // Set hMod to indicate success or failure
    if (ExceptionSupportFailed)
        pData->hMod = reinterpret_cast<HINSTANCE>(0x505050);
    else
        pData->hMod = reinterpret_cast<HINSTANCE>(pBase);
}



DWORD GetProcessIdByName(const wchar_t* processName) {
    PROCESSENTRY32 processEntry;
    processEntry.dwSize = sizeof(PROCESSENTRY32);

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    if (Process32First(snapshot, &processEntry)) {
        do {
            if (wcscmp(processEntry.szExeFile, processName) == 0) {
                CloseHandle(snapshot);
                return processEntry.th32ProcessID;
            }
        } while (Process32Next(snapshot, &processEntry));
    }

    CloseHandle(snapshot);
    return 0;
}





int main() {

    if (!InitSyscalls()) {
        printf("Failed to initialize syscalls!\n");
        system("PAUSE");
        return -9;
    }

    const wchar_t* dllPath = L"Module.dll";
    const wchar_t* processName = L"RobloxPlayerBeta.exe";

    DWORD PID = GetProcessIdByName(processName);

    if (PID == 0) {
        printf("Process not found: %ls\n", processName);
        system("pause");
        return -1;
    }

    printf("Process pid: %d\n", PID);

    TOKEN_PRIVILEGES priv = { 0 };
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        priv.PrivilegeCount = 1;
        priv.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        if (LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &priv.Privileges[0].Luid))
            AdjustTokenPrivileges(hToken, FALSE, &priv, 0, NULL, NULL);

        CloseHandle(hToken);
    }

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, PID);
    if (!hProc) {
        DWORD Err = GetLastError();
        printf("OpenProcess failed: 0x%X\n", Err);
        system("PAUSE");
        return -2;
    }

    if (GetFileAttributes(dllPath) == INVALID_FILE_ATTRIBUTES) {
        printf("DLL file doesn't exist: %ls\n", dllPath);
        CloseHandle(hProc);
        return -4;
    }

    std::ifstream File(dllPath, std::ios::binary | std::ios::ate);
    if (File.fail()) {
        printf("Opening the file failed: %X\n", (DWORD)File.rdstate());
        File.close();
        CloseHandle(hProc);
        return -5;
    }

    auto FileSize = File.tellg();
    if (FileSize < 0x1000) {
        printf("Filesize invalid.\n");
        File.close();
        CloseHandle(hProc);
        return -6;
    }

    BYTE* pSrcData = new BYTE[(UINT_PTR)FileSize];
    if (!pSrcData) {
        printf("Can't allocate memory for DLL file.\n");
        File.close();
        CloseHandle(hProc);
        return -7;
    }

    File.seekg(0, std::ios::beg);
    File.read((char*)(pSrcData), FileSize);
    File.close();

    printf("Mapping...\n");
    if (!ManualMapDll(hProc, pSrcData, FileSize)) {
        delete[] pSrcData;
        CloseHandle(hProc);
        printf("Error while mapping.\n");
        system("PAUSE");
        return -8;
    }

    delete[] pSrcData;
    CloseHandle(hProc);


    printf("DLL injected!\n");
    return 0;
}