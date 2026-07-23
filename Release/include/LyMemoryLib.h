#pragma once
#ifndef LyMemoryLib__h
#define LyMemoryLib__h
#define _CRT_SECURE_NO_WARNINGS
#include <iostream>
#include <Windows.h>

#pragma comment(lib,"user32.lib")
#pragma comment(lib,"advapi32.lib")

typedef struct
{
	ULONG64 Address;
	DWORD Offset[32];
	DWORD OffsetSize;
	DWORD64 Data;
}ProcessDeviationMemory;

typedef struct r3Buffer
{
	ULONG64 Address;
	ULONG64 Buffer;
	ULONG64 size;
}appBuffer;

typedef struct ModuleInfoStruct
{
	CHAR ModuleName[2048];
}ModuleInfoStruct, *pModuleInfoStruct;

#define IOCTL_IO_SetPID                   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_ReadMemory               CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_WriteMemory              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_GetModuleAddress         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_GetSystemRoutineAddr     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_CreateAllocMemory        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_RemoveAllocMemory        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_ReadDeviationMemory32      0x808
#define IOCTL_IO_ReadDeviationMemory64      0x809

class __declspec(dllexport) LyMemoryDrvCtrl
{
public:
	LyMemoryDrvCtrl();

	~LyMemoryDrvCtrl();

	BOOL Install(PCHAR pSysPath, PCHAR pServiceName, PCHAR pDisplayName);
	BOOL Start();
	BOOL Stop();
	BOOL Remove();
	BOOL Open(PCHAR pLinkName);
	VOID InstallAndRun();
	VOID RemoveAndStop();
	BOOL IoControl(DWORD dwIoCode, PVOID InBuff, DWORD InBuffLen, PVOID OutBuff, DWORD OutBuffLen, DWORD *RealRetBytes);
	BOOL SetPid(DWORD Pid);

	template <typename T>
	BOOL Read(ULONG64 address, T* ret);

	template <typename T>
	BOOL Write(ULONG64 address, T data);

	BOOL ReadMemoryDWORD(ULONG64 addre, DWORD * ret);
	BOOL ReadMemoryDWORD64(ULONG64 addre, DWORD64 * ret);
	BOOL ReadMemoryBytes(ULONG64 addre, BYTE **ret, DWORD sizes);
	BOOL ReadMemoryFloat(ULONG64 addre, float* ret);
	BOOL ReadMemoryDouble(ULONG64 addre, double* ret);
	BOOL WriteMemoryBytes(ULONG64 addre, BYTE * data, DWORD sizes);
	BOOL WriteMemoryDWORD(ULONG64 addre, DWORD ret);
	BOOL WriteMemoryDWORD64(ULONG64 addre, DWORD64 ret);
	BOOL WriteMemoryFloat(ULONG64 addre, float ret);
	BOOL WriteMemoryDouble(ULONG64 addre, double ret);
	DWORD ReadDeviationMemory32(ProcessDeviationMemory *read_offset_struct);
	DWORD64 ReadDeviationMemory64(ProcessDeviationMemory *read_offset_struct);
	DWORD64 GetModuleAddress(std::string dllname);
	DWORD64 GetSystemRoutineAddress(std::string funcname);
	DWORD64 CreateRemoteMemory(DWORD length);
	BOOL DeleteRemoteMemory(DWORD64 address, DWORD length);
	BOOL GetSvcHandle(PCHAR pServiceName);
	DWORD CTL_CODE_GEN(DWORD lngFunction);
	void GetAppPath(char *szCurFile);
	void dtoc(double dvalue, unsigned char* arr);
	void ftoc(float fvalue, unsigned char* arr);

public:
	DWORD m_dwLastError;
	PCHAR m_pSysPath;
	PCHAR m_pServiceName;
	PCHAR m_pDisplayName;
	HANDLE m_hDriver;
	SC_HANDLE m_hSCManager;
	SC_HANDLE m_hService;
};

#endif LyMemoryLib__h