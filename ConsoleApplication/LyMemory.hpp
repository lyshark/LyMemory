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

class LyMemoryLib
{
public:
	LyMemoryLib()
	{
		m_pSysPath = NULL;
		m_pServiceName = NULL;
		m_pDisplayName = NULL;
		m_hSCManager = NULL;
		m_hService = NULL;
		m_hDriver = INVALID_HANDLE_VALUE;
	}
	~LyMemoryLib()
	{
		CloseServiceHandle(m_hService);
		CloseServiceHandle(m_hSCManager);
		CloseHandle(m_hDriver);
	}

	BOOL Install(PCHAR pSysPath, PCHAR pServiceName, PCHAR pDisplayName)
	{
		m_pSysPath = pSysPath;
		m_pServiceName = pServiceName;
		m_pDisplayName = pDisplayName;
		m_hSCManager = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
		if (NULL == m_hSCManager)
		{
			m_dwLastError = GetLastError();
			return FALSE;
		}
		m_hService = CreateServiceA(m_hSCManager, m_pServiceName, m_pDisplayName,
			SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
			m_pSysPath, NULL, NULL, NULL, NULL, NULL);
		if (NULL == m_hService)
		{
			m_dwLastError = GetLastError();
			if (ERROR_SERVICE_EXISTS == m_dwLastError)
			{
				m_hService = OpenServiceA(m_hSCManager, m_pServiceName, SERVICE_ALL_ACCESS);
				if (NULL == m_hService)
				{
					CloseServiceHandle(m_hSCManager);
					return FALSE;
				}
			}
			else
			{
				CloseServiceHandle(m_hSCManager);
				return FALSE;
			}
		}
		return TRUE;
	}

	BOOL Start()
	{
		if (!StartServiceA(m_hService, NULL, NULL))
		{
			m_dwLastError = GetLastError();
			return FALSE;
		}
		return TRUE;
	}

	BOOL Stop()
	{
		SERVICE_STATUS ss;
		GetSvcHandle(m_pServiceName);
		if (!ControlService(m_hService, SERVICE_CONTROL_STOP, &ss))
		{
			m_dwLastError = GetLastError();
			return FALSE;
		}
		return TRUE;
	}

	BOOL Remove()
	{
		GetSvcHandle(m_pServiceName);
		if (!DeleteService(m_hService))
		{
			m_dwLastError = GetLastError();
			return FALSE;
		}
		return TRUE;
	}

	BOOL Open(PCHAR pLinkName)
	{
		if (m_hDriver != INVALID_HANDLE_VALUE)
			return TRUE;
		m_hDriver = CreateFileA(pLinkName, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
		if (m_hDriver != INVALID_HANDLE_VALUE)
			return TRUE;
		else
			return FALSE;
	}

	VOID InstallAndRun()
	{
		char szSysFile[MAX_PATH] = { 0 };
		char szSvcLnkName[] = "LyMemory";;
		GetAppPath(szSysFile);
		strcat(szSysFile, "LyMemory.sys");

		Install(szSysFile, szSvcLnkName, szSvcLnkName);
		Start();
		Open("\\\\.\\LyMemory");
	}

	VOID RemoveAndStop()
	{
		Stop();
		Remove();
		CloseHandle(m_hDriver);
	}

	BOOL IoControl(DWORD dwIoCode, PVOID InBuff, DWORD InBuffLen, PVOID OutBuff, DWORD OutBuffLen, DWORD *RealRetBytes)
	{
		DWORD dw;
		BOOL b = DeviceIoControl(m_hDriver, CTL_CODE_GEN(dwIoCode), InBuff, InBuffLen, OutBuff, OutBuffLen, &dw, NULL);
		if (RealRetBytes)
			*RealRetBytes = dw;
		return b;
	}

	BOOL SetPid(DWORD Pid)
	{
		DWORD dwrite = 0;
		BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_SetPID, &Pid, sizeof(Pid), &Pid, sizeof(Pid), &dwrite, NULL);
		if (dwrite > 0 || flag == TRUE)
		{
			return TRUE;
		}

		return FALSE;
	}

	template <typename T>
	BOOL Read(ULONG64 address, T* ret)
	{
		DWORD lpBytesReturned;

		r3Buffer m_r3Buffer;
		m_r3Buffer.Address = address;
		m_r3Buffer.Buffer = { 0 };
		m_r3Buffer.size = sizeof(T);

		if (DeviceIoControl(m_hDriver, IOCTL_IO_ReadMemory, &m_r3Buffer, sizeof(m_r3Buffer), &m_r3Buffer, sizeof(m_r3Buffer), &lpBytesReturned, NULL))
		{
			*ret = (T)m_r3Buffer.Buffer;
			return TRUE;
		}
		return FALSE;
	}

	template <typename T>
	BOOL Write(ULONG64 address, T data)
	{
		DWORD lpBytesReturned;

		r3Buffer m_r3Buffer;
		m_r3Buffer.Address = address;
		m_r3Buffer.Buffer = (ULONG64)data;
		m_r3Buffer.size = sizeof(T);

		if (DeviceIoControl(m_hDriver, IOCTL_IO_WriteMemory, &m_r3Buffer, sizeof(m_r3Buffer), &m_r3Buffer, sizeof(m_r3Buffer), &lpBytesReturned, NULL))
		{
			return TRUE;
		}
		return FALSE;
	}

	BOOL ReadMemoryDWORD(ULONG64 addre, DWORD * ret)
	{
		return Read(addre, ret);
	}

	BOOL ReadMemoryDWORD64(ULONG64 addre, DWORD64 * ret)
	{
		return Read(addre, ret);
	}

	BOOL ReadMemoryBytes(ULONG64 addre, BYTE **ret, DWORD sizes)
	{
		ULONG index = 0;

		BYTE* buff = (BYTE*)malloc(sizes);
		for (ULONG i = 0; i < sizes; i++)
		{
			BOOL flag = Read(addre + i, &buff[i]);

			if (flag == TRUE)
			{
				index = index + 1;
			}
		}
		memcpy(*ret, buff, sizes);
		free(buff);

		if (index == sizes)
		{
			return TRUE;
		}
		return FALSE;
	}

	BOOL ReadMemoryFloat(ULONG64 addre, float* ret)
	{
		BYTE buff[4] = { 0 };
		BYTE* buffpyr = buff;

		BOOL flag = ReadMemoryBytes(addre, &buffpyr, sizeof(buff));

		*ret = *((float*)buffpyr);

		return flag;
	}

	BOOL ReadMemoryDouble(ULONG64 addre, double* ret)
	{
		BYTE buff[8] = { 0 };
		BYTE* buffpyr = buff;

		BOOL flag = ReadMemoryBytes(addre, &buffpyr, sizeof(buff));

		*ret = *((double*)buffpyr);
		return flag;
	}

	BOOL WriteMemoryBytes(ULONG64 addre, BYTE * data, DWORD sizes)
	{
		ULONG index = 0;

		for (ULONG i = 0; i < sizes; i++)
		{
			BOOL flag = Write(addre + i, data[i]);
			if (flag == TRUE)
			{
				index = index + 1;
			}
		}

		if (index == sizes)
		{
			return TRUE;
		}
		return FALSE;
	}

	BOOL WriteMemoryDWORD(ULONG64 addre, DWORD ret)
	{
		return Write(addre, ret);
	}

	BOOL WriteMemoryDWORD64(ULONG64 addre, DWORD64 ret)
	{
		return Write(addre, ret);
	}

	BOOL WriteMemoryFloat(ULONG64 addre, float ret)
	{
		BYTE buff[4] = { 0 };
		ftoc(ret, buff);
		return WriteMemoryBytes(addre, buff, sizeof(buff));
	}

	BOOL WriteMemoryDouble(ULONG64 addre, double ret)
	{
		BYTE buff[8] = { 0 };
		dtoc(ret, buff);
		return WriteMemoryBytes(addre, buff, sizeof(buff));
	}

	DWORD ReadDeviationMemory32(ProcessDeviationMemory *read_offset_struct)
	{
		ProcessDeviationMemory ptr = { 0 };
		RtlCopyMemory(&ptr, read_offset_struct, sizeof(ProcessDeviationMemory));
		IoControl(IOCTL_IO_ReadDeviationMemory32, &ptr, sizeof(ptr), &ptr, sizeof(ptr), 0);
		return (DWORD)ptr.Data;
	}

	DWORD64 ReadDeviationMemory64(ProcessDeviationMemory *read_offset_struct)
	{
		ProcessDeviationMemory ptr = { 0 };
		RtlCopyMemory(&ptr, read_offset_struct, sizeof(ProcessDeviationMemory));
		IoControl(IOCTL_IO_ReadDeviationMemory64, &ptr, sizeof(ptr), &ptr, sizeof(ptr), 0);
		return (DWORD64)ptr.Data;
	}

	DWORD64 GetModuleAddress(std::string dllname)
	{
		ModuleInfoStruct iostruct = { 0 };

		RtlCopyMemory(iostruct.ModuleName, dllname.c_str(), dllname.size());

		DWORD dwrite = 0;
		ULONG64 dllbase = 0;
		BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_GetModuleAddress, &iostruct, sizeof(ModuleInfoStruct), &dllbase, sizeof(ULONG64), &dwrite, NULL);
		if (dwrite > 0 || flag == TRUE)
		{
			return dllbase;
		}
		return 0;
	}

	DWORD64 GetSystemRoutineAddress(std::string funcname)
	{
		ModuleInfoStruct iostruct = { 0 };

		RtlCopyMemory(iostruct.ModuleName, funcname.c_str(), funcname.size());

		DWORD64 ret = 0;
		DWORD dwrite = 0;

		BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_GetSystemRoutineAddr, &iostruct, sizeof(ModuleInfoStruct), &ret, sizeof(DWORD64), &dwrite, NULL);
		if (dwrite > 0 || flag == TRUE)
		{
			return ret;
		}

		return 0;
	}

	DWORD64 CreateRemoteMemory(DWORD length)
	{
		DWORD64 ret = 0;
		DWORD dwrite = 0;

		BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_CreateAllocMemory, &length, sizeof(DWORD), &ret, sizeof(DWORD64), &dwrite, NULL);
		if (dwrite > 0 || flag == TRUE)
		{
			return ret;
		}
		return 0;
	}

	BOOL DeleteRemoteMemory(DWORD64 address, DWORD length)
	{
		typedef struct
		{
			DWORD64 addr;
			DWORD length;
		}delete_struct;

		DWORD ret = 0;
		DWORD dwrite = 0;

		delete_struct del;
		del.addr = address;
		del.length = length;

		BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_RemoveAllocMemory, &del, sizeof(delete_struct), &ret, sizeof(DWORD), &dwrite, NULL);
		if (dwrite > 0 || flag == TRUE)
		{
			return TRUE;
		}
		return FALSE;
	}

public:
	BOOL GetSvcHandle(PCHAR pServiceName)
	{
		m_pServiceName = pServiceName;
		m_hSCManager = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
		if (NULL == m_hSCManager)
		{
			m_dwLastError = GetLastError();
			return FALSE;
		}
		m_hService = OpenServiceA(m_hSCManager, m_pServiceName, SERVICE_ALL_ACCESS);
		if (NULL == m_hService)
		{
			CloseServiceHandle(m_hSCManager);
			return FALSE;
		}
		else
		{
			return TRUE;
		}
	}

	DWORD CTL_CODE_GEN(DWORD lngFunction)
	{
		return (FILE_DEVICE_UNKNOWN * 65536) | (FILE_ANY_ACCESS * 16384) | (lngFunction * 4) | METHOD_BUFFERED;
	}

	void GetAppPath(char *szCurFile)
	{
		GetModuleFileNameA(0, szCurFile, MAX_PATH);
		for (SIZE_T i = strlen(szCurFile) - 1; i >= 0; i--)
		{
			if (szCurFile[i] == '\\')
			{
				szCurFile[i + 1] = '\0';
				break;
			}
		}
	}

	void dtoc(double dvalue, unsigned char* arr)
	{
		unsigned char* pf;
		unsigned char* px;
		unsigned char i;

		pf = (unsigned char*)&dvalue;

		px = arr;

		for (i = 0; i < 8; i++)
		{
			*(px + i) = *(pf + i);
		}
	}

	void ftoc(float fvalue, unsigned char* arr)
	{
		unsigned char* pf;
		unsigned char* px;
		unsigned char i;

		pf = (unsigned char*)&fvalue;

		px = arr;

		for (i = 0; i < 4; i++)
		{
			*(px + i) = *(pf + i);
		}
	}
public:
	DWORD m_dwLastError;
	PCHAR m_pSysPath;
	PCHAR m_pServiceName;
	PCHAR m_pDisplayName;
	HANDLE m_hDriver;
	SC_HANDLE m_hSCManager;
	SC_HANDLE m_hService;
};