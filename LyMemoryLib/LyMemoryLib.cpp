#include "LyMemoryLib.h"

LyMemoryDrvCtrl::LyMemoryDrvCtrl()
{
	m_pSysPath = NULL;
	m_pServiceName = NULL;
	m_pDisplayName = NULL;
	m_hSCManager = NULL;
	m_hService = NULL;
	m_hDriver = INVALID_HANDLE_VALUE;
}

LyMemoryDrvCtrl::~LyMemoryDrvCtrl()
{
	CloseServiceHandle(m_hService);
	CloseServiceHandle(m_hSCManager);
	CloseHandle(m_hDriver);
}

// 安装驱动
BOOL LyMemoryDrvCtrl::Install(PCHAR pSysPath, PCHAR pServiceName, PCHAR pDisplayName)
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

// 启动驱动
BOOL LyMemoryDrvCtrl::Start()
{
	if (!StartServiceA(m_hService, NULL, NULL))
	{
		m_dwLastError = GetLastError();
		return FALSE;
	}
	return TRUE;
}

// 关闭驱动
BOOL LyMemoryDrvCtrl::Stop()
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

// 移除驱动
BOOL LyMemoryDrvCtrl::Remove()
{
	GetSvcHandle(m_pServiceName);
	if (!DeleteService(m_hService))
	{
		m_dwLastError = GetLastError();
		return FALSE;
	}
	return TRUE;
}

// 打开驱动
BOOL LyMemoryDrvCtrl::Open(PCHAR pLinkName)
{
	if (m_hDriver != INVALID_HANDLE_VALUE)
		return TRUE;
	m_hDriver = CreateFileA(pLinkName, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
	if (m_hDriver != INVALID_HANDLE_VALUE)
		return TRUE;
	else
		return FALSE;
}

// 安装并运行驱动
VOID LyMemoryDrvCtrl::InstallAndRun()
{
	char szSysFile[MAX_PATH] = { 0 };
	char szSvcLnkName[] = "LyMemory";;
	GetAppPath(szSysFile);
	strcat(szSysFile, "LyMemory.sys");

	Install(szSysFile, szSvcLnkName, szSvcLnkName);
	Start();
	Open("\\\\.\\LyMemory");
}

// 移除并关闭驱动
VOID LyMemoryDrvCtrl::RemoveAndStop()
{
	Stop();
	Remove();
	CloseHandle(m_hDriver);
}

// 发送控制信号
BOOL LyMemoryDrvCtrl::IoControl(DWORD dwIoCode, PVOID InBuff, DWORD InBuffLen, PVOID OutBuff, DWORD OutBuffLen, DWORD *RealRetBytes)
{
	DWORD dw;
	BOOL b = DeviceIoControl(m_hDriver, CTL_CODE_GEN(dwIoCode), InBuff, InBuffLen, OutBuff, OutBuffLen, &dw, NULL);
	if (RealRetBytes)
		*RealRetBytes = dw;
	return b;
}

// 设置全局进程PID
BOOL LyMemoryDrvCtrl::SetPid(DWORD Pid)
{
	DWORD dwrite = 0;
	BOOL flag = DeviceIoControl(m_hDriver, IOCTL_IO_SetPID, &Pid, sizeof(Pid), &Pid, sizeof(Pid), &dwrite, NULL);
	if (dwrite > 0 || flag == TRUE)
	{
		return TRUE;
	}

	return FALSE;
}

// 全局读内存
template <typename T>
BOOL LyMemoryDrvCtrl::Read(ULONG64 address, T* ret)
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

// 全局写内存
template <typename T>
BOOL LyMemoryDrvCtrl::Write(ULONG64 address, T data)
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

// 读内存DWORD
BOOL LyMemoryDrvCtrl::ReadMemoryDWORD(ULONG64 addre, DWORD * ret)
{
	return Read(addre, ret);
}

// 读内存DWORD64
BOOL LyMemoryDrvCtrl::ReadMemoryDWORD64(ULONG64 addre, DWORD64 * ret)
{
	return Read(addre, ret);
}

// 读内存字节
BOOL LyMemoryDrvCtrl::ReadMemoryBytes(ULONG64 addre, BYTE **ret, DWORD sizes)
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

// 读内存浮点数
BOOL LyMemoryDrvCtrl::ReadMemoryFloat(ULONG64 addre, float* ret)
{
	BYTE buff[4] = { 0 };
	BYTE* buffpyr = buff;

	BOOL flag = ReadMemoryBytes(addre, &buffpyr, sizeof(buff));

	*ret = *((float*)buffpyr);

	return flag;
}

// 读内存双精度浮点数
BOOL LyMemoryDrvCtrl::ReadMemoryDouble(ULONG64 addre, double* ret)
{
	BYTE buff[8] = { 0 };
	BYTE* buffpyr = buff;

	BOOL flag = ReadMemoryBytes(addre, &buffpyr, sizeof(buff));

	*ret = *((double*)buffpyr);
	return flag;
}

// 写内存字节
BOOL LyMemoryDrvCtrl::WriteMemoryBytes(ULONG64 addre, BYTE * data, DWORD sizes)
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

// 写内存DWORD
BOOL LyMemoryDrvCtrl::WriteMemoryDWORD(ULONG64 addre, DWORD ret)
{
	return Write(addre, ret);
}

// 写内存DWORD64
BOOL LyMemoryDrvCtrl::WriteMemoryDWORD64(ULONG64 addre, DWORD64 ret)
{
	return Write(addre, ret);
}

// 写内存浮点数
BOOL LyMemoryDrvCtrl::WriteMemoryFloat(ULONG64 addre, float ret)
{
	BYTE buff[4] = { 0 };
	ftoc(ret, buff);
	return WriteMemoryBytes(addre, buff, sizeof(buff));
}

// 写内存双精度浮点数
BOOL LyMemoryDrvCtrl::WriteMemoryDouble(ULONG64 addre, double ret)
{
	BYTE buff[8] = { 0 };
	dtoc(ret, buff);
	return WriteMemoryBytes(addre, buff, sizeof(buff));
}

// 读多级偏移32位内存地址
DWORD LyMemoryDrvCtrl::ReadDeviationMemory32(ProcessDeviationMemory *read_offset_struct)
{
	ProcessDeviationMemory ptr = { 0 };
	RtlCopyMemory(&ptr, read_offset_struct, sizeof(ProcessDeviationMemory));
	IoControl(IOCTL_IO_ReadDeviationMemory32, &ptr, sizeof(ptr), &ptr, sizeof(ptr), 0);
	return (DWORD)ptr.Data;
}

// 读多级偏移64位内存地址
DWORD64 LyMemoryDrvCtrl::ReadDeviationMemory64(ProcessDeviationMemory *read_offset_struct)
{
	ProcessDeviationMemory ptr = { 0 };
	RtlCopyMemory(&ptr, read_offset_struct, sizeof(ProcessDeviationMemory));
	IoControl(IOCTL_IO_ReadDeviationMemory64, &ptr, sizeof(ptr), &ptr, sizeof(ptr), 0);
	return (DWORD64)ptr.Data;
}

// 驱动读取进程模块基地址
DWORD64 LyMemoryDrvCtrl::GetModuleAddress(std::string dllname)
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

// 获取系统函数内存地址
DWORD64 LyMemoryDrvCtrl::GetSystemRoutineAddress(std::string funcname)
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

// 分配内存空间
DWORD64 LyMemoryDrvCtrl::CreateRemoteMemory(DWORD length)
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

// 销毁对端内存
BOOL LyMemoryDrvCtrl::DeleteRemoteMemory(DWORD64 address, DWORD length)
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

// 获取服务句柄
BOOL LyMemoryDrvCtrl::GetSvcHandle(PCHAR pServiceName)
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

// 获取控制信号对应字符串
DWORD LyMemoryDrvCtrl::CTL_CODE_GEN(DWORD lngFunction)
{
	return (FILE_DEVICE_UNKNOWN * 65536) | (FILE_ANY_ACCESS * 16384) | (lngFunction * 4) | METHOD_BUFFERED;
}

// 获取完整路径
void LyMemoryDrvCtrl::GetAppPath(char *szCurFile)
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

void LyMemoryDrvCtrl::dtoc(double dvalue, unsigned char* arr)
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

void LyMemoryDrvCtrl::ftoc(float fvalue, unsigned char* arr)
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