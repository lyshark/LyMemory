<div align=center>
  
![image](https://user-images.githubusercontent.com/52789403/210537145-bbf8cc74-64e7-4477-bafd-109437de6131.png)

</div>

A Windows memory read-write driver developed in C language, which relies on the native kernel API to achieve unified memory access for processes. The driver integrates multi-level offset addressing, remote memory management, module base address query, kernel address resolution functions, and is equipped with a complete IOCTL communication protocol and a C++client. It completes cross memory read and write encapsulation, is native to WoW64 environment, and has built-in exception handling and CR0 write protection temporary control mechanism. The project can be applied to code injection technology analysis, Rootkit malicious feature detection, memory forensics, and research on kernel and application layer communication mechanisms.

 - Selection of compilation environment：Microsoft Visual Studio Ultimate 2013
 - Kernel SDK development library：Windows Driver Kit for Windows 8.1

**Warning:** This project belongs to the learning case of underlying Windows kernel technology and is only used as a technical research carrier to understand the interaction logic between kernel drivers and client, as well as the underlying principles of memory read and write.

## Installing and uninstalling drivers

This code utilizes the LyCacheLib library to implement step-by-step installation, startup, communication connection, and uninstallation cleaning of the LyMemory kernel driver in functions. The main function completes the entire process of driver loading and release, establishing the communication foundation between the program and the kernel driver. The program requires administrator privileges to run.

```c
#include "LyMemory.hpp"
#include <Windows.h>
#include <iostream>

#pragma comment(lib,"advapi32.lib")

BOOL InstallDriver(LyMemoryLib Memory)
{
	char szSysFile[MAX_PATH] = { 0 };
	char szSvcLnkName[] = "LyMemory";;
	BOOL ref = FALSE;
	DWORD index = 0;

	Memory.GetAppPath(szSysFile);
	strcat_s(szSysFile, "LyMemory.sys");
	printf("Drive Path: %s \n", szSysFile);
	index = index + 1;

	ref = Memory.Install(szSysFile, szSvcLnkName, szSvcLnkName);
	printf("Installation status: %d \n", ref);
	index = index + 1;

	ref = Memory.Start();
	printf("Startup status: %d \n", ref);
	index = index + 1;

	ref = Memory.Open("\\\\.\\LyMemory");
	printf("Open status: %d \n", ref);
	index = index + 1;

	if (index == 4 && ref == TRUE)
	{
		return TRUE;
	}
	return FALSE;
}

BOOL RemoveDriver(LyMemoryLib Memory)
{
	BOOL ref = 0;

	ref = Memory.Stop();
	printf("Closed status: %d \n", ref);

	ref = Memory.Remove();
	printf("Remove status: %d \n", ref);

	return ref;
}

int main(int argc, char* argv[])
{
	LyMemoryLib DriveControl;

	BOOL ref = InstallDriver(DriveControl);
	if (ref == TRUE)
	{
		printf("[*] Driver loaded\n");
	}

	RemoveDriver(DriveControl);

	system("pause");
	return 0;
}
```

After compiling the above code and running it with administrator privileges, the driver will automatically load and output the information shown in the following figure on the debugging board

<img width="656" height="424" alt="image" src="https://github.com/user-attachments/assets/2535927e-91e0-4c88-9460-28d4ed6200cf" />

## Set process binding

If read-write functions are needed, the first step is to set the process PID binding. Usually, the process PID can be bound by passing it in through the Set PID (WORD Pid) function. Once the process is bound, it does not need to be opened again in the future, and it can also prevent multiple detached attachments from causing application layer exceptions. If you need to use PID setting, you can write it this way

```c
#include "LyMemory.hpp"
#include <Windows.h>
#include <iostream>

#pragma comment(lib,"advapi32.lib")

int main(int argc, char *argv[])
{
	LyMemoryLib DriveControl;

	DriveControl.InstallAndRun();

	BOOL set_pid = DriveControl.SetPid(6536);
	if (set_pid == TRUE)
	{
		printf("[*] PID = %d \n", set_pid);
	}

	system("pause");
	return 0;
}
```

Running the above code will automatically bind to the process and output the binding status, as shown in the following figure

<img width="656" height="326" alt="image" src="https://github.com/user-attachments/assets/94cc1186-1641-4d9b-b2c4-c00bf2da6c15" />
