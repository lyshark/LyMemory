#include <ntifs.h>
#include <windef.h>
#include <intrin.h>
#include <stdlib.h>
#include <ntimage.h>
#include <ntstrsafe.h>

#pragma intrinsic(_disable)
#pragma intrinsic(_enable)

// Define the symbolic link, generally modify it to the driver's name
#define DEVICE_NAME        L"\\Device\\LyMemory"
#define LINK_NAME          L"\\DosDevices\\LyMemory"
#define LINK_GLOBAL_NAME   L"\\DosDevices\\Global\\LyMemory"

// Define global non-paged memory
#define FILESPY_DEVICE_EXTENSION 4096

// ------------------------------------------------------------------------------
// Define the function numbers and names, and provide interfaces for application programs to call
// ------------------------------------------------------------------------------

#define IOCTL_IO_SetPID                   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_ReadMemory               CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_WriteMemory              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_GetModuleAddress         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_GetSystemRoutineAddr     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_CreateAllocMemory        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_RemoveAllocMemory        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_ReadDeviationMemory32    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IO_ReadDeviationMemory64    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)

// ------------------------------------------------------------------------------
// Declare export function
// ------------------------------------------------------------------------------

extern PVOID PsGetProcessPeb(_In_ PEPROCESS Process);
NTKERNELAPI NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);
NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress, PEPROCESS TargetProcess, PVOID TargetAddress, SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);
NTKERNELAPI PVOID PsGetProcessWow64Process(_In_ PEPROCESS Process);

// ------------------------------------------------------------------------------
// Definition of Special Structures
// ------------------------------------------------------------------------------

typedef struct _PEB_LDR_DATA
{
	ULONG Length;
	UCHAR Initialized;
	PVOID SsHandle;
	LIST_ENTRY InLoadOrderModuleList;
	LIST_ENTRY InMemoryOrderModuleList;
	LIST_ENTRY InInitializationOrderModuleList;
	PVOID EntryInProgress;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

// Specially prepared for WoW64
typedef struct _PEB_LDR_DATA32
{
	ULONG Length;
	UCHAR Initialized;
	ULONG SsHandle;
	LIST_ENTRY32 InLoadOrderModuleList;
	LIST_ENTRY32 InMemoryOrderModuleList;
	LIST_ENTRY32 InInitializationOrderModuleList;
	ULONG EntryInProgress;
} PEB_LDR_DATA32, *PPEB_LDR_DATA32;

typedef struct _PEB
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR Spare;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PPEB_LDR_DATA Ldr;
	PVOID  ProcessParameters;
	PVOID SubSystemData;
} PEB, *PPEB;

// Specially prepared for WoW64
typedef struct _PEB32
{
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR Spare;
	ULONG Mutant;
	ULONG ImageBaseAddress;
	ULONG/*PPEB_LDR_DATA32*/ Ldr;
} PEB32, *PPEB32;

typedef struct _LDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
	ULONG Flags;
	USHORT LoadCount;
	USHORT TlsIndex;
	LIST_ENTRY HashLinks;
	PVOID SectionPointer;
	ULONG CheckSum;
	ULONG TimeDateStamp;
	PVOID LoadedImports;
	PVOID EntryPointActivationContext;
	PVOID PatchInformation;
	LIST_ENTRY ForwarderLinks;
	LIST_ENTRY ServiceTagLinks;
	LIST_ENTRY StaticLinks;
	PVOID ContextInformation;
	PVOID OriginalBase;
	LARGE_INTEGER LoadTime;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

// Specially prepared for WoW64
typedef struct _LDR_DATA_TABLE_ENTRY32
{
	LIST_ENTRY32 InLoadOrderLinks;
	LIST_ENTRY32 InMemoryOrderLinks;
	LIST_ENTRY32 InInitializationOrderLinks;
	DWORD dee;
	DWORD deee;
	ULONG DllBase;
	ULONG EntryPoint;
	ULONG SizeOfImage;
	WCHAR* FullDllName;
	WCHAR* BaseDllName;
	ULONG Flags;
	USHORT LoadCount;
	USHORT TlsIndex;
	LIST_ENTRY32 HashLinks;
	ULONG SectionPointer;
	ULONG CheckSum;
	ULONG TimeDateStamp;
	ULONG LoadedImports;
	ULONG EntryPointActivationContext;
	ULONG PatchInformation;
	LIST_ENTRY32 ForwarderLinks;
	LIST_ENTRY32 ServiceTagLinks;
	LIST_ENTRY32 StaticLinks;
	ULONG ContextInformation;
	ULONG OriginalBase;
	LARGE_INTEGER LoadTime;
} LDR_DATA_TABLE_ENTRY32, *PLDR_DATA_TABLE_ENTRY32;

// ------------------------------------------------------------------------------
// Definition of Memory Read Write Structure
// ------------------------------------------------------------------------------

// Read and write multi-level offset memory addresses
typedef struct
{
	ULONG64 Address;
	DWORD Offset[32];
	DWORD OffsetSize;
	DWORD64 Data;
}ProcessDeviationMemory;

// Attach global read and write
struct r3Buffer
{
	ULONG64 Address;
	ULONG64 Buffer;
	ULONG64 size;
}appBuffer;

// Take the module name structure
typedef struct ModuleInfoStruct
{
	CHAR ModuleName[2048];
}ModuleInfoStruct, *pModuleInfoStruct;

// Global process PID handle
PEPROCESS GlobalProcess = 0;

// Global Read Memory
PVOID Global_Buffer = NULL;

// ------------------------------------------------------------------------------
// General function definition
// ------------------------------------------------------------------------------

// Turn off write protection
KIRQL Open()
{
	KIRQL irql = KeRaiseIrqlToDpcLevel();
	UINT64 cr0 = __readcr0();
	cr0 &= 0xfffffffffffeffff;
	__writecr0(cr0);
	_disable();
	return irql;
}

// Enable write protection
void Close(KIRQL irql)
{
	UINT64 cr0 = __readcr0();
	cr0 |= 0x10000;
	_enable();
	__writecr0(cr0);
	KeLowerIrql(irql);
}

// Set global PID process number
BOOLEAN KeSetGlobalPID(DWORD pid)
{
	NTSTATUS status = PsLookupProcessByProcessId((HANDLE)pid, &GlobalProcess);
	if (!NT_SUCCESS(status))
	{
		return FALSE;
	}
	return TRUE;
}

// Obtain the system version number and determine if it is Win10
BOOLEAN GetSystemVersion()
{
	RTL_OSVERSIONINFOW osi;
	osi.dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);
	RtlFillMemory(&osi, sizeof(RTL_OSVERSIONINFOW), 0);
	RtlGetVersion(&osi);

	NTSTATUS status = RtlGetVersion(&osi);
	if (NT_SUCCESS(status))
	{
		DbgPrint("[*] 当前系统版本: %ld.%ld.%ld \n", osi.dwMajorVersion, osi.dwMinorVersion, osi.dwBuildNumber);
		if (osi.dwMajorVersion == 10)
		{
			DbgPrint("[+] 版本符合,驱动已加载 \n");
			return TRUE;

			if (osi.dwMinorVersion == 0 && osi.dwBuildNumber == 18363)
			{
				DbgPrint("[+] 版本符合,驱动已加载 \n");
				return TRUE;
			}
		}
		else
		{
			return FALSE;
		}
	}
	return FALSE;
}

// Retrieve the base address of a specific module within the process
ULONGLONG KeGetMoudleAddress(IN PUNICODE_STRING name)
{
	ULONGLONG ModuleBase = 0;
	NTSTATUS status = STATUS_SUCCESS;
	KAPC_STATE kapc_state = { 0 };
	ULONGLONG dllbaseaddr = 0;

	// Attach to process
	KeStackAttachProcess(GlobalProcess, &kapc_state);

	PPEB32 peb32 = NULL;
	peb32 = (PPEB32)PsGetProcessWow64Process(GlobalProcess);

	// The 32-bit program uses the following code
	if (peb32 != NULL)
	{
		PPEB_LDR_DATA32 pPebLdrData32 = NULL;
		PLDR_DATA_TABLE_ENTRY32 pLdrDataEntry32 = NULL;
		PLIST_ENTRY32 pListEntryStart32 = NULL;
		PLIST_ENTRY32 pListEntryEnd32 = NULL;
		__try
		{
			pPebLdrData32 = (PPEB_LDR_DATA32)peb32->Ldr;
			pListEntryStart32 = pListEntryEnd32 = pPebLdrData32->InLoadOrderModuleList.Flink;

			do
			{
				pLdrDataEntry32 = (PLDR_DATA_TABLE_ENTRY32)CONTAINING_RECORD(pListEntryStart32, LDR_DATA_TABLE_ENTRY32, InMemoryOrderLinks);

				WCHAR* base_name = (DWORD)pLdrDataEntry32->BaseDllName;

				UNICODE_STRING nowMoudlename = { 0 };
				RtlInitUnicodeString(&nowMoudlename, base_name);

				if (RtlCompareUnicodeString(&nowMoudlename, name, TRUE) == 0)
				{
					dllbaseaddr = (ULONGLONG)pLdrDataEntry32->DllBase;
					break;
				}
				pListEntryStart32 = (PLIST_ENTRY32)pListEntryStart32->Flink;
			} while (pListEntryStart32 != pListEntryEnd32);
		}
		__except (1)
		{
			dllbaseaddr = 0;
		}
	}
	// The 64 bit process uses the following code
	else
	{
		PPEB peb = NULL;
		peb = (PPEB)PsGetProcessPeb(GlobalProcess);
		if (peb == NULL)
		{
			ObDereferenceObject(GlobalProcess);
			KeUnstackDetachProcess(&kapc_state);
			return 0;
		}
		else
		{
			PPEB_LDR_DATA pPebLdrData = (PPEB_LDR_DATA)peb->Ldr;
			PLIST_ENTRY plistEntryStart = NULL, plistEntryEnd = NULL;
			PLDR_DATA_TABLE_ENTRY pLdrDataEntry = NULL;

			plistEntryStart = plistEntryEnd = pPebLdrData->InMemoryOrderModuleList.Blink;
			__try
			{
				do
				{
					pLdrDataEntry = (PLDR_DATA_TABLE_ENTRY)CONTAINING_RECORD(plistEntryStart, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);

					if (RtlCompareUnicodeString(&pLdrDataEntry->BaseDllName, name, TRUE) == 0)
					{
						dllbaseaddr = (ULONGLONG)(pLdrDataEntry->DllBase);
						break;
					}

					plistEntryStart = plistEntryStart->Blink;

				} while (plistEntryStart != plistEntryEnd);
			}
			__except (1)
			{
				dllbaseaddr = 0;
			}
		}
	}
	ObDereferenceObject(GlobalProcess);
	KeUnstackDetachProcess(&kapc_state);
	return dllbaseaddr;
}

// ------------------------------------------------------------------------------
// Definition of Cr3 read-write function
// ------------------------------------------------------------------------------

// Read from regular Ke memory
NTSTATUS KeReadProcessMemory(PEPROCESS Process, PVOID SourceAddress, PVOID TargetAddress, SIZE_T Size)
{
	PEPROCESS SourceProcess = Process;
	PEPROCESS TargetProcess = PsGetCurrentProcess();
	SIZE_T Result;
	if (NT_SUCCESS(MmCopyVirtualMemory(SourceProcess, SourceAddress, TargetProcess, TargetAddress, Size, KernelMode, &Result)))
	{
		return STATUS_SUCCESS;
	}

	return STATUS_ACCESS_DENIED;
}

// Read 32-bit memory multi-level offset
DWORD ReadDeviationMemory32(LONG Base, DWORD offset[32], DWORD len)
{
	INT64 Value = 0;
	LPCVOID pbase = (LPCVOID)Base;
	LPVOID rbuffer = (LPVOID)&Value;

	for (int x = len - 1; x >= 0; x--)
	{
		__try
		{
			KeReadProcessMemory(GlobalProcess, pbase, rbuffer, 4);
			pbase = (LPCVOID)(Value + offset[x]);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			return 0;
		}
	}

	return pbase;
}

// Read 64 bit memory multi-level offset
DWORD64 ReadDeviationMemory64(ULONG64 Base, DWORD offset[32], DWORD len)
{
	ULONG64 Value = 0;
	LPCVOID pbase = (LPCVOID)Base;
	LPVOID rbuffer = (LPVOID)&Value;

	for (int x = len - 1; x >= 0; x--)
	{
		__try
		{
			KeReadProcessMemory(GlobalProcess, pbase, rbuffer, 8);
			pbase = (LPCVOID)(Value + offset[x]);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			return 0;
		}
	}

	return pbase;
}

// Global memory read
VOID KeGlobalReadMemory(ULONG64 address, PVOID buffer, SIZE_T size)
{
	KAPC_STATE apc_state;
	KeStackAttachProcess(GlobalProcess, &apc_state);

	__try
	{
		if (MmIsAddressValid(address))
		{
			RtlCopyMemory(buffer, (PVOID)address, size);
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		DbgPrint("[-] 读取错误地址 = %p", address);
	}
	KeUnstackDetachProcess(&apc_state);
}

// Global Write Memory
VOID KeGlobalWriteMemory(ULONG64 address, PVOID buffer, SIZE_T size)
{
	KAPC_STATE apc_state;
	KeStackAttachProcess(GlobalProcess, &apc_state);
	__try
	{
		if (MmIsAddressValid(address))
		{
			RtlCopyMemory((PVOID)address, buffer, size);
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		__try
		{
			KIRQL irql = Open();

			if (MmIsAddressValid(address))
			{
				RtlCopyMemory((PVOID)address, buffer, size);
			}

			Close(irql);
		}

		__except (1)
		{
			DbgPrint("[-] 读取错误地址 = %p", address);
		}
	}
	KeUnstackDetachProcess(&apc_state);
}

// Allocate memory space
NTSTATUS KeAllocMemory(IN SIZE_T Length, OUT PVOID Buffer)
{
	NTSTATUS Status = STATUS_SUCCESS;
	KAPC_STATE ApcState = { 0 };
	PVOID BaseAddress = NULL;

	if (!MmIsAddressValid(GlobalProcess))
	{
		return STATUS_UNSUCCESSFUL;
	}
	__try
	{
		// Attach to process stack
		KeStackAttachProcess(GlobalProcess, &ApcState);

		// allocate memory
		Status = ZwAllocateVirtualMemory(NtCurrentProcess(), &BaseAddress, 0, &Length, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
		RtlZeroMemory(BaseAddress, Length);
		*(PVOID*)Buffer = BaseAddress;

		// Get out of the process stack
		KeUnstackDetachProcess(&ApcState);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		KeUnstackDetachProcess(&ApcState);
		Status = STATUS_UNSUCCESSFUL;
	}
	ObDereferenceObject(GlobalProcess);
	return Status;
}

// Cancel memory space
NTSTATUS KeFreeMemory(IN SIZE_T Length, IN PVOID BaseAddress)
{
	NTSTATUS Status = STATUS_SUCCESS;
	KAPC_STATE ApcState = { 0 };

	if (!MmIsAddressValid(GlobalProcess))
	{
		return STATUS_UNSUCCESSFUL;
	}

	__try
	{
		// Attach to process stack
		KeStackAttachProcess(GlobalProcess, &ApcState);

		// release memory
		Status = ZwFreeVirtualMemory(NtCurrentProcess(), &BaseAddress, &Length, MEM_RELEASE);

		// Get out of the process stack
		KeUnstackDetachProcess(&ApcState);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		KeUnstackDetachProcess(&ApcState);
		Status = STATUS_UNSUCCESSFUL;
	}
	ObDereferenceObject(GlobalProcess);
	return Status;
}

// ------------------------------------------------------------------------------
// Drive dispatch function
// ------------------------------------------------------------------------------

// Processing routine for driver uninstallation
VOID DriverUnload(PDRIVER_OBJECT pDriverObj)
{
	DbgPrint("[-] 驱动卸载 \n");
	if (pDriverObj->DeviceObject)
	{
		UNICODE_STRING strLink;
		RtlInitUnicodeString(&strLink, LINK_NAME);
		IoDeleteSymbolicLink(&strLink);
		IoDeleteDevice(pDriverObj->DeviceObject);
	}
}

// IRP_MJ_CREATE Corresponding processing routine
NTSTATUS DispatchCreate(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
	DbgPrint("[*] 创建例程 \n");
	pIrp->IoStatus.Status = STATUS_SUCCESS;
	pIrp->IoStatus.Information = 0;
	IoCompleteRequest(pIrp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

// IRP_MJ_CLOSE Corresponding processing routine
NTSTATUS DispatchClose(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
	DbgPrint("[*] 关闭例程 \n");
	pIrp->IoStatus.Status = STATUS_SUCCESS;
	pIrp->IoStatus.Information = 0;
	IoCompleteRequest(pIrp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

// IRP_MJ_DEVICE_CONTROL Corresponding processing routine
NTSTATUS DispatchIoctl(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
	NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
	PIO_STACK_LOCATION pIrpStack;
	ULONG uIoControlCode;
	PVOID pIoBuffer;
	ULONG uInSize;
	ULONG uOutSize;

	// Obtain IRP object
	pIrpStack = IoGetCurrentIrpStackLocation(pIrp);

	// Obtain control code
	uIoControlCode = pIrpStack->Parameters.DeviceIoControl.IoControlCode;

	// Accept buffer zone
	pIoBuffer = pIrp->AssociatedIrp.SystemBuffer;

	// The length of the input
	uInSize = pIrpStack->Parameters.DeviceIoControl.InputBufferLength;

	// Output length
	uOutSize = pIrpStack->Parameters.DeviceIoControl.OutputBufferLength;

	switch (uIoControlCode)
	{
		// Set global PID
	case IOCTL_IO_SetPID:
	{
		DWORD PID = 0;
		RtlCopyMemory(&PID, pIoBuffer, uInSize);
		BOOLEAN ref = KeSetGlobalPID(PID);
		if (ref == TRUE)
		{
			DbgPrint("[*] 绑定进程PID = %d \n", PID);
			status = STATUS_SUCCESS;
		}
		else
		{
			DbgPrint("[-] 绑定进程失败 \n");
			status = STATUS_UNSUCCESSFUL;
		}
		break;
	}

	// Read 32-bit multi-level offset memory address
	case IOCTL_IO_ReadDeviationMemory32:
	{
		ProcessDeviationMemory ptr = { 0 };

		// Read in parameters
		RtlCopyMemory(&ptr, pIoBuffer, sizeof(ProcessDeviationMemory));

		// Read offset integer
		ptr.Data = ReadDeviationMemory32(ptr.Address, ptr.Offset, ptr.OffsetSize);

		// return parameter
		RtlCopyMemory(pIoBuffer, &ptr, sizeof(ProcessDeviationMemory));

		status = STATUS_SUCCESS;
		break;
	}

	// Read 64 bit multi-level offset memory address
	case IOCTL_IO_ReadDeviationMemory64:
	{
		ProcessDeviationMemory ptr = { 0 };

		// Read in parameters
		RtlCopyMemory(&ptr, pIoBuffer, sizeof(ProcessDeviationMemory));

		// Read offset integer
		ptr.Data = ReadDeviationMemory64(ptr.Address, ptr.Offset, ptr.OffsetSize);

		// return parameter
		RtlCopyMemory(pIoBuffer, &ptr, sizeof(ProcessDeviationMemory));

		status = STATUS_SUCCESS;
		break;
	}

	// Global Read Memory
	case IOCTL_IO_ReadMemory:
	{
		RtlCopyMemory(&appBuffer, pIoBuffer, uInSize);
		Global_Buffer = ExAllocatePool(NonPagedPool, appBuffer.size + 1);

		RtlFillMemory(Global_Buffer, appBuffer.size + 1, 0);

		KeGlobalReadMemory(appBuffer.Address, Global_Buffer, appBuffer.size);

		RtlCopyMemory(&appBuffer.Buffer, Global_Buffer, sizeof(Global_Buffer));
		RtlCopyMemory(pIoBuffer, &appBuffer, uInSize);
		ExFreePool(Global_Buffer);

		DbgPrint("[*] 全局读 地址 = %p 长度 = %d \n", appBuffer.Address, appBuffer.size);
		status = STATUS_SUCCESS;
		break;
	}

	// Global Write Memory
	case IOCTL_IO_WriteMemory:
	{
		RtlCopyMemory(&appBuffer, pIoBuffer, uInSize);

		Global_Buffer = ExAllocatePool(NonPagedPool, appBuffer.size + 1);
		RtlFillMemory(Global_Buffer, appBuffer.size + 1, 0);

		RtlCopyMemory(Global_Buffer, &appBuffer.Buffer, appBuffer.size);

		KeGlobalWriteMemory(appBuffer.Address, Global_Buffer, appBuffer.size);

		ExFreePool(Global_Buffer);

		DbgPrint("[*] 全局写 地址 = %p 长度 = %d \n", appBuffer.Address, appBuffer.size);
		status = STATUS_SUCCESS;
		break;
	}

	// Read the base address of a specific module within the process
	case IOCTL_IO_GetModuleAddress:
	{
		pModuleInfoStruct TempBase = (pModuleInfoStruct)pIoBuffer;
		if (GlobalProcess <= 0)
		{
			status = STATUS_UNSUCCESSFUL;
			break;
		}

		STRING moudlenname_ansi = { 0 };
		UNICODE_STRING moudlename = { 0 };
		ULONGLONG outdllbase = 0;

		RtlInitString(&moudlenname_ansi, TempBase->ModuleName);
		RtlAnsiStringToUnicodeString(&moudlename, &moudlenname_ansi, TRUE);

		outdllbase = KeGetMoudleAddress(&moudlename);

		DbgPrint("[*] 取模块名 = %wZ | 基地址 = %p \n", moudlename, outdllbase);

		// Return long integer
		*(PULONGLONG)pIoBuffer = outdllbase;

		status = STATUS_SUCCESS;
		break;
	}

	// Pass in the kernel function name to obtain the function address
	case IOCTL_IO_GetSystemRoutineAddr:
	{
		pModuleInfoStruct TempBase = (pModuleInfoStruct)pIoBuffer;
		if (GlobalProcess <= 0)
		{
			status = STATUS_UNSUCCESSFUL;
			break;
		}

		// LPSTR -> UNCODE
		// First convert to ANSI, then convert to UNCODE
		ANSI_STRING ansi = { 0 };
		UNICODE_STRING uncode = { 0 };

		RtlInitAnsiString(&ansi, TempBase->ModuleName);
		RtlAnsiStringToUnicodeString(&uncode, &ansi, TRUE);

		// Obtain the current address
		ULONGLONG local_address = MmGetSystemRoutineAddress(&uncode);
		DbgPrint("[*] 取内核API地址 = 0x%016I64x \n", local_address);

		*(PULONGLONG)pIoBuffer = local_address;

		if (local_address > 0)
		{
			status = STATUS_SUCCESS;
		}
		else
		{
			status = STATUS_UNSUCCESSFUL;
		}

		status = STATUS_SUCCESS;
		break;
	}

	// Allocate memory space on the opposite end
	case IOCTL_IO_CreateAllocMemory:
	{
		DWORD create_size = 0;
		DWORD64 ref_address = 0;

		// Obtain parameters
		RtlCopyMemory(&create_size, pIoBuffer, sizeof(DWORD));

		// allocate memory
		status = KeAllocMemory(create_size, &ref_address);
		DbgPrint("[*] 分配内存 = %p | 分配长度 = %d \n", ref_address, create_size);

		// Return to the client
		// RtlCopyMemory(&pIoBuffer, ref_address, sizeof(DWORD64));
		*(PDWORD64)pIoBuffer = ref_address;

		if (ref_address <= 0)
		{
			status = STATUS_UNSUCCESSFUL;
		}
		else
		{
			status = STATUS_SUCCESS;
		}

		status = STATUS_SUCCESS;
		break;
	}

	// Destroy the memory on the other end
	case IOCTL_IO_RemoveAllocMemory:
	{
		typedef struct
		{
			DWORD64 addr;
			DWORD length;
		}delete_struct;

		delete_struct del;

		// Obtain parameters
		RtlCopyMemory(&del, pIoBuffer, sizeof(delete_struct));

		status = KeFreeMemory(del.length, del.addr);
		DbgPrint("[*] 释放内存 = %p | 释放长度 = %d \n", del.addr, del.length);

		if (status == STATUS_SUCCESS)
		{
			status = STATUS_SUCCESS;
		}
		else
		{
			status = STATUS_UNSUCCESSFUL;
		}

		status = STATUS_SUCCESS;
		break;
	}
	}

	// Set the value of * lpBytesReturned for DeviceIoControl (return 0 length if communication fails)
	if (status == STATUS_SUCCESS)
		pIrp->IoStatus.Information = uOutSize;
	else
		pIrp->IoStatus.Information = 0;

	// Set whether the return value of DeviceIoControl is success or failure
	pIrp->IoStatus.Status = status;
	IoCompleteRequest(pIrp, IO_NO_INCREMENT);
	return status;
}

// Initialization work of the driver
NTSTATUS DriverEntry(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryString)
{
	NTSTATUS status = STATUS_SUCCESS;
	UNICODE_STRING ustrLinkName;
	UNICODE_STRING ustrDevName;
	PDEVICE_OBJECT pDevObj;

	// Determine the system version
	BOOLEAN is_win10 = GetSystemVersion();
	if (is_win10 == FALSE)
	{
		DbgPrint("[-] 加载失败,请检查系统版本是否符合要求 \n");
		return STATUS_SUCCESS;
	}
	else
	{
		DbgPrint("------------------------------------------- \n");
		DbgPrint("[+] 驱动作者: LyShark \n");
		DbgPrint("[*] 驱动版本: 2.0.0 \n");
		DbgPrint("[*] 作者邮箱: me@lyshark.com \n");
		DbgPrint("------------------------------------------- \n");
	}

	// Set distribution functions and uninstallation routines
	pDriverObj->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
	pDriverObj->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
	pDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
	pDriverObj->DriverUnload = DriverUnload;

	// Create a device
	RtlInitUnicodeString(&ustrDevName, DEVICE_NAME);
	status = IoCreateDevice(pDriverObj, sizeof(FILESPY_DEVICE_EXTENSION), &ustrDevName, FILE_DEVICE_UNKNOWN, 0, FALSE, &pDevObj);
	if (!NT_SUCCESS(status))    return status;

	// Judging the supported WDM version, in fact, this is no longer necessary and is purely a remnant of the era when WIN9X and WINNT coexisted
	if (IoIsWdmVersionAvailable(1, 0x10))
	{
		RtlInitUnicodeString(&ustrLinkName, LINK_GLOBAL_NAME);
	}
	else
	{
		RtlInitUnicodeString(&ustrLinkName, LINK_NAME);
	}

	// Create symbolic connections
	status = IoCreateSymbolicLink(&ustrLinkName, &ustrDevName);
	if (!NT_SUCCESS(status))
	{
		IoDeleteDevice(pDevObj);
		return status;
	}
	return STATUS_SUCCESS;
}