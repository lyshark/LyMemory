<div align=center>
  
![image](https://user-images.githubusercontent.com/52789403/210537145-bbf8cc74-64e7-4477-bafd-109437de6131.png)

</div>

A Windows memory read-write driver developed in C language, which relies on the native kernel API to achieve unified memory access for processes. The driver integrates multi-level offset addressing, remote memory management, module base address query, kernel address resolution functions, and is equipped with a complete IOCTL communication protocol and a C++client. It completes cross memory read and write encapsulation, is native to WoW64 environment, and has built-in exception handling and CR0 write protection temporary control mechanism. The project can be applied to code injection technology analysis, Rootkit malicious feature detection, memory forensics, and research on kernel and application layer communication mechanisms.

 - Selection of compilation environment：Microsoft Visual Studio Ultimate 2013
 - Kernel SDK development library：Windows Driver Kit for Windows 8.1

**Warning:** This project belongs to the learning case of underlying Windows kernel technology and is only used as a technical research carrier to understand the interaction logic between kernel drivers and client, as well as the underlying principles of memory read and write.

