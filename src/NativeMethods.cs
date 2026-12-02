// Jusur — Win32 interop declarations (single place, each signature checked
// against the documented API). Only Windows paths call into these.
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Jusur
{
    internal static class NativeMethods
    {
        // ---- Toolhelp process snapshot ----
        public const uint TH32CS_SNAPPROCESS = 0x00000002;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PROCESSENTRY32
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        // ---- Process access / injection ----
        public const uint PROCESS_CREATE_THREAD = 0x0002;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint PROCESS_VM_OPERATION = 0x0008;
        public const uint PROCESS_VM_WRITE = 0x0020;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint MEM_COMMIT = 0x00001000;
        public const uint MEM_RESERVE = 0x00002000;
        public const uint MEM_RELEASE = 0x00008000;
        public const uint PAGE_READWRITE = 0x04;
        public const uint WAIT_OBJECT_0 = 0x00000000;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, uint nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

        public const uint STILL_ACTIVE = 259;
        public const uint WAIT_TIMEOUT = 0x00000102;

        // ---- Module enumeration (psapi): proves a DLL actually loaded
        // inside a target process, independent of any named-object
        // namespace the target may live in (AppContainer processes keep
        // their named objects in an isolated per-container directory,
        // so a marker event created there is invisible from outside).
        public const uint LIST_MODULES_ALL = 0x03;

        [DllImport("psapi.dll", SetLastError = true)]
        public static extern bool EnumProcessModulesEx(IntPtr hProcess,
            [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded, uint dwFilter);

        [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule,
            StringBuilder lpFilename, uint nSize);

        // ---- Command line of another process (NtQueryInformationProcess,
        // ProcessCommandLineInformation = 60, Windows 10+). Used to tie
        // msedgewebview2.exe processes to the app that owns them via the
        // --user-data-dir in their command line (the package family name
        // is part of that path), even when the parent chain is broken.
        public const int ProcessCommandLineInformation = 60;

        [DllImport("ntdll.dll")]
        public static extern int NtQueryInformationProcess(IntPtr hProcess, int infoClass,
            IntPtr info, int infoLength, out int returnLength);

        // ---- Suspended process creation (Chrome launcher) ----
        public const uint CREATE_SUSPENDED = 0x00000004;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool CreateProcessW(string lpApplicationName, string lpCommandLine,
            IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
            uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        // ---- TCP table (leak detection) ----
        public const int AF_INET = 2;
        public const int TCP_TABLE_OWNER_PID_ALL = 5;
        public const uint MIB_TCP_STATE_ESTABLISHED = 5;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        public static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwSize, bool bOrder, int ulAf, int TableClass, uint Reserved);

        // ---- Windows (presence classification) ----
        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowTextLengthW(IntPtr hWnd);

        public const uint GW_OWNER = 4;

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

        // Responsiveness probe for the single-instance handoff: a
        // WM_NULL that the target's UI thread must answer within the
        // timeout. SMTO_ABORTIFHUNG makes a hung window fail fast
        // instead of waiting out the full timeout.
        public const uint SMTO_ABORTIFHUNG = 0x0002;
        public const uint WM_NULL = 0x0000;

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam,
            uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

        // ---- Data directory ACL (icacls fallback lives in AclHelper) ----
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string stringSecurityDescriptor, uint stringSDRevision, out IntPtr securityDescriptor, out uint securityDescriptorSize);

        public const uint SDDL_REVISION_1 = 1;

        [DllImport("kernel32.dll")]
        public static extern IntPtr LocalFree(IntPtr hMem);

        // ---- Token privileges (SeDebugPrivilege, 1.0.9) ----
        // Opening an AppContainer child process (WebView2 renderer /
        // GPU / utility) with VM access is denied (win32 5) to a token
        // that holds SeDebugPrivilege only latently: the privilege is
        // assigned to administrators but DISABLED until it is enabled
        // via AdjustTokenPrivileges. The hook round enables it once at
        // startup so VirtualAllocEx / CreateRemoteThread into those
        // children stop failing at the process door.
        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint SE_PRIVILEGE_ENABLED = 0x00000002;

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);
    }

    // Enables SeDebugPrivilege on the current (elevated) process token.
    // Purely additive: on any failure the caller logs the outcome and
    // startup continues — the guard stays fail-closed either way, this
    // only widens what the injector is allowed to touch.
    public static class DebugPrivilege
    {
        // Returns true when the privilege is enabled afterwards.
        // detail always carries the outcome in words (+ win32 code on
        // failure) for the event log / startup trace.
        public static bool Enable(out string detail)
        {
            detail = "";
            try
            {
                IntPtr token;
                if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(),
                        NativeMethods.TOKEN_ADJUST_PRIVILEGES | NativeMethods.TOKEN_QUERY, out token))
                {
                    detail = "OpenProcessToken failed (win32 " + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                try
                {
                    NativeMethods.LUID luid;
                    if (!NativeMethods.LookupPrivilegeValue(null, "SeDebugPrivilege", out luid))
                    {
                        detail = "LookupPrivilegeValue failed (win32 " + Marshal.GetLastWin32Error() + ")";
                        return false;
                    }
                    NativeMethods.TOKEN_PRIVILEGES tp;
                    tp.PrivilegeCount = 1;
                    tp.Luid = luid;
                    tp.Attributes = NativeMethods.SE_PRIVILEGE_ENABLED;
                    if (!NativeMethods.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                    {
                        detail = "AdjustTokenPrivileges failed (win32 " + Marshal.GetLastWin32Error() + ")";
                        return false;
                    }
                    // AdjustTokenPrivileges returns TRUE even when the
                    // privilege is not assigned to the token at all;
                    // ERROR_NOT_ALL_ASSIGNED (1300) is the tell.
                    int err = Marshal.GetLastWin32Error();
                    if (err == 1300)
                    {
                        detail = "SeDebugPrivilege is not assigned to this token (win32 1300)";
                        return false;
                    }
                    detail = "SeDebugPrivilege enabled";
                    return true;
                }
                finally { NativeMethods.CloseHandle(token); }
            }
            catch (Exception ex)
            {
                detail = "exception: " + ex.Message;
                return false;
            }
        }
    }
}
