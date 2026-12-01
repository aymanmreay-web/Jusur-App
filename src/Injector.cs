// Jusur — in-app injector for JusurHook: OpenProcess + VirtualAllocEx +
// WriteProcessMemory + CreateRemoteThread(LoadLibraryW), with the DLL's own
// marker event (Local\JusurHook-<pid>) as the success proof and dedupe.
using System;
using System.Text;
using System.Threading;

namespace Jusur
{
    public static class Injector
    {
        public static string MarkerName(int pid) { return "Local\\JusurHook-" + pid; }

        public static bool IsHooked(int pid)
        {
            EventWaitHandle h;
            try
            {
                if (EventWaitHandle.TryOpenExisting(MarkerName(pid), out h))
                {
                    h.Dispose();
                    return true;
                }
            }
            catch { }
            return false;
        }

        // True when the target is a 64-bit process (on 64-bit Windows:
        // Wow64 == false). Returns false when the state cannot be read.
        public static bool Is64BitTarget(int pid, out bool known)
        {
            known = false;
            IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
            if (h == IntPtr.Zero) return false;
            try
            {
                bool wow64;
                if (!NativeMethods.IsWow64Process(h, out wow64)) return false;
                known = true;
                return !wow64;
            }
            finally { NativeMethods.CloseHandle(h); }
        }

        // Returns "" on success (marker observed), else a short error detail.
        public static string Inject(int pid, string dllPath)
        {
            if (IsHooked(pid)) return "";
            uint access = NativeMethods.PROCESS_CREATE_THREAD | NativeMethods.PROCESS_QUERY_INFORMATION
                        | NativeMethods.PROCESS_VM_OPERATION | NativeMethods.PROCESS_VM_WRITE
                        | NativeMethods.PROCESS_VM_READ;
            IntPtr h = NativeMethods.OpenProcess(access, false, (uint)pid);
            if (h == IntPtr.Zero) return "OpenProcess failed (" + System.Runtime.InteropServices.Marshal.GetLastWin32Error() + ")";
            IntPtr remoteMem = IntPtr.Zero;
            try
            {
                byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
                remoteMem = NativeMethods.VirtualAllocEx(h, IntPtr.Zero, (uint)pathBytes.Length,
                    NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE, NativeMethods.PAGE_READWRITE);
                if (remoteMem == IntPtr.Zero) return "VirtualAllocEx failed";
                UIntPtr written;
                if (!NativeMethods.WriteProcessMemory(h, remoteMem, pathBytes, (uint)pathBytes.Length, out written))
                    return "WriteProcessMemory failed";
                IntPtr kernel32 = NativeMethods.GetModuleHandleW("kernel32.dll");
                IntPtr loadLibrary = NativeMethods.GetProcAddress(kernel32, "LoadLibraryW");
                if (loadLibrary == IntPtr.Zero) return "LoadLibraryW not found";
                uint tid;
                IntPtr thread = NativeMethods.CreateRemoteThread(h, IntPtr.Zero, 0, loadLibrary, remoteMem, 0, out tid);
                if (thread == IntPtr.Zero) return "CreateRemoteThread failed (" + System.Runtime.InteropServices.Marshal.GetLastWin32Error() + ")";
                try
                {
                    NativeMethods.WaitForSingleObject(thread, 10000);
                }
                finally { NativeMethods.CloseHandle(thread); }
                // The DLL creates its marker event during attach.
                for (int i = 0; i < 20; i++)
                {
                    if (IsHooked(pid)) return "";
                    Thread.Sleep(100);
                }
                return "hook marker not observed after injection";
            }
            finally
            {
                if (remoteMem != IntPtr.Zero)
                    NativeMethods.VirtualFreeEx(h, remoteMem, 0, NativeMethods.MEM_RELEASE);
                NativeMethods.CloseHandle(h);
            }
        }
    }
}
