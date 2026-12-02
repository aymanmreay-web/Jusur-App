// Jusur — in-app injector for JusurHook: OpenProcess + VirtualAllocEx +
// WriteProcessMemory + CreateRemoteThread(LoadLibraryW).
//
// Forensic rework (1.0.6, from the owner's 2026-12-02 report): the old
// Inject() never looked at the remote thread's exit code, so a
// LoadLibraryW that FAILED inside the target (thread exit code 0 — the
// classic signature of an AppContainer process that cannot READ the DLL
// file) was indistinguishable from a slow success, and both ended in
// the same flat "hook marker not observed". Verification also relied
// solely on the marker event — but the marker only proves DllMain ran,
// and AppContainer processes create named objects in an isolated
// per-container object directory, so a marker created inside a
// WebView2 child is not even visible under Local\ from outside.
// Verification now accepts EITHER the marker OR the DLL's presence in
// the target's module list (enumerated from outside — namespace-free),
// waits patiently (first loads get scanned by AV), and every failure
// reports the stage reached + the Win32 error.
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Jusur
{
    public sealed class InjectResult
    {
        public bool Ok;
        public string Stage = "";   // already|open|alloc|write|resolve|thread|loadlibrary|verify|done
        public string Detail = "";
        public int Win32Error;

        public override string ToString()
        {
            if (Ok) return "";
            return Stage + ": " + Detail + (Win32Error != 0 ? " (win32 " + Win32Error + ")" : "");
        }
    }

    public static class Injector
    {
        public static string MarkerName(int pid) { return "Local\\JusurHook-" + pid; }

        // The marker event is visible only when the creating process
        // lives in the regular session object namespace (full-trust
        // processes). AppContainer children create it in their isolated
        // container directory — invisible here even when the hook is
        // fully live inside them.
        public static bool MarkerVisible(int pid)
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

        // Namespace-free proof that the DLL loaded: enumerate the
        // target's modules from outside and look for our file name.
        public static bool DllLoadedInTarget(int pid)
        {
            IntPtr h = NativeMethods.OpenProcess(
                NativeMethods.PROCESS_QUERY_INFORMATION | NativeMethods.PROCESS_VM_READ,
                false, (uint)pid);
            if (h == IntPtr.Zero) return false;
            try
            {
                IntPtr[] mods = new IntPtr[1024];
                uint needed;
                if (!NativeMethods.EnumProcessModulesEx(h, mods, (uint)(mods.Length * IntPtr.Size),
                        out needed, NativeMethods.LIST_MODULES_ALL))
                    return false;
                int count = (int)(needed / (uint)IntPtr.Size);
                if (count > mods.Length) count = mods.Length;
                StringBuilder sb = new StringBuilder(1024);
                for (int i = 0; i < count; i++)
                {
                    sb.Length = 0;
                    uint n = NativeMethods.GetModuleFileNameExW(h, mods[i], sb, (uint)sb.Capacity);
                    if (n == 0) continue;
                    string name = System.IO.Path.GetFileName(sb.ToString());
                    if (string.Equals(name, "JusurHook64.dll", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(name, "JusurHook32.dll", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                return false;
            }
            catch { return false; }
            finally { NativeMethods.CloseHandle(h); }
        }

        // A process counts as hooked only when the hook's presence was
        // OBSERVED from outside: marker visible or DLL in its modules.
        public static bool VerifiedHooked(int pid)
        {
            try { return MarkerVisible(pid) || DllLoadedInTarget(pid); }
            catch { return false; }   // non-Windows host (selftest/harness)
        }

        // Back-compat alias (older call sites): same verified meaning.
        public static bool IsHooked(int pid) { return VerifiedHooked(pid); }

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

        public static InjectResult Inject(int pid, string dllPath)
        {
            InjectResult r = new InjectResult();
            if (VerifiedHooked(pid)) { r.Ok = true; r.Stage = "already"; return r; }
            uint access = NativeMethods.PROCESS_CREATE_THREAD | NativeMethods.PROCESS_QUERY_INFORMATION
                        | NativeMethods.PROCESS_VM_OPERATION | NativeMethods.PROCESS_VM_WRITE
                        | NativeMethods.PROCESS_VM_READ;
            IntPtr h = NativeMethods.OpenProcess(access, false, (uint)pid);
            if (h == IntPtr.Zero)
            {
                r.Stage = "open";
                r.Win32Error = Marshal.GetLastWin32Error();
                r.Detail = "OpenProcess failed";
                return r;
            }
            IntPtr remoteMem = IntPtr.Zero;
            try
            {
                byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
                remoteMem = NativeMethods.VirtualAllocEx(h, IntPtr.Zero, (uint)pathBytes.Length,
                    NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE, NativeMethods.PAGE_READWRITE);
                if (remoteMem == IntPtr.Zero)
                {
                    r.Stage = "alloc";
                    r.Win32Error = Marshal.GetLastWin32Error();
                    r.Detail = "VirtualAllocEx failed";
                    return r;
                }
                UIntPtr written;
                if (!NativeMethods.WriteProcessMemory(h, remoteMem, pathBytes, (uint)pathBytes.Length, out written))
                {
                    r.Stage = "write";
                    r.Win32Error = Marshal.GetLastWin32Error();
                    r.Detail = "WriteProcessMemory failed";
                    return r;
                }
                IntPtr kernel32 = NativeMethods.GetModuleHandleW("kernel32.dll");
                IntPtr loadLibrary = NativeMethods.GetProcAddress(kernel32, "LoadLibraryW");
                if (loadLibrary == IntPtr.Zero)
                {
                    r.Stage = "resolve";
                    r.Detail = "LoadLibraryW not found in the local kernel32";
                    return r;
                }
                uint tid;
                IntPtr thread = NativeMethods.CreateRemoteThread(h, IntPtr.Zero, 0, loadLibrary, remoteMem, 0, out tid);
                if (thread == IntPtr.Zero)
                {
                    r.Stage = "thread";
                    r.Win32Error = Marshal.GetLastWin32Error();
                    r.Detail = "CreateRemoteThread failed";
                    return r;
                }
                uint waitRc;
                uint exitCode = NativeMethods.STILL_ACTIVE;
                try
                {
                    waitRc = NativeMethods.WaitForSingleObject(thread, 10000);
                    NativeMethods.GetExitCodeThread(thread, out exitCode);
                }
                finally { NativeMethods.CloseHandle(thread); }

                // The thread finished and LoadLibraryW returned NULL:
                // the DLL load itself failed inside the target. This is
                // a DIFFERENT failure from a slow load and must say so.
                if (waitRc == NativeMethods.WAIT_OBJECT_0 && exitCode == 0)
                {
                    r.Stage = "loadlibrary";
                    r.Detail = "LoadLibraryW returned NULL inside the target "
                        + "(the target's token cannot read the DLL, bitness mismatch, or a DLL dependency failed)";
                    return r;
                }

                // Patient verification: a first load into a fresh
                // process is AV-scanned and can take seconds; the old
                // 2 s poll wrote off slow successes as failures.
                DateTime deadline = DateTime.UtcNow.AddSeconds(6);
                while (DateTime.UtcNow < deadline)
                {
                    if (VerifiedHooked(pid)) { r.Ok = true; r.Stage = "done"; return r; }
                    Thread.Sleep(150);
                }
                if (VerifiedHooked(pid)) { r.Ok = true; r.Stage = "done"; return r; }
                r.Stage = "verify";
                r.Detail = "neither the marker nor the DLL module was observed within 6 s "
                    + "after LoadLibrary (remote thread exit 0x" + exitCode.ToString("X") + ")";
                return r;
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
