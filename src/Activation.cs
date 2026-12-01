// Jusur — packaged-app activation through IApplicationActivationManager
// (the documented COM API behind ApplicationActivationManager). No shell,
// no external launcher: Jusur activates WhatsApp itself.
using System;
using System.Runtime.InteropServices;

namespace Jusur
{
    [Flags]
    internal enum ActivateOptions
    {
        None = 0x00000000,
        DesignMode = 0x00000001,
        NoErrorUI = 0x00000002,
        NoSplashScreen = 0x00000004
    }

    [ComImport]
    [Guid("2e941141-7f97-4756-ba1d-9decde894a3d")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IApplicationActivationManager
    {
        [PreserveSig]
        int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string appUserModelId,
            [MarshalAs(UnmanagedType.LPWStr)] string arguments, ActivateOptions options, out uint processId);

        [PreserveSig]
        int ActivateForFile([MarshalAs(UnmanagedType.LPWStr)] string appUserModelId,
            IntPtr itemArray, [MarshalAs(UnmanagedType.LPWStr)] string verb, out uint processId);

        [PreserveSig]
        int ActivateForProtocol([MarshalAs(UnmanagedType.LPWStr)] string appUserModelId,
            IntPtr protocolArray, out uint processId);
    }

    [ComImport]
    [Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C")]
    internal class ApplicationActivationManager
    {
    }

    public static class AppActivator
    {
        // Returns the broker-reported process id (>0) or 0; error gets the
        // HRESULT text on failure. Note: activation is brokered by the
        // system, so callers must still discover the real root process by
        // path (ProcessTree) rather than trusting this id.
        public static uint Activate(string appUserModelId, out string error)
        {
            error = "";
            try
            {
                IApplicationActivationManager mgr = (IApplicationActivationManager)new ApplicationActivationManager();
                uint pid;
                int hr = mgr.ActivateApplication(appUserModelId, null, ActivateOptions.None, out pid);
                if (hr < 0)
                {
                    error = "ActivateApplication HRESULT 0x" + hr.ToString("X8");
                    return 0;
                }
                return pid;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return 0;
            }
        }
    }
}
