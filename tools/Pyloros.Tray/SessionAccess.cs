using System.Runtime.InteropServices;

namespace Pyloros.Tray;

internal static partial class SessionAccess
{
    private const uint CurrentSession = uint.MaxValue;
    private const int SessionInfoEx = 25;
    private const int Active = 0;
    private const int Unlocked = 1;

    // WTSINFOEXW.Level is followed by the union on an 8-byte boundary.
    // The WTSINFOEX_LEVEL1_W prefix is SessionId, SessionState, SessionFlags.
    private const int SessionStateOffset = 12;
    private const int SessionFlagsOffset = 16;

    internal static bool IsActiveAndUnlocked()
    {
        if (!WTSQuerySessionInformation(0, CurrentSession, SessionInfoEx, out nint buffer, out uint size)
            || buffer == 0)
        {
            return false;
        }

        try
        {
            return size >= SessionFlagsOffset + sizeof(int)
                && Marshal.ReadInt32(buffer) == 1
                && Marshal.ReadInt32(buffer, SessionStateOffset) == Active
                && Marshal.ReadInt32(buffer, SessionFlagsOffset) == Unlocked;
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformation(
        nint server, uint session, int informationClass, out nint buffer, out uint size);

    [LibraryImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WTSFreeMemory(nint buffer);
}
