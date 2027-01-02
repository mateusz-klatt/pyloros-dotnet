using System.Runtime.InteropServices;

namespace Pyloros.Tray;

internal static partial class SessionAccess
{
    private const uint CurrentSession = uint.MaxValue;
    private const int SessionInfoEx = 25;
    private const int Active = 0;
    private const int Unlocked = 1;
    private const int UserObjectReceivesInput = 6; // UOI_IO
    private const int SmRemoteSession = 0x1000;
    private const uint NoActiveConsoleSession = 0xFFFFFFFF;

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

    /// <summary>
    /// U5: Windows Hello approval requires an active, unlocked local console session.
    /// Remote Desktop (RDP) and disconnected or non-console sessions are refused fail-closed.
    /// </summary>
    internal static bool IsLocalInteractiveSession()
    {
        if (GetSystemMetrics(SmRemoteSession) != 0)
            return false;

        uint consoleSession = WTSGetActiveConsoleSessionId();
        if (consoleSession == NoActiveConsoleSession)
            return false;

        if (!ProcessIdToSessionId(GetCurrentProcessId(), out uint currentSession)
            || currentSession != consoleSession)
        {
            return false;
        }

        return IsActiveAndUnlocked();
    }

    /// <summary>
    /// False while Windows displays another desktop: for a UAC prompt, Ctrl+Alt+Del or the lock screen.
    /// The windows on this one still count as visible then, but nobody can see them.
    /// </summary>
    internal static bool IsOnInputDesktop() =>
        GetUserObjectInformation(
            GetThreadDesktop(GetCurrentThreadId()), UserObjectReceivesInput, out int receivesInput, sizeof(int), 0)
        && receivesInput != 0;

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformation(
        nint server, uint session, int informationClass, out nint buffer, out uint size);

    [LibraryImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WTSFreeMemory(nint buffer);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetCurrentProcessId();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WTSGetActiveConsoleSessionId();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int index);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetThreadDesktop(uint threadId);

    [LibraryImport("user32.dll", EntryPoint = "GetUserObjectInformationW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetUserObjectInformation(
        nint userObject, int index, out int information, int length, nint neededLength);
}
