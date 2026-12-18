using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Pyloros.Tray.AddClient;

internal static partial class Windows
{
    private const uint YesNo = 0x4;
    private const uint WarningIcon = 0x30;
    private const uint DefaultNo = 0x100;
    private const uint Foreground = 0x10000;
    private const uint Topmost = 0x40000;
    private const int Yes = 6;
    private const uint QueryLimitedInformation = 0x1000;
    private const int MaxPath = 32768;

    /// <summary>
    /// Names the client in a window that programs without administrator rights cannot operate.
    /// The Windows prompt itself shows only the program.
    /// </summary>
    internal static bool Confirm(string name) =>
        MessageBox(
            0,
            $"Add the client \"{name}\"?\n\nIt will be able to send approval requests to this reader. "
            + "Choose No if you did not just add this client in the Pyloros tray.",
            "Pyloros - Add client",
            YesNo | WarningIcon | DefaultNo | Foreground | Topmost) == Yes;

    /// <summary>Checks that the pipe belongs to the given program in this session.</summary>
    internal static bool IsServedBy(SafePipeHandle pipe, string executable)
    {
        if (!GetNamedPipeServerProcessId(pipe, out uint processId)
            || !ProcessIdToSessionId(processId, out uint session)
            || session != Process.GetCurrentProcess().SessionId)
        {
            return false;
        }

        using SafeProcessHandle process = Open(processId);
        return !process.IsInvalid
            && string.Equals(GetImagePath(process), executable, StringComparison.OrdinalIgnoreCase);
    }

    private static SafeProcessHandle Open(uint processId)
    {
        SafeProcessHandle process = OpenProcess(QueryLimitedInformation, inheritHandle: false, processId);
        if (!process.IsInvalid)
            return process;

        // Refused when the prompt was answered with another administrator's account. The privilege
        // is on only for this call, so that pylorosctl does not inherit it.
        process.Dispose();
        try
        {
            Process.EnterDebugMode();
        }
        catch (Win32Exception)
        {
            return new SafeProcessHandle();
        }
        try
        {
            return OpenProcess(QueryLimitedInformation, inheritHandle: false, processId);
        }
        finally
        {
            Process.LeaveDebugMode();
        }
    }

    private static unsafe string? GetImagePath(SafeProcessHandle process)
    {
        var buffer = new char[MaxPath];
        int length = buffer.Length;
        fixed (char* path = buffer)
            return QueryFullProcessImageName(process, 0, path, ref length) ? new string(buffer, 0, length) : null;
    }

    [LibraryImport("user32.dll", EntryPoint = "MessageBoxW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int MessageBox(nint owner, string text, string caption, uint type);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeProcessHandle OpenProcess(
        uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(
        SafeProcessHandle process, uint flags, char* path, ref int length);
}
