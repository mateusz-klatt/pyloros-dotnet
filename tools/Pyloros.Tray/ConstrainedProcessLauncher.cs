using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

/// <summary>
/// Launches pylorosctl.exe using STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST so that ONLY
/// the exact stdio and Hello anonymous pipe handles are inherited by the child process (L1, L3).
/// </summary>
internal sealed unsafe partial class ConstrainedProcessLauncher : IProxyProcessLauncher
{
    private const uint HandleFlagInherit = 0x00000001;
    private const uint StillActive = 259;
    private const uint StartfUseStdHandles = 0x00000100;
    private const uint CreateNoWindow = 0x08000000;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint ExtendedStartupinfoPresent = 0x00080000;
    private const nint ProcThreadAttributeHandleList = 0x00020002;

    private static readonly Encoding Utf8NoBom =
        new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public LaunchedProxyProcess Start(ProxyLaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.ExecutablePath))
            throw new ArgumentException("Executable path is required.", nameof(options));

        nint stdinRead = 0, stdinWrite = 0;
        nint stdoutRead = 0, stdoutWrite = 0;
        nint stderrRead = 0, stderrWrite = 0;
        nint helloInRead = 0, helloInWrite = 0;
        nint helloOutRead = 0, helloOutWrite = 0;

        bool transferredParentHandles = false;
        nint attrListBuffer = 0;
        bool attrListInitialized = false;
        nint childProcessHandle = 0;
        nint childThreadHandle = 0;

        try
        {
            CreateAnonymousPipe(out stdinRead, out stdinWrite, inheritRead: true, inheritWrite: false);
            CreateAnonymousPipe(out stdoutRead, out stdoutWrite, inheritRead: false, inheritWrite: true);
            CreateAnonymousPipe(out stderrRead, out stderrWrite, inheritRead: false, inheritWrite: true);

            nint[] inheritedHandles;
            List<string> args = BuildArguments(options);

            if (options.EnableHelloChannel)
            {
                // Proxy reads from helloInRead (written by Tray via helloInWrite).
                // Proxy writes to helloOutWrite (read by Tray via helloOutRead).
                CreateAnonymousPipe(out helloInRead, out helloInWrite, inheritRead: true, inheritWrite: false);
                CreateAnonymousPipe(out helloOutRead, out helloOutWrite, inheritRead: false, inheritWrite: true);

                args.Add("--hello-in-handle");
                args.Add(((ulong)helloInRead).ToString(CultureInfo.InvariantCulture));
                args.Add("--hello-out-handle");
                args.Add(((ulong)helloOutWrite).ToString(CultureInfo.InvariantCulture));

                inheritedHandles = [stdinRead, stdoutWrite, stderrWrite, helloInRead, helloOutWrite];
            }
            else
            {
                inheritedHandles = [stdinRead, stdoutWrite, stderrWrite];
            }

            nuint attrListSize = 0;
            InitializeProcThreadAttributeList(0, 1, 0, ref attrListSize);
            if (attrListSize == 0)
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeProcThreadAttributeList size query failed.");

            attrListBuffer = Marshal.AllocHGlobal((nint)attrListSize);
            if (!InitializeProcThreadAttributeList(attrListBuffer, 1, 0, ref attrListSize))
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "InitializeProcThreadAttributeList failed.");
            attrListInitialized = true;

            fixed (nint* handleListPtr = inheritedHandles)
            {
                if (!UpdateProcThreadAttribute(
                    attrListBuffer,
                    0,
                    ProcThreadAttributeHandleList,
                    (nint)handleListPtr,
                    (nuint)(inheritedHandles.Length * sizeof(nint)),
                    0,
                    0))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "UpdateProcThreadAttribute(HANDLE_LIST) failed.");
                }

                var startup = new StartupInfoExW();
                startup.StartupInfo.cb = (uint)sizeof(StartupInfoExW);
                startup.StartupInfo.dwFlags = StartfUseStdHandles;
                startup.StartupInfo.hStdInput = stdinRead;
                startup.StartupInfo.hStdOutput = stdoutWrite;
                startup.StartupInfo.hStdError = stderrWrite;
                startup.lpAttributeList = attrListBuffer;

                string cmdLine = BuildCommandLine(options.ExecutablePath, args);
                char[] cmdBuffer = new char[cmdLine.Length + 1];
                cmdLine.CopyTo(0, cmdBuffer, 0, cmdLine.Length);
                cmdBuffer[cmdLine.Length] = '\0';

                fixed (char* cmdPtr = cmdBuffer)
                {
                    uint flags = CreateNoWindow | CreateUnicodeEnvironment | ExtendedStartupinfoPresent;
                    if (!CreateProcessW(
                        options.ExecutablePath,
                        cmdPtr,
                        0,
                        0,
                        inheritHandles: true,
                        flags,
                        0,
                        null,
                        ref startup,
                        out ProcessInformation pi))
                    {
                        throw new Win32Exception(Marshal.GetLastPInvokeError(), "CreateProcessW failed.");
                    }

                    childProcessHandle = pi.hProcess;
                    childThreadHandle = pi.hThread;

                    // Open managed Process while holding childProcessHandle so PID cannot be recycled.
                    Process process = Process.GetProcessById((int)pi.dwProcessId);
                    var ownedProcessHandle = new SafeProcessHandle(childProcessHandle, ownsHandle: true);
                    childProcessHandle = 0;

                    // Close child ends immediately in parent so EOF / BROKEN_PIPE propagates accurately.
                    CloseHandleIfValid(ref stdinRead);
                    CloseHandleIfValid(ref stdoutWrite);
                    CloseHandleIfValid(ref stderrWrite);
                    CloseHandleIfValid(ref helloInRead);
                    CloseHandleIfValid(ref helloOutWrite);

                    var stdinStream = new FileStream(new SafeFileHandle(stdinWrite, ownsHandle: true), FileAccess.Write, 4096, isAsync: false);
                    stdinWrite = 0;
                    var stdoutStream = new FileStream(new SafeFileHandle(stdoutRead, ownsHandle: true), FileAccess.Read, 4096, isAsync: false);
                    stdoutRead = 0;
                    var stderrStream = new FileStream(new SafeFileHandle(stderrRead, ownsHandle: true), FileAccess.Read, 4096, isAsync: false);
                    stderrRead = 0;

                    HelloPipeChannel? helloChannel = null;
                    if (options.EnableHelloChannel)
                    {
                        var helloOutput = new FileStream(new SafeFileHandle(helloInWrite, ownsHandle: true), FileAccess.Write, 4096, isAsync: false);
                        helloInWrite = 0;
                        var helloInput = new FileStream(new SafeFileHandle(helloOutRead, ownsHandle: true), FileAccess.Read, 4096, isAsync: false);
                        helloOutRead = 0;
                        helloChannel = new HelloPipeChannel(helloInput, helloOutput, leaveOpen: false);
                    }

                    var stdinWriter = new StreamWriter(stdinStream, Utf8NoBom, bufferSize: 1024, leaveOpen: false)
                    {
                        NewLine = "\n",
                    };

                    transferredParentHandles = true;
                    return new LaunchedProxyProcess(
                        process,
                        stdoutStream,
                        stdinWriter,
                        stderrStream,
                        helloChannel,
                        tryGetExitCode: () => QueryExitCode(ownedProcessHandle),
                        disposeExtra: ownedProcessHandle.Dispose);
                }
            }
        }
        finally
        {
            if (attrListInitialized)
                DeleteProcThreadAttributeList(attrListBuffer);
            if (attrListBuffer != 0)
                Marshal.FreeHGlobal(attrListBuffer);

            CloseHandleIfValid(ref childThreadHandle);
            CloseHandleIfValid(ref childProcessHandle);
            CloseHandleIfValid(ref stdinRead);
            CloseHandleIfValid(ref stdoutWrite);
            CloseHandleIfValid(ref stderrWrite);
            CloseHandleIfValid(ref helloInRead);
            CloseHandleIfValid(ref helloOutWrite);

            if (!transferredParentHandles)
            {
                CloseHandleIfValid(ref stdinWrite);
                CloseHandleIfValid(ref stdoutRead);
                CloseHandleIfValid(ref stderrRead);
                CloseHandleIfValid(ref helloInWrite);
                CloseHandleIfValid(ref helloOutRead);
            }
        }
    }

    internal static string QuoteArgument(string argument)
    {
        if (argument.Length == 0)
            return "\"\"";
        bool needsQuotes = false;
        foreach (char ch in argument)
        {
            if (char.IsWhiteSpace(ch) || ch == '"')
            {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes)
            return argument;

        var sb = new StringBuilder(argument.Length + 4);
        sb.Append('"');
        int backslashes = 0;
        foreach (char ch in argument)
        {
            if (ch == '\\')
            {
                backslashes++;
            }
            else if (ch == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(ch);
            }
        }
        if (backslashes > 0)
            sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    private static List<string> BuildArguments(ProxyLaunchOptions options)
    {
        if (options.ExtraArguments is { Count: > 0 })
            return [.. options.ExtraArguments];

        return
        [
            "serve-proxy",
            "--config",
            options.ConfigPath,
            "--approval-mode",
            "jsonl",
            "--jsonl-events",
            options.EnableHelloChannel ? "4" : "3",
        ];
    }

    private static string BuildCommandLine(string executablePath, IReadOnlyList<string> args)
    {
        var sb = new StringBuilder();
        sb.Append(QuoteArgument(executablePath));
        foreach (string arg in args)
        {
            sb.Append(' ');
            sb.Append(QuoteArgument(arg));
        }
        return sb.ToString();
    }

    private static void CreateAnonymousPipe(out nint readHandle, out nint writeHandle, bool inheritRead, bool inheritWrite)
    {
        var sa = new SecurityAttributes
        {
            nLength = (uint)sizeof(SecurityAttributes),
            lpSecurityDescriptor = 0,
            bInheritHandle = 0,
        };
        if (!CreatePipe(out readHandle, out writeHandle, ref sa, 0))
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "CreatePipe failed.");

        try
        {
            if (inheritRead && !SetHandleInformation(readHandle, HandleFlagInherit, HandleFlagInherit))
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetHandleInformation(read) failed.");
            if (inheritWrite && !SetHandleInformation(writeHandle, HandleFlagInherit, HandleFlagInherit))
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetHandleInformation(write) failed.");
        }
        catch
        {
            CloseHandleIfValid(ref readHandle);
            CloseHandleIfValid(ref writeHandle);
            throw;
        }
    }

    private static int? QueryExitCode(SafeProcessHandle handle)
    {
        if (handle.IsClosed || handle.IsInvalid)
            return null;
        return GetExitCodeProcess(handle, out uint code) && code != StillActive ? unchecked((int)code) : null;
    }

    private static void CloseHandleIfValid(ref nint handle)
    {
        if (handle != 0 && handle != -1)
        {
            CloseHandle(handle);
            handle = 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint nLength;
        public nint lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoW
    {
        public uint cb;
        public nint lpReserved;
        public nint lpDesktop;
        public nint lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public nint lpReserved2;
        public nint hStdInput;
        public nint hStdOutput;
        public nint hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoExW
    {
        public StartupInfoW StartupInfo;
        public nint lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint hProcess;
        public nint hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreatePipe(
        out nint hReadPipe,
        out nint hWritePipe,
        ref SecurityAttributes lpPipeAttributes,
        uint nSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetHandleInformation(nint hObject, uint dwMask, uint dwFlags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeProcThreadAttributeList(
        nint lpAttributeList,
        uint dwAttributeCount,
        uint dwFlags,
        ref nuint lpSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UpdateProcThreadAttribute(
        nint lpAttributeList,
        uint dwFlags,
        nint attribute,
        nint lpValue,
        nuint cbSize,
        nint lpPreviousValue,
        nint lpReturnSize);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void DeleteProcThreadAttributeList(nint lpAttributeList);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessW(
        string lpApplicationName,
        char* lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoExW lpStartupInfo,
        out ProcessInformation lpProcessInformation);
}
