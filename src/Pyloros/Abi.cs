using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Pyloros;

[StructLayout(LayoutKind.Sequential)]
internal struct Bytes
{
    public nint Data;
    public uint Size;
    public uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct Key
{
    public uint Profile;
    public uint Reserved;
    public Bytes Pem;
}

[StructLayout(LayoutKind.Sequential)]
internal struct Start
{
    public uint StructSize;
    public uint TimeoutMs;
    public Bytes Account;
    public nint Keys;
    public uint KeyCount;
    public uint AllowedProfiles;
}

[StructLayout(LayoutKind.Sequential)]
internal struct Result
{
    public uint StructSize;
    public int State;
    public uint KeyIndex;
    public uint Profile;
    public uint Flags;
    public uint Reserved;
}

[InlineArray(256)]
internal struct PromptHost
{
    private byte _element0;
}

[InlineArray(12)]
internal struct PromptCode
{
    private byte _element0;
}

[StructLayout(LayoutKind.Sequential)]
internal struct Prompt
{
    public uint StructSize;
    public uint RemainingMs;
    public ulong Id;
    public uint HostSize;
    public uint CodeSize;
    public PromptHost Host;
    public PromptCode Code;
    public uint Reserved;
}

internal sealed class ClientHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    private ClientHandle(nuint id) : base(true) => SetHandle((nint)id);
    internal static ClientHandle Adopt(nuint id) => new(id);

    protected override bool ReleaseHandle() => Native.ClientRelease((nuint)handle) == 0;
}

internal sealed class AttemptHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    private AttemptHandle(nuint id) : base(true) => SetHandle((nint)id);
    internal static AttemptHandle Adopt(nuint id) => new(id);

    protected override bool ReleaseHandle() => Native.AttemptRelease((nuint)handle) == 0;
}

internal static partial class Native
{
    public const uint RequiredAbi = 0x0001_0000;
    private const string Library = "pyloros";

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint AbiVersionExport();

    public static void Register(string libraryPath)
    {
        var path = Path.GetFullPath(libraryPath);
        var gate = new object();
        nint pinned = 0;
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, _, _) =>
        {
            if (name != Library)
                return 0;

            lock (gate)
            {
                if (pinned != 0)
                    return pinned;

                pinned = LoadCompatibleLibrary(path);
                return pinned;
            }
        });
    }

    internal static nint LoadCompatibleLibrary(string path)
    {
        nint candidate = NativeLibrary.Load(path);
        try
        {
            if (!NativeLibrary.TryGetExport(candidate, "pyloros_abi_version", out nint address))
                throw new BadImageFormatException("Missing pyloros_abi_version export.");

            uint version = Marshal.GetDelegateForFunctionPointer<AbiVersionExport>(address)();
            if ((version >> 16) != (RequiredAbi >> 16) || (version & 0xffff) < (RequiredAbi & 0xffff))
                throw new BadImageFormatException($"Incompatible Pyloros ABI 0x{version:X8}.");

            return candidate;
        }
        catch
        {
            NativeLibrary.Free(candidate);
            throw;
        }
    }

    [LibraryImport(Library, EntryPoint = "pyloros_abi_version")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial uint AbiVersion();

    public static int ClientOpen(ReadOnlySpan<byte> path, out nuint client) =>
        ClientOpenRemote(path, checked((uint)path.Length), out client);

    [LibraryImport(Library, EntryPoint = "pyloros_client_open_remote")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int ClientOpenRemote(ReadOnlySpan<byte> path, uint pathSize, out nuint client);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_start")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptStart(ClientHandle client, in Start input, out nuint attempt);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_poll")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptPoll(AttemptHandle attempt, ref Result result);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_get_prompt")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptGetPrompt(AttemptHandle attempt, ref Prompt prompt);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_ack_prompt")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptAckPrompt(AttemptHandle attempt, ulong promptId);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_cancel")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptCancel(AttemptHandle attempt);

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_release")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptRelease(nuint attempt);

    [LibraryImport(Library, EntryPoint = "pyloros_client_close")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int ClientClose(ClientHandle client, uint maxWaitMs);

    [LibraryImport(Library, EntryPoint = "pyloros_client_release")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int ClientRelease(nuint client);
}
