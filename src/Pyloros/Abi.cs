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

internal sealed partial class AttemptHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal const int EarlyResponse = -1;
    internal const int ContractError = -2;
    private const int Verified = 100;
    private const uint ResponseBeforeAck = 1;

    private readonly object gate = new();
    private readonly bool allowResponseBeforeAck;
    private bool acknowledged;

    private AttemptHandle(nuint id, bool allowResponseBeforeAck) : base(true)
    {
        this.allowResponseBeforeAck = allowResponseBeforeAck;
        SetHandle((nint)id);
    }

    internal static AttemptHandle Adopt(nuint id, bool allowResponseBeforeAck = false) =>
        new(id, allowResponseBeforeAck);

    // Call only after the application has displayed the prompt.
    internal int AcknowledgeDisplayedPrompt(ulong promptId)
    {
        lock (gate)
        {
            int status = AttemptAckPrompt(this, promptId);
            if (status == 0)
                acknowledged = true;
            return status;
        }
    }

    internal int Poll(out Result result)
    {
        lock (gate)
        {
            result = new Result { StructSize = (uint)Unsafe.SizeOf<Result>() };
            int status = AttemptPoll(this, ref result);
            if (status != 0)
                result = default;
            else if (result.State < 0 || result.StructSize != (uint)Unsafe.SizeOf<Result>())
                result = Refusal(result.StructSize, ContractError);
            else if (result.State == Verified)
            {
                if (!acknowledged || (result.Flags & ~ResponseBeforeAck) != 0 || result.Reserved != 0)
                    result = Refusal(result.StructSize, ContractError);
                else if (!allowResponseBeforeAck && (result.Flags & ResponseBeforeAck) != 0)
                    result = Refusal(result.StructSize, EarlyResponse);
            }
            return status;
        }
    }

    private static Result Refusal(uint structSize, int state) =>
        new() { StructSize = structSize, State = state, KeyIndex = uint.MaxValue };

    [LibraryImport(Native.Library, EntryPoint = "pyloros_attempt_poll")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int AttemptPoll(AttemptHandle attempt, ref Result result);

    [LibraryImport(Native.Library, EntryPoint = "pyloros_attempt_ack_prompt")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int AttemptAckPrompt(AttemptHandle attempt, ulong promptId);

    protected override bool ReleaseHandle() => Native.AttemptRelease((nuint)handle) == 0;
}

internal static partial class Native
{
    public const uint RequiredAbi = 0x0001_0000;
    internal const string Library = "pyloros";
    private static int registered;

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
        Volatile.Write(ref registered, 1);
    }

    internal static void RequireRegistered()
    {
        if (Volatile.Read(ref registered) == 0)
            throw new InvalidOperationException("Load the trusted Pyloros library before opening a client.");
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

    [LibraryImport(Library, EntryPoint = "pyloros_attempt_get_prompt")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int AttemptGetPrompt(AttemptHandle attempt, ref Prompt prompt);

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
