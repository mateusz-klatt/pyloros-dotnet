using System.Runtime.InteropServices;
using System.Text;
using Xunit;

namespace Pyloros.Interop.Tests;

[Trait("Category", "Mock")]
public sealed unsafe partial class InteropTests
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint ReadNativeLayout(out int count);

    static InteropTests() => Native.Register(FixturePath("pyloros"));

    [Fact]
    public void ManagedAssemblyCanShareADirectoryWithTheNativeLibrary()
    {
        Assert.Equal("Pyloros.Managed", typeof(AttemptHandle).Assembly.GetName().Name);
    }

    [Fact]
    public void ManagedFieldsMatchFrozenAbi()
    {
        Check(Environment.Is64BitProcess, "64-bit process required");
        CheckLayout();
    }

    [Fact]
    public void IncompatibleAbiIsRefused()
    {
        var error = Assert.Throws<BadImageFormatException>(
            () => Native.LoadCompatibleLibrary(FixturePath("pyloros_incompatible")));
        Assert.StartsWith("Incompatible Pyloros ABI", error.Message);
    }

    [Fact]
    public void CompatibleFixtureRunsThroughNativeCallsAndDisposal()
    {
        Check(Native.AbiVersion() == Native.RequiredAbi, "ABI version");
        using (var client = OpenClient())
        {
            using (var attempt = StartAttempt(client, "abi"u8))
            {
                Poll(attempt, 2, uint.MaxValue, 0);
                var prompt = new Prompt { StructSize = (uint)sizeof(Prompt) };
                Check(Native.AttemptGetPrompt(attempt, ref prompt) == 0, "get_prompt");
                Check(prompt.Id == 0x300000009UL && prompt.RemainingMs == 9000, "prompt metadata");
                Check(prompt.HostSize == 14 && prompt.CodeSize == 9, "prompt lengths");
                Check(Encoding.ASCII.GetString(((ReadOnlySpan<byte>)prompt.Host)[..14]) == "reader.invalid", "prompt host");
                Check(Encoding.ASCII.GetString(((ReadOnlySpan<byte>)prompt.Code)[..9]) == "1234-5678", "prompt code");
                Check(attempt.AcknowledgeDisplayedPrompt(prompt.Id + 1) != 0, "wrong prompt ID");
                Check(attempt.AcknowledgeDisplayedPrompt(prompt.Id) == 0, "ack_prompt");
                Poll(attempt, 100, 0, 1);
            }

            using (var attempt = StartAttempt(client, "abi"u8))
            {
                Check(Native.AttemptCancel(attempt) == 0, "cancel");
                Poll(attempt, 106, uint.MaxValue, 0);
            }

            Check(Native.ClientClose(client, 0) == 0, "client_close");
        }

        using var reopened = OpenClient();
    }

    [Theory]
    [InlineData(false, AttemptHandle.EarlyResponse, uint.MaxValue, 0u, 0u)]
    [InlineData(true, 100, 0u, 1u, 1u)]
    public void EarlyResponsesRequireOptIn(bool allowEarly, int state, uint keyIndex, uint profile, uint flags)
    {
        using var client = OpenClient();
        using var attempt = StartAttempt(client, "early"u8, allowEarly);
        var prompt = new Prompt { StructSize = (uint)sizeof(Prompt) };
        Check(Native.AttemptGetPrompt(attempt, ref prompt) == 0, "get_prompt");
        Check(attempt.AcknowledgeDisplayedPrompt(prompt.Id) == 0, "ack_prompt");
        Poll(attempt, state, keyIndex, profile, flags);
    }

    [Fact]
    public void VerificationRequiresAnObservedAcknowledgementEvenWithOptIn()
    {
        using var client = OpenClient();
        using var attempt = StartAttempt(client, "unacked"u8, allowResponseBeforeAck: true);
        Check(attempt.AcknowledgeDisplayedPrompt(0x30000000AUL) != 0, "wrong prompt ID");
        Poll(attempt, AttemptHandle.ContractError, uint.MaxValue, 0);
    }

    [Fact]
    public void InvalidAttemptDoesNotReturnProof()
    {
        using var attempt = AttemptHandle.Adopt(1);
        Check(attempt.Poll(out Result result) != 0, "invalid attempt");
        Check(result.State == 0 && result.Flags == 0, "no result on native error");
    }

    private static string FixturePath(string name)
    {
        string? directory = Environment.GetEnvironmentVariable("PYLOROS_TEST_NATIVE_DIR");
        if (string.IsNullOrEmpty(directory))
            throw new InvalidOperationException("Set PYLOROS_TEST_NATIVE_DIR to the native fixture output directory.");

        string file = OperatingSystem.IsWindows()
            ? name + ".dll"
            : "lib" + name + (OperatingSystem.IsMacOS() ? ".dylib" : ".so");
        return Path.GetFullPath(Path.Combine(directory, file));
    }

    private static ClientHandle OpenClient()
    {
        Check(Native.ClientOpen("fixture"u8, out nuint id) == 0, "client_open_remote");
        Check((ulong)id == 0x100000005UL, "64-bit client handle");
        return ClientHandle.Adopt(id);
    }

    private static AttemptHandle StartAttempt(ClientHandle client, ReadOnlySpan<byte> accountName,
        bool allowResponseBeforeAck = false)
    {
        fixed (byte* account = accountName)
        fixed (byte* pem = "mock"u8)
        {
            var key = new Key { Profile = 1, Pem = new Bytes { Data = (nint)pem, Size = 4 } };
            var start = new Start
            {
                StructSize = (uint)sizeof(Start), TimeoutMs = 12000,
                Account = new Bytes { Data = (nint)account, Size = checked((uint)accountName.Length) },
                Keys = (nint)(&key), KeyCount = 1, AllowedProfiles = 1,
            };
            Check(Native.AttemptStart(client, in start, out nuint id) == 0, "attempt_start");
            Check((ulong)id == 0x200000007UL, "64-bit attempt handle");
            return allowResponseBeforeAck ? AttemptHandle.Adopt(id, true) : AttemptHandle.Adopt(id);
        }
    }

    private static void Poll(AttemptHandle attempt, int state, uint keyIndex, uint profile, uint flags = 0)
    {
        Check(attempt.Poll(out Result result) == 0, "attempt_poll");
        Check(result.State == state && result.KeyIndex == keyIndex && result.Profile == profile &&
              result.Flags == flags && result.Reserved == 0, "result layout and state");
    }

    private static void CheckLayout()
    {
        Check(sizeof(PromptHost) == 256 && sizeof(PromptCode) == 12, "prompt buffer sizes");
        List<int> frozenLayout = [];
        Layout<Bytes>(frozenLayout, 16, (nameof(Bytes.Data), 0), (nameof(Bytes.Size), 8), (nameof(Bytes.Reserved), 12));
        Layout<Key>(frozenLayout, 24, (nameof(Key.Profile), 0), (nameof(Key.Reserved), 4), (nameof(Key.Pem), 8));
        Layout<Start>(frozenLayout, 40, (nameof(Start.StructSize), 0), (nameof(Start.TimeoutMs), 4),
            (nameof(Start.Account), 8), (nameof(Start.Keys), 24), (nameof(Start.KeyCount), 32),
            (nameof(Start.AllowedProfiles), 36));
        Layout<Result>(frozenLayout, 24, (nameof(Result.StructSize), 0), (nameof(Result.State), 4),
            (nameof(Result.KeyIndex), 8), (nameof(Result.Profile), 12), (nameof(Result.Flags), 16),
            (nameof(Result.Reserved), 20));
        Layout<Prompt>(frozenLayout, 296, (nameof(Prompt.StructSize), 0), (nameof(Prompt.RemainingMs), 4),
            (nameof(Prompt.Id), 8), (nameof(Prompt.HostSize), 16), (nameof(Prompt.CodeSize), 20),
            (nameof(Prompt.Host), 24), (nameof(Prompt.Code), 280), (nameof(Prompt.Reserved), 292));

        nint library = NativeLibrary.Load(FixturePath("pyloros"));
        try
        {
            var read = Marshal.GetDelegateForFunctionPointer<ReadNativeLayout>(
                NativeLibrary.GetExport(library, "pyloros_test_layout"));
            nint layout = read(out int count);
            Assert.Equal(frozenLayout.Count, count);
            var actual = new int[count];
            Marshal.Copy(layout, actual, 0, count);
            Assert.Equal(frozenLayout, actual);
        }
        finally
        {
            NativeLibrary.Free(library);
        }
    }

    private static void Layout<T>(List<int> frozenLayout, int size, params (string Field, int Offset)[] offsets)
        where T : unmanaged
    {
        Check(sizeof(T) == size, $"{typeof(T).Name} size");
        frozenLayout.Add(size);
        foreach (var (field, offset) in offsets)
        {
            Check(Marshal.OffsetOf<T>(field).ToInt64() == offset, $"{typeof(T).Name}.{field} offset");
            frozenLayout.Add(offset);
        }
    }

    private static void Check(bool success, string description)
    {
        if (!success)
            throw new InvalidOperationException(description);
    }
}
