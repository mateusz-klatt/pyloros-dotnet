using System.Runtime.InteropServices;
using System.Text;
using Xunit;

namespace Pyloros.Interop.Tests;

public sealed unsafe class InteropTests
{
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
        Native.Register(FixturePath("pyloros"));
        Check(Native.AbiVersion() == Native.RequiredAbi, "ABI version");
        using (var client = OpenClient())
        {
            using (var attempt = StartAttempt(client))
            {
                Poll(attempt, 2, uint.MaxValue, 0);
                var prompt = new Prompt { StructSize = (uint)sizeof(Prompt) };
                Check(Native.AttemptGetPrompt(attempt, ref prompt) == 0, "get_prompt");
                Check(prompt.Id == 0x300000009UL && prompt.RemainingMs == 9000, "prompt metadata");
                Check(prompt.HostSize == 14 && prompt.CodeSize == 9, "prompt lengths");
                Check(Encoding.ASCII.GetString(new ReadOnlySpan<byte>(prompt.Host, 14)) == "reader.invalid", "prompt host");
                Check(Encoding.ASCII.GetString(new ReadOnlySpan<byte>(prompt.Code, 9)) == "1234-5678", "prompt code");
                Check(Native.AttemptAckPrompt(attempt, prompt.Id) == 0, "ack_prompt");
                Poll(attempt, 100, 0, 1);
            }

            using (var attempt = StartAttempt(client))
            {
                Check(Native.AttemptCancel(attempt) == 0, "cancel");
                Poll(attempt, 106, uint.MaxValue, 0);
            }

            Check(Native.ClientClose(client, 0) == 0, "client_close");
        }

        using var reopened = OpenClient();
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
        fixed (byte* path = "fixture"u8)
        {
            Check(Native.ClientOpen(path, 7, out nuint id) == 0, "client_open_remote");
            Check((ulong)id == 0x100000005UL, "64-bit client handle");
            return ClientHandle.Adopt(id);
        }
    }

    private static AttemptHandle StartAttempt(ClientHandle client)
    {
        fixed (byte* account = "abi"u8)
        fixed (byte* pem = "mock"u8)
        {
            var key = new Key { Profile = 1, Pem = new Bytes { Data = pem, Size = 4 } };
            var start = new Start
            {
                StructSize = (uint)sizeof(Start), TimeoutMs = 12000,
                Account = new Bytes { Data = account, Size = 3 },
                Keys = &key, KeyCount = 1, AllowedProfiles = 1,
            };
            Check(Native.AttemptStart(client, in start, out nuint id) == 0, "attempt_start");
            Check((ulong)id == 0x200000007UL, "64-bit attempt handle");
            return AttemptHandle.Adopt(id);
        }
    }

    private static void Poll(AttemptHandle attempt, int state, uint keyIndex, uint profile)
    {
        var result = new Result { StructSize = (uint)sizeof(Result) };
        Check(Native.AttemptPoll(attempt, ref result) == 0, "attempt_poll");
        Check(result.State == state && result.KeyIndex == keyIndex && result.Profile == profile &&
              result.Flags == 0 && result.Reserved == 0, "result layout and state");
    }

    private static void CheckLayout()
    {
        Layout<Bytes>(16, (nameof(Bytes.Data), 0), (nameof(Bytes.Size), 8), (nameof(Bytes.Reserved), 12));
        Layout<Key>(24, (nameof(Key.Profile), 0), (nameof(Key.Reserved), 4), (nameof(Key.Pem), 8));
        Layout<Start>(40, (nameof(Start.StructSize), 0), (nameof(Start.TimeoutMs), 4),
            (nameof(Start.Account), 8), (nameof(Start.Keys), 24), (nameof(Start.KeyCount), 32),
            (nameof(Start.AllowedProfiles), 36));
        Layout<Result>(24, (nameof(Result.StructSize), 0), (nameof(Result.State), 4),
            (nameof(Result.KeyIndex), 8), (nameof(Result.Profile), 12), (nameof(Result.Flags), 16),
            (nameof(Result.Reserved), 20));
        Layout<Prompt>(296, (nameof(Prompt.StructSize), 0), (nameof(Prompt.RemainingMs), 4),
            (nameof(Prompt.Id), 8), (nameof(Prompt.HostSize), 16), (nameof(Prompt.CodeSize), 20),
            (nameof(Prompt.Host), 24), (nameof(Prompt.Code), 280), (nameof(Prompt.Reserved), 292));
    }

    private static void Layout<T>(int size, params (string Field, int Offset)[] offsets) where T : unmanaged
    {
        Check(sizeof(T) == size, $"{typeof(T).Name} size");
        foreach (var (field, offset) in offsets)
            Check(Marshal.OffsetOf<T>(field).ToInt64() == offset, $"{typeof(T).Name}.{field} offset");
    }

    private static void Check(bool success, string description)
    {
        if (!success)
            throw new InvalidOperationException(description);
    }
}
