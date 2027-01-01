using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Pyloros;

// Native AOT smoke: runs the interop layer against the C fixture in a published AOT binary.
// Usage: Pyloros.AotSmoke <path to the fixture pyloros library>. Exit code 0 means every check passed.
internal static class Program
{
    private const int Verified = 100;
    private static int failures;

    private static int Main(string[] args)
    {
        if (args.Length != 1)
        {
            Console.Error.WriteLine("usage: Pyloros.AotSmoke <fixture library path>");
            return 2;
        }

        Check(!RuntimeFeature.IsDynamicCodeSupported, "running as Native AOT");
        // A build directory on Windows usually allows others to write, so the loader would refuse it.
        if (OperatingSystem.IsWindows())
            Native.Register(args[0]);
        else
            LoadAfterRefusal(args[0]);
        Check(Native.AbiVersion() == Native.RequiredAbi, "abi_version through the resolver");

        Check(Flow("abi", allowEarly: false, acknowledge: true) == Verified,
            "ordinary attempt: Verified after our own ACK");
        Check(Flow("early", allowEarly: false, acknowledge: true) == AttemptHandle.EarlyResponse,
            "response before ACK: refused by default");
        Check(Flow("early", allowEarly: true, acknowledge: true) == Verified,
            "response before ACK: Verified after explicit opt-in");
        Check(Flow("unacked", allowEarly: true, acknowledge: false) == AttemptHandle.ContractError,
            "Verified without our own ACK: refused even with opt-in");

        Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILED");
        return failures == 0 ? 0 : 1;
    }

    // The public loader calls libc to find out who can change the library.
    [UnsupportedOSPlatform("windows")]
    private static void LoadAfterRefusal(string library)
    {
        byte[] digest = SHA256.HashData(File.ReadAllBytes(library));
        UnixFileMode mode = File.GetUnixFileMode(library);
        bool refused = false;
        File.SetUnixFileMode(library, mode | UnixFileMode.OtherWrite);
        try
        {
            PylorosNativeLibrary.Load(library, digest);
        }
        catch (UnauthorizedAccessException)
        {
            refused = true;
        }
        finally
        {
            File.SetUnixFileMode(library, mode);
        }
        Check(refused, "library that everybody can change: refused");
        PylorosNativeLibrary.Load(library, digest);
    }

    // Each flow opens a client, runs one attempt and releases both. The fixture refuses
    // client_close while an attempt is live and client_open_remote while a client is live,
    // so the next flow succeeding shows that both handles were released.
    private static int Flow(string account, bool allowEarly, bool acknowledge)
    {
        Check(Native.ClientOpen("fixture"u8, out nuint clientId) == 0, "client_open_remote");
        using var client = ClientHandle.Adopt(clientId);
        int state;
        using (var attempt = StartAttempt(client, Encoding.ASCII.GetBytes(account), allowEarly))
        {
            if (acknowledge)
            {
                var prompt = new Prompt { StructSize = (uint)Unsafe.SizeOf<Prompt>() };
                Check(Native.AttemptGetPrompt(attempt, ref prompt) == 0, "attempt_get_prompt");
                Check(attempt.AcknowledgeDisplayedPrompt(prompt.Id) == 0, "attempt_ack_prompt");
            }

            Check(attempt.Poll(out Result result) == 0, "attempt_poll");
            state = result.State;
        }

        Check(Native.ClientClose(client, 0) == 0, "client_close after the attempt was released");
        return state;
    }

    private static unsafe AttemptHandle StartAttempt(ClientHandle client, byte[] account, bool allowEarly)
    {
        fixed (byte* accountData = account)
        fixed (byte* pem = "mock"u8)
        {
            var key = new Key { Profile = 1, Pem = new Bytes { Data = (nint)pem, Size = 4 } };
            var start = new Start
            {
                StructSize = (uint)Unsafe.SizeOf<Start>(),
                TimeoutMs = 12000,
                Account = new Bytes { Data = (nint)accountData, Size = (uint)account.Length },
                Keys = (nint)(&key),
                KeyCount = 1,
                AllowedProfiles = 1,
            };
            Check(Native.AttemptStart(client, in start, out nuint attemptId) == 0, "attempt_start");
            return allowEarly ? AttemptHandle.Adopt(attemptId, true) : AttemptHandle.Adopt(attemptId);
        }
    }

    private static void Check(bool condition, string label)
    {
        Console.WriteLine((condition ? "PASS " : "FAIL ") + label);
        if (!condition)
            failures++;
    }
}
