using System.Security.Cryptography;
using Pyloros;

bool demo = args is ["--demo", _, _] or ["--demo", _, _, "--demo-scenario", ("verified" or "timeout" or "cancel")];
bool fixture = args is ["--fixture", _, _];
bool configured = args.Length == 4 && args[0] is not ("--demo" or "--fixture");
if (!demo && !fixture && !configured)
{
    Console.Error.WriteLine("""
        Usage:
          RemoteAuthDemo <library> <sha256> <remote.conf> <account-public-key.pem>
          RemoteAuthDemo --demo <library> <sha256> [--demo-scenario verified|timeout|cancel]
          RemoteAuthDemo --fixture <fixture-library> <sha256>
        """);
    return 1;
}

string statusPrefix = demo || fixture ? "[Simulation] " : "";
string scenario = args.Length == 5 ? args[4] : "verified";
try
{
    int libraryIndex = demo || fixture ? 1 : 0;
    byte[] digest = Convert.FromHexString(args[libraryIndex + 1]);
    PylorosNativeLibrary.Load(Path.GetFullPath(args[libraryIndex]), digest);
}
catch (Exception error) when (IsApplicationError(error))
{
    Console.Error.WriteLine($"{statusPrefix}Native library verification failed ({error.GetType().Name}).");
    return 10;
}

using var cancellation = new CancellationTokenSource();
ConsoleCancelEventHandler onCancel = (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellation.Cancel();
};
Console.CancelKeyPress += onCancel;

try
{
    if (fixture)
    {
        Console.WriteLine("Simulation using the native test fixture.");
        return await Authenticate("fixture", "abi", "mock"u8.ToArray(), statusPrefix, cancellation,
            TimeSpan.FromSeconds(12));
    }

    if (demo)
    {
        Console.WriteLine("Simulation using an ephemeral loopback reader.");
        await using var simulation = await LoopbackReader.StartAsync(scenario != "verified", cancellation.Token);
        int outcome = await Authenticate(simulation.ConfigPath, "demo", simulation.AccountKey, statusPrefix, cancellation,
            cancelAfterDisplay: scenario == "cancel");
        if (outcome == 0)
            await simulation.CheckExitAsync(cancellation.Token);
        return outcome;
    }

    byte[] publicKey = await File.ReadAllBytesAsync(args[3], cancellation.Token);
    return await Authenticate(args[2], "demo-local", publicKey, statusPrefix, cancellation);
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
{
    Console.WriteLine(statusPrefix + "Authentication cancelled.");
    return 3;
}
catch (Exception error) when (IsApplicationError(error))
{
    Console.Error.WriteLine(error is PylorosException native
        ? $"Pyloros call failed ({native.ErrorCode})."
        : $"Could not run the authentication example ({error.GetType().Name}).");
    return 1;
}
finally
{
    Console.CancelKeyPress -= onCancel;
}

static bool IsApplicationError(Exception error) => error is IOException or InvalidDataException or ArgumentException
    or FormatException or UnauthorizedAccessException or PylorosException or BadImageFormatException
    or DllNotFoundException or EntryPointNotFoundException or CryptographicException or InvalidOperationException
    or System.ComponentModel.Win32Exception or TimeoutException;

static async Task<int> Authenticate(string config, string account, byte[] pem, string statusPrefix,
    CancellationTokenSource cancellation, TimeSpan timeout = default, bool cancelAfterDisplay = false)
{
    using var client = PylorosClient.FromConfig(Path.GetFullPath(config));
    var request = new AuthenticationRequest(account, [new AccountKey(Profile.PivP256, pem)], timeout);
    var result = await client.AuthenticateAsync(request, (prompt, token) =>
    {
        token.ThrowIfCancellationRequested();
        Console.WriteLine($"Compare {prompt.ComparisonCode} on {prompt.Host} ({prompt.Remaining.TotalSeconds:0}s left).");
        Console.Out.Flush();
        if (cancelAfterDisplay)
            cancellation.Cancel();
        return ValueTask.CompletedTask;
    }, cancellation.Token);
    switch (result.Status)
    {
        case AuthenticationStatus.Verified:
            Console.WriteLine(statusPrefix + "Verified.");
            return 0;
        case AuthenticationStatus.Cancelled:
            Console.WriteLine(statusPrefix + "Authentication cancelled.");
            return 3;
        case AuthenticationStatus.Timeout:
        case AuthenticationStatus.PromptNotShown:
            Console.WriteLine($"{statusPrefix}Authentication timed out ({result.Status}).");
            return 4;
        case AuthenticationStatus.Rejected:
        case AuthenticationStatus.NotVerified:
        case AuthenticationStatus.HostDenied:
        case AuthenticationStatus.ProfileDenied:
        case AuthenticationStatus.EarlyResponse:
            Console.WriteLine($"{statusPrefix}Authentication declined ({result.Status}).");
            return 2;
        default:
            Console.Error.WriteLine($"{statusPrefix}Authentication failed ({result.Status}).");
            return 1;
    }
}
