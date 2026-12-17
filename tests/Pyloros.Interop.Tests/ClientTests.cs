using System.Runtime.InteropServices;
using Xunit;

namespace Pyloros.Interop.Tests;

public sealed partial class InteropTests
{
    private static AccountKey DemoKey() => new(Profile.PivP256, "mock"u8);
    private static PylorosClient OpenManagedClient() => PylorosClient.FromConfig(Path.GetFullPath("fixture"));
    private static AuthenticationRequest Request(string account = "abi", bool allowEarly = false) =>
        new(account, [DemoKey()], TimeSpan.FromSeconds(12), allowResponseBeforeAck: allowEarly);

    [Theory]
    [InlineData("abi", false, AuthenticationStatus.Verified)]
    [InlineData("delayed-prompt", false, AuthenticationStatus.Verified)]
    [InlineData("early", false, AuthenticationStatus.EarlyResponse)]
    [InlineData("early", true, AuthenticationStatus.Verified)]
    [InlineData("unacked", true, AuthenticationStatus.ContractError)]
    [InlineData("bad-host", false, AuthenticationStatus.ProtocolError)]
    [InlineData("bad-code", false, AuthenticationStatus.ProtocolError)]
    [InlineData("bad-length", false, AuthenticationStatus.ProtocolError)]
    [InlineData("failed-prompt", false, AuthenticationStatus.ProtocolError)]
    [InlineData("bad-flags", false, AuthenticationStatus.ContractError)]
    [InlineData("bad-key", false, AuthenticationStatus.ContractError)]
    [InlineData("bad-profile", false, AuthenticationStatus.ContractError)]
    [InlineData("bad-refusal", false, AuthenticationStatus.ContractError)]
    [InlineData("ack-error", false, AuthenticationStatus.ContractError)]
    [InlineData("ack-resolved", false, AuthenticationStatus.Rejected)]
    [InlineData("unknown", false, AuthenticationStatus.ContractError)]
    [InlineData("raw-negative-one", false, AuthenticationStatus.ContractError)]
    [InlineData("raw-negative-two", false, AuthenticationStatus.ContractError)]
    [InlineData("raw-negative-three", false, AuthenticationStatus.ContractError)]
    [InlineData("bad-result-size", false, AuthenticationStatus.ContractError)]
    [InlineData("bad-prompt-size", false, AuthenticationStatus.ProtocolError)]
    [InlineData("zero-remaining", false, AuthenticationStatus.PromptNotShown)]
    [InlineData("timeout", false, AuthenticationStatus.Timeout)]
    public async Task ManagedClientValidatesDisplayAndResult(string account, bool allowEarly,
        AuthenticationStatus expected)
    {
        using var client = OpenManagedClient();
        int displayed = 0;
        var result = await client.AuthenticateAsync(Request(account, allowEarly), (prompt, _) =>
        {
            Assert.Equal(new ApprovalPrompt("reader.invalid", "1234-5678", TimeSpan.FromSeconds(9)), prompt);
            Assert.DoesNotContain(prompt.ComparisonCode, prompt.ToString(), StringComparison.Ordinal);
            Assert.Equal(1, ++displayed);
            Assert.False(client.Drain(TimeSpan.Zero));
            return ValueTask.CompletedTask;
        });

        Assert.Equal(expected, result.Status);
        Assert.Equal(expected == AuthenticationStatus.Verified, result.IsVerified);
        if (result.IsVerified)
        {
            Assert.Equal(1, displayed);
            Assert.Equal(0, result.KeyIndex);
            Assert.Equal(Profile.PivP256, result.Profile);
            Assert.Equal(allowEarly, result.ResponseBeforeAck);
        }
        else
        {
            Assert.Null(result.KeyIndex);
            Assert.Null(result.Profile);
            Assert.False(result.ResponseBeforeAck);
        }
        if (account == "zero-remaining")
            Assert.Equal(0, displayed);
        Assert.True(client.Drain(TimeSpan.Zero));
    }

    [Fact]
    public async Task DisplayFailurePreventsAcknowledgement()
    {
        using var client = OpenManagedClient();
        var error = new InvalidOperationException("Display failed");
        var result = await client.AuthenticateAsync(Request(),
            (_, _) => ValueTask.FromException(error));
        Assert.Equal(AuthenticationStatus.DisplayFailed, result.Status);
        Assert.Same(error, result.DisplayException);
        Assert.True(client.Drain(TimeSpan.Zero));
    }

    [Fact]
    public async Task CancellationWhileDisplayingPreventsAcknowledgement()
    {
        using var client = OpenManagedClient();
        using var cancellation = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.AuthenticateAsync(Request(), (_, _) =>
            {
                cancellation.Cancel();
                return ValueTask.CompletedTask;
            }, cancellation.Token));
        Assert.True(client.Drain(TimeSpan.Zero));
    }

    [Fact]
    public async Task ManagedDeadlineStopsPendingAttempt()
    {
        using var client = OpenManagedClient();
        var result = await client.AuthenticateAsync(Request("hang"), (_, _) => ValueTask.CompletedTask,
            TimeSpan.FromMilliseconds(40));
        Assert.Equal(AuthenticationStatus.ContractError, result.Status);
        Assert.True(client.Drain(TimeSpan.Zero));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SynchronousDisplayDoesNotHoldUpAttempt(bool cancel)
    {
        using var client = OpenManagedClient();
        using var cancellation = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resumed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        TimeSpan limit = TimeSpan.FromSeconds(5);
        var attempt = client.AuthenticateAsync(Request(cancel ? "abi" : "prompt-expires"), (_, token) =>
        {
            using var registration = token.Register(() => stopped.TrySetResult());
            entered.TrySetResult();
            resumed.Task.GetAwaiter().GetResult();
            return ValueTask.CompletedTask;
        }, limit, cancellation.Token);

        try
        {
            await entered.Task.WaitAsync(limit);
            if (cancel)
            {
                cancellation.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => attempt.WaitAsync(limit));
            }
            else
            {
                Assert.Equal(AuthenticationStatus.PromptNotShown, (await attempt.WaitAsync(limit)).Status);
            }
            await stopped.Task.WaitAsync(limit);
            Assert.True(client.Drain(TimeSpan.Zero));
        }
        finally
        {
            resumed.TrySetResult();
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int WaitingAfterAck();

    [Fact]
    public async Task NativeVerificationWinsCancellationRaceAfterAck()
    {
        using var client = OpenManagedClient();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        nint library = NativeLibrary.Load(FixturePath("pyloros"));
        try
        {
            var waiting = Marshal.GetDelegateForFunctionPointer<WaitingAfterAck>(
                NativeLibrary.GetExport(library, "pyloros_test_waiting_after_ack"));
            var attempt = client.AuthenticateAsync(Request("verified-during-cancel"),
                (_, _) => ValueTask.CompletedTask, cancellation.Token);
            while (waiting() == 0 && !attempt.IsCompleted)
                await Task.Delay(10, cancellation.Token);
            cancellation.Cancel();
            Assert.True((await attempt).IsVerified);
            Assert.True(client.Drain(TimeSpan.Zero));
        }
        finally
        {
            NativeLibrary.Free(library);
        }
    }

    [Theory]
    [InlineData("invalid-attempt", -2)]
    [InlineData("failed-poll", -3)]
    [InlineData("bad-account", -1)]
    public async Task NativeErrorsAreSeparateFromAuthenticationDecisions(string account, int code)
    {
        using var client = OpenManagedClient();
        var error = await Assert.ThrowsAsync<PylorosException>(() =>
            client.AuthenticateAsync(Request(account), (_, _) => ValueTask.CompletedTask));
        Assert.Equal(code, error.ErrorCode);
        Assert.True(client.Drain(TimeSpan.Zero));
    }

    [Fact]
    public void ConfigurationPathAndNativeHandleAreChecked()
    {
        Assert.Throws<ArgumentNullException>(() => PylorosClient.FromConfig(null!));
        Assert.Throws<ArgumentException>(() => PylorosClient.FromConfig("relative.conf"));
        Assert.Throws<ArgumentException>(() => PylorosClient.FromConfig(Path.GetFullPath("fixture") + "\0"));
        Assert.Throws<ArgumentException>(() => PylorosClient.FromConfig(Path.GetFullPath("fixture") + new string('x', 4097)));
        Assert.Equal(-1, Assert.Throws<PylorosException>(() =>
            PylorosClient.FromConfig(Path.GetFullPath("missing"))).ErrorCode);
        Assert.Equal(-2, Assert.Throws<PylorosException>(() =>
            PylorosClient.FromConfig(Path.GetFullPath("fixture-no-id"))).ErrorCode);
    }

    [Fact]
    public void AccountKeysAndTimeoutAreValidatedBeforeCallingNative()
    {
        Assert.Throws<ArgumentNullException>(() => new AuthenticationRequest(null!, [DemoKey()]));
        Assert.Throws<ArgumentNullException>(() => new AuthenticationRequest("abi", null!));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("", [DemoKey()]));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("a\0b", [DemoKey()]));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest(new string('é', 129), [DemoKey()]));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("abi", []));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("abi", [null!]));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("abi", [DemoKey(), DemoKey()]));
        Assert.Throws<ArgumentException>(() => new AuthenticationRequest("abi", [DemoKey()],
            allowedProfiles: Profile.VisaFdda));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuthenticationRequest("abi", [DemoKey()],
            allowedProfiles: (Profile)8));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuthenticationRequest("abi", [DemoKey()],
            allowedProfiles: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new AuthenticationRequest("abi", [DemoKey()], TimeSpan.FromMilliseconds(99)));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new AuthenticationRequest("abi", [DemoKey()], TimeSpan.FromSeconds(61)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AccountKey((Profile)3, "mock"u8));
        Assert.Throws<ArgumentException>(() => new AccountKey(Profile.PivP256, []));
        Assert.Throws<ArgumentException>(() => new AccountKey(Profile.PivP256, new byte[16385]));
    }

    [Fact]
    public async Task CopiesTheKeySnapshotAndChecksCallArguments()
    {
        byte[] pem = "mock"u8.ToArray();
        var keys = new[] { new AccountKey(Profile.PivP256, pem) };
        var request = new AuthenticationRequest("abi", keys, TimeSpan.FromSeconds(12));
        pem[0] = 0;
        keys[0] = new AccountKey(Profile.PivP256, "different"u8);
        using var client = OpenManagedClient();
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Drain(TimeSpan.FromTicks(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.Drain(TimeSpan.FromDays(60)));
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            client.AuthenticateAsync(null!, (_, _) => ValueTask.CompletedTask));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.AuthenticateAsync(request, null!));
        var result = await client.AuthenticateAsync(request, (_, _) => ValueTask.CompletedTask);
        Assert.True(result.IsVerified);
    }
}
