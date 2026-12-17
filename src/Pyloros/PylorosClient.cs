using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Pyloros;

/// <summary>Connects a trusted local configuration to the Pyloros remote client.</summary>
public sealed class PylorosClient : IDisposable
{
    private const int Pending = 1;
    private const int PromptReady = 2;
    private const int NoPrompt = -7;
    private const int Resolved = -9;
    private const int DrainTimeout = -11;
    private const uint ResponseBeforeAck = 1;
    private const string ComparisonAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private readonly ClientHandle client;

    private PylorosClient(ClientHandle client) => this.client = client;

    public static PylorosClient FromConfig(string configPath)
    {
        ArgumentNullException.ThrowIfNull(configPath);
        if (configPath.Contains('\0') || !Path.IsPathFullyQualified(configPath) ||
            AuthenticationRequest.Utf8.GetByteCount(configPath) > 4096)
            throw new ArgumentException("Expected an absolute configuration path of at most 4096 UTF-8 bytes.",
                nameof(configPath));

        Native.RequireRegistered();
        int status = Native.ClientOpen(AuthenticationRequest.Utf8.GetBytes(configPath), out nuint id);
        CheckCall(status, "client_open_remote");
        CheckToken(id, "client_open_remote");
        return new PylorosClient(ClientHandle.Adopt(id));
    }

    /// <summary>Runs a remote authentication attempt and acknowledges the displayed prompt.</summary>
    /// <param name="request">Account key snapshot and profile policy.</param>
    /// <param name="display">Runs on the thread pool. Complete after showing the prompt and honor its token.
    /// UI applications must dispatch to their UI thread.</param>
    /// <param name="cancellationToken">Requests native cancellation. The task is cancelled if native
    /// cancellation wins. A terminal result already committed by the library is preserved.</param>
    /// <remarks>The callback may finish after the attempt times out. Late completion cannot acknowledge
    /// the prompt. Timeout and PromptNotShown are native outcomes. A managed deadline that ends an
    /// otherwise unresolved attempt produces ContractError.</remarks>
    public Task<AuthenticationResult> AuthenticateAsync(AuthenticationRequest request,
        Func<ApprovalPrompt, CancellationToken, ValueTask> display, CancellationToken cancellationToken = default) =>
        AuthenticateAsync(request, display, TimeSpan.FromSeconds(75), cancellationToken);

    internal async Task<AuthenticationResult> AuthenticateAsync(AuthenticationRequest request,
        Func<ApprovalPrompt, CancellationToken, ValueTask> display, TimeSpan hardLimit,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(display);
        cancellationToken.ThrowIfCancellationRequested();

        using var deadline = new CancellationTokenSource(hardLimit);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        CancellationToken token = lifetime.Token;
        using var attempt = StartAttempt(request);
        using var registration = token.UnsafeRegister(static (handle, _) =>
            Native.AttemptCancel((AttemptHandle)handle!), attempt);

        AuthenticationResult outcome;
        try
        {
            outcome = await PollAsync(attempt, request, display, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // The token may become visible before its registration runs.
            int status = Native.AttemptCancel(attempt);
            if (status != Resolved)
                CheckCall(status, "attempt_cancel");
            outcome = ReadTerminal(attempt, request, out _) ?? new AuthenticationResult(AuthenticationStatus.ContractError);
        }

        if (outcome.Status == AuthenticationStatus.Cancelled)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested)
                return new AuthenticationResult(AuthenticationStatus.ContractError);
        }
        return outcome;
    }

    private static async Task<AuthenticationResult> PollAsync(AttemptHandle attempt, AuthenticationRequest request,
        Func<ApprovalPrompt, CancellationToken, ValueTask> display, CancellationToken token)
    {
        bool shown = false;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (ReadTerminal(attempt, request, out int state) is { } terminal)
                return terminal;

            if (state == PromptReady && !shown)
            {
                var prompt = new Prompt { StructSize = (uint)Unsafe.SizeOf<Prompt>() };
                long readStarted = Stopwatch.GetTimestamp();
                int promptStatus = Native.AttemptGetPrompt(attempt, ref prompt);
                if (promptStatus is not NoPrompt and not Resolved)
                {
                    ApprovalPrompt? displayPrompt = promptStatus == 0 ? DecodePrompt(prompt) : null;
                    if (displayPrompt is null)
                        return CancelAndReport(attempt, AuthenticationStatus.ProtocolError);

                    try
                    {
                        Exception? displayError = await DisplayAsync(displayPrompt, display, readStarted, token)
                            .ConfigureAwait(false);
                        token.ThrowIfCancellationRequested();
                        if (displayError is not null)
                        {
                            int status = Native.AttemptCancel(attempt);
                            if (status == Resolved && ReadTerminal(attempt, request, out _) is { } resolved)
                                return resolved;
                            CheckCall(status, "attempt_cancel");
                            return new AuthenticationResult(AuthenticationStatus.DisplayFailed, displayException: displayError);
                        }

                        shown = true;
                        if (attempt.AcknowledgeDisplayedPrompt(prompt.Id) is not 0 and not Resolved)
                            return CancelAndReport(attempt, AuthenticationStatus.ContractError);
                        continue;
                    }
                    catch (TimeoutException)
                    {
                        token.ThrowIfCancellationRequested();
                        // Poll owns the transition to PromptNotShown when the reservation expires.
                        await Task.Delay(20, token).ConfigureAwait(false);
                        return ReadTerminal(attempt, request, out _) ??
                            CancelAndReport(attempt, AuthenticationStatus.ContractError);
                    }
                }
            }
            await Task.Delay(20, token).ConfigureAwait(false);
        }
    }

    private static async Task<Exception?> DisplayAsync(ApprovalPrompt prompt,
        Func<ApprovalPrompt, CancellationToken, ValueTask> display, long readStarted, CancellationToken token)
    {
        TimeSpan remaining = prompt.Remaining - Stopwatch.GetElapsedTime(readStarted);
        if (remaining <= TimeSpan.Zero)
            throw new TimeoutException();

        var displayCancellation = new CancellationTokenSource();
        Task<Exception?> presentation = Task.Run(async () =>
        {
            try
            {
                token.ThrowIfCancellationRequested();
                displayCancellation.Token.ThrowIfCancellationRequested();
                if (Stopwatch.GetElapsedTime(readStarted) >= prompt.Remaining)
                    return null;
                await display(prompt, displayCancellation.Token).ConfigureAwait(false);
                return null;
            }
            catch (Exception error)
            {
                return error;
            }
        }, CancellationToken.None);

        try
        {
            Exception? error = await presentation.WaitAsync(remaining, token).ConfigureAwait(false);
            if (Stopwatch.GetElapsedTime(readStarted) >= prompt.Remaining)
                throw new TimeoutException();
            displayCancellation.Dispose();
            return error;
        }
        catch
        {
            // The application can block its own callback or token handlers.
            _ = CancelDisplayAsync(displayCancellation, presentation);
            throw;
        }
    }

    private static async Task CancelDisplayAsync(CancellationTokenSource source, Task presentation)
    {
        using (source)
        {
            try { await source.CancelAsync().ConfigureAwait(false); }
            catch (AggregateException) { /* Application cancellation handlers cannot change the attempt. */ }
            await presentation.ConfigureAwait(false);
        }
    }

    private static AuthenticationResult? ReadTerminal(AttemptHandle attempt, AuthenticationRequest request, out int state)
    {
        CheckCall(attempt.Poll(out Result result), "attempt_poll");
        state = result.State;
        var status = (AuthenticationStatus)state;
        if (result.Reserved != 0 || (status != AuthenticationStatus.Verified &&
            (result.KeyIndex != uint.MaxValue || result.Profile != 0 || result.Flags != 0)))
            return CancelAndReport(attempt, AuthenticationStatus.ContractError);

        return state is Pending or PromptReady ? null : ToTerminalResult(attempt, request, result, status);
    }

    /// <summary>Stops new attempts and waits for existing attempts up to the supplied timeout.</summary>
    public bool Drain(TimeSpan timeout)
    {
        if (timeout < TimeSpan.Zero || timeout.TotalMilliseconds > uint.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(timeout));
        int status = Native.ClientClose(client, (uint)timeout.TotalMilliseconds);
        if (status == DrainTimeout)
            return false;
        CheckCall(status, "client_close");
        return true;
    }

    public void Dispose() => client.Dispose();

    private AttemptHandle StartAttempt(AuthenticationRequest request)
    {
        var keys = new Key[request.Keys.Length];
        var pins = new GCHandle[keys.Length + 2];
        try
        {
            pins[0] = GCHandle.Alloc(request.Account, GCHandleType.Pinned);
            for (int i = 0; i < keys.Length; i++)
            {
                AccountKey key = request.Keys[i];
                pins[i + 1] = GCHandle.Alloc(key.Pem, GCHandleType.Pinned);
                keys[i] = new Key
                {
                    Profile = (uint)key.Profile,
                    Pem = new Bytes { Data = pins[i + 1].AddrOfPinnedObject(), Size = (uint)key.Pem.Length },
                };
            }
            pins[^1] = GCHandle.Alloc(keys, GCHandleType.Pinned);
            var input = new Start
            {
                StructSize = (uint)Unsafe.SizeOf<Start>(),
                TimeoutMs = request.TimeoutMs,
                Account = new Bytes { Data = pins[0].AddrOfPinnedObject(), Size = (uint)request.Account.Length },
                Keys = pins[^1].AddrOfPinnedObject(),
                KeyCount = (uint)keys.Length,
                AllowedProfiles = (uint)request.AllowedProfiles,
            };
            int status = Native.AttemptStart(client, in input, out nuint id);
            CheckCall(status, "attempt_start");
            CheckToken(id, "attempt_start");
            return AttemptHandle.Adopt(id, request.AllowResponseBeforeAck);
        }
        finally
        {
            // The ABI copies account and key bytes before AttemptStart returns.
            foreach (GCHandle pin in pins)
                if (pin.IsAllocated)
                    pin.Free();
        }
    }

    private static AuthenticationResult ToTerminalResult(AttemptHandle attempt, AuthenticationRequest request,
        Result result, AuthenticationStatus state)
    {
        if (state == AuthenticationStatus.Verified)
        {
            var profile = (Profile)result.Profile;
            if (result.KeyIndex >= request.Keys.Length ||
                request.Keys[result.KeyIndex].Profile != profile ||
                (request.AllowedProfiles & profile) == 0)
                return CancelAndReport(attempt, AuthenticationStatus.ContractError);
            return new AuthenticationResult(state, (int)result.KeyIndex, profile,
                (result.Flags & ResponseBeforeAck) != 0);
        }
        return Enum.IsDefined(state)
            ? new AuthenticationResult(state)
            : CancelAndReport(attempt, AuthenticationStatus.ContractError);
    }

    private static ApprovalPrompt? DecodePrompt(Prompt prompt)
    {
        if (prompt.StructSize != (uint)Unsafe.SizeOf<Prompt>() || prompt.Reserved != 0 ||
            prompt.Id == 0 || prompt.HostSize is < 1 or > 253 ||
            prompt.CodeSize != 9)
            return null;

        ReadOnlySpan<byte> host = ((ReadOnlySpan<byte>)prompt.Host)[..(int)prompt.HostSize];
        ReadOnlySpan<byte> code = ((ReadOnlySpan<byte>)prompt.Code)[..9];
        foreach (byte value in host)
            if (!char.IsAsciiLetterOrDigit((char)value) && value != '.' && value != '-')
                return null;
        for (int i = 0; i < code.Length; i++)
            if (i == 4 ? code[i] != '-' : !ComparisonAlphabet.Contains((char)code[i]))
                return null;

        return new ApprovalPrompt(Encoding.ASCII.GetString(host), Encoding.ASCII.GetString(code),
            TimeSpan.FromMilliseconds(prompt.RemainingMs));
    }

    private static AuthenticationResult CancelAndReport(AttemptHandle attempt, AuthenticationStatus status)
    {
        Native.AttemptCancel(attempt);
        return new AuthenticationResult(status);
    }

    private static void CheckCall(int status, string operation)
    {
        if (status != 0)
            throw new PylorosException(operation, status);
    }

    private static void CheckToken(nuint id, string operation)
    {
        if ((nint)id <= 0)
            throw new PylorosException(operation, -2);
    }
}
