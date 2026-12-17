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
    /// <param name="display">Complete after showing the prompt. Honor the supplied cancellation token.</param>
    /// <param name="cancellationToken">Requests native cancellation and cancels the returned task.</param>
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

        using var attempt = StartAttempt(request);
        using var deadline = new CancellationTokenSource(hardLimit);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        CancellationToken token = lifetime.Token;
        bool shown = false;

        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                CheckCall(attempt.Poll(out Result result), "attempt_poll");
                AuthenticationStatus state = (AuthenticationStatus)result.State;
                if (result.Reserved != 0 || (state != AuthenticationStatus.Verified &&
                    (result.KeyIndex != uint.MaxValue || result.Profile != 0 || result.Flags != 0)))
                    return CancelAndReport(attempt, AuthenticationStatus.ContractError);

                if (result.State is not Pending and not PromptReady)
                    return ToTerminalResult(attempt, request, result, state);

                if (result.State == PromptReady && !shown)
                {
                    var prompt = new Prompt { StructSize = (uint)Unsafe.SizeOf<Prompt>() };
                    int promptStatus = Native.AttemptGetPrompt(attempt, ref prompt);
                    if (promptStatus is not NoPrompt and not Resolved)
                    {
                        ApprovalPrompt? displayPrompt = promptStatus == 0 ? DecodePrompt(prompt) : null;
                        if (displayPrompt is null)
                            return CancelAndReport(attempt, AuthenticationStatus.ProtocolError);

                        try
                        {
                            await display(displayPrompt, token).AsTask().WaitAsync(token).ConfigureAwait(false);
                        }
                        catch (Exception)
                        {
                            token.ThrowIfCancellationRequested();
                            return CancelAndReport(attempt, AuthenticationStatus.DisplayFailed);
                        }

                        token.ThrowIfCancellationRequested();
                        shown = true;
                        if (attempt.AcknowledgeDisplayedPrompt(prompt.Id) is not 0 and not Resolved)
                            return CancelAndReport(attempt, AuthenticationStatus.ContractError);
                        continue;
                    }
                }

                await Task.Delay(20, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            var failure = CancelAndReport(attempt, AuthenticationStatus.ContractError);
            cancellationToken.ThrowIfCancellationRequested();
            return failure;
        }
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
        if (prompt.Reserved != 0 || prompt.Id == 0 || prompt.HostSize is < 1 or > 253 ||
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
