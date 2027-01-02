using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Pyloros.Tray.Core;

public sealed record ProxyLaunchOptions(
    string ExecutablePath,
    string ConfigPath,
    IReadOnlyList<string>? ExtraArguments = null,
    bool EnableHelloChannel = false);

public sealed class LaunchedProxyProcess : IDisposable
{
    public LaunchedProxyProcess(
        Process process,
        Stream standardOutput,
        StreamWriter standardInput,
        Stream standardError,
        HelloPipeChannel? helloChannel = null,
        Func<int?>? tryGetExitCode = null,
        Action? disposeExtra = null)
    {
        Process = process ?? throw new ArgumentNullException(nameof(process));
        StandardOutput = standardOutput ?? throw new ArgumentNullException(nameof(standardOutput));
        StandardInput = standardInput ?? throw new ArgumentNullException(nameof(standardInput));
        StandardError = standardError ?? throw new ArgumentNullException(nameof(standardError));
        HelloChannel = helloChannel;
        _tryGetExitCode = tryGetExitCode;
        _disposeExtra = disposeExtra;
    }

    private readonly Func<int?>? _tryGetExitCode;
    private readonly Action? _disposeExtra;

    public Process Process { get; }
    public Stream StandardOutput { get; }
    public StreamWriter StandardInput { get; }
    public Stream StandardError { get; }
    public HelloPipeChannel? HelloChannel { get; }

    public int? TryGetExitCode()
    {
        if (_tryGetExitCode is not null)
            return _tryGetExitCode();
        return Process.HasExited ? Process.ExitCode : null;
    }

    public void Dispose()
    {
        HelloChannel?.Dispose();
        DisposeQuietly(StandardInput);
        DisposeQuietly(StandardOutput);
        DisposeQuietly(StandardError);
        _disposeExtra?.Invoke();
        Process.Dispose();
    }

    private static void DisposeQuietly(IDisposable resource)
    {
        try
        {
            resource.Dispose();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // Stream may already be closed during process shutdown.
        }
    }
}

public interface IProxyProcessLauncher
{
    LaunchedProxyProcess Start(ProxyLaunchOptions options);
}

public sealed class DefaultProxyProcessLauncher : IProxyProcessLauncher
{
    private static readonly Encoding Utf8NoBom =
        new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public LaunchedProxyProcess Start(ProxyLaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.EnableHelloChannel)
            throw new NotSupportedException("The default launcher does not create an authenticated Hello pipe.");

        var startInfo = new ProcessStartInfo(options.ExecutablePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = Utf8NoBom,
            StandardOutputEncoding = Utf8NoBom,
            StandardErrorEncoding = Utf8NoBom,
        };
        if (options.ExtraArguments is { Count: > 0 })
        {
            foreach (string arg in options.ExtraArguments)
                startInfo.ArgumentList.Add(arg);
        }
        else
        {
            startInfo.ArgumentList.Add("serve-proxy");
            startInfo.ArgumentList.Add("--config");
            startInfo.ArgumentList.Add(options.ConfigPath);
            startInfo.ArgumentList.Add("--approval-mode");
            startInfo.ArgumentList.Add("jsonl");
            startInfo.ArgumentList.Add("--jsonl-events");
            startInfo.ArgumentList.Add("3");
        }

        Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Could not start the Pyloros proxy process.");
        return new LaunchedProxyProcess(
            process,
            process.StandardOutput.BaseStream,
            process.StandardInput,
            process.StandardError.BaseStream);
    }
}

public sealed class ProxySupervisor : IDisposable
{
    private static readonly Encoding Utf8NoBom =
        new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly object _gate = new();
    private readonly TrayStateMachine _stateMachine;
    private readonly IProxyProcessLauncher _launcher;
    private readonly IWindowsHelloProvider? _helloProvider;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<nint> _ownerWindowProvider;
    private readonly string _expectedRpId;
    private readonly string _expectedOrigin;

    private LaunchedProxyProcess? _launched;
    private HelloSessionCoordinator? _helloCoordinator;
    private CancellationTokenSource? _readerCts;
    private Task? _stdoutTask;
    private Task? _helloTask;
    private bool _disposed;
    private bool _stopping;

    public ProxySupervisor(
        TrayStateMachine stateMachine,
        IProxyProcessLauncher? launcher = null,
        IWindowsHelloProvider? helloProvider = null,
        Func<DateTimeOffset>? clock = null,
        Func<nint>? ownerWindowProvider = null,
        string expectedRpId = HelloPipeProtocol.DefaultRpId,
        string expectedOrigin = HelloPipeProtocol.DefaultOrigin)
    {
        _stateMachine = stateMachine ?? throw new ArgumentNullException(nameof(stateMachine));
        _launcher = launcher ?? new DefaultProxyProcessLauncher();
        _helloProvider = helloProvider;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _ownerWindowProvider = ownerWindowProvider ?? (() => 0);
        _expectedRpId = expectedRpId ?? throw new ArgumentNullException(nameof(expectedRpId));
        _expectedOrigin = expectedOrigin ?? throw new ArgumentNullException(nameof(expectedOrigin));
    }

    public event Action<StateTransition>? StateChanged;

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _launched is { Process.HasExited: false };
            }
        }
    }

    public void Start(ProxyLaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.ExecutablePath))
            throw new ArgumentException("Proxy executable path is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.ConfigPath))
            throw new ArgumentException("Proxy config path is required.", nameof(options));

        StateTransition starting;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_stopping || _launched is not null)
                throw new InvalidOperationException("Proxy process is already running or stopping.");

            LaunchedProxyProcess launched = _launcher.Start(options);
            starting = _stateMachine.MarkStarting();
            _launched = launched;
            _readerCts = new CancellationTokenSource();
            CancellationToken token = _readerCts.Token;

            if (launched.HelloChannel is not null && _helloProvider is not null)
            {
                var coordinator = new HelloSessionCoordinator(
                    launched.HelloChannel,
                    _helloProvider,
                    _clock,
                    _expectedRpId,
                    _expectedOrigin,
                    onTestingEnrollment: OnHelloTestingEnrollment,
                    onProtocolError: _ => OnHelloChannelFatal(launched),
                    ownerWindowProvider: _ownerWindowProvider);
                _helloCoordinator = coordinator;
                _helloTask = Task.Run(() => coordinator.RunReadLoopAsync(token), token);
            }

            _stdoutTask = Task.Run(() => ReadLoopAsync(launched, token), token);
            _ = DrainStderrAsync(launched.StandardError, token);
        }

        StateChanged?.Invoke(starting);
    }

    public void OnSessionLocked()
    {
        HelloSessionCoordinator? hello;
        StateTransition transition;
        lock (_gate)
        {
            hello = _helloCoordinator;
            transition = _stateMachine.OnSessionLocked();
            SendOutgoingLocked(transition);
        }
        hello?.CancelActive(0, HelloCancellationCause.SessionLocked);
        StateChanged?.Invoke(transition);
    }

    public void OnSessionUnlocked() => ApplyTransition(() => _stateMachine.OnSessionUnlocked());

    public StateTransition GetState()
    {
        lock (_gate)
            return _stateMachine.GetState();
    }

    public IReadOnlyList<ActivityEntry> GetRecentActivity()
    {
        lock (_gate)
            return _stateMachine.GetRecentActivity();
    }

    public void RejectRequest(ActiveApproval request)
    {
        HelloSessionCoordinator? hello = null;
        StateTransition transition;
        lock (_gate)
        {
            if (ReferenceEquals(_stateMachine.ActiveApproval, request)
                || (_stateMachine.ActiveApproval is { } current && current.RequestId == request.RequestId))
            {
                hello = _helloCoordinator;
                transition = _stateMachine.RejectRequest(request.RequestId);
            }
            else
            {
                transition = _stateMachine.GetState();
            }
            SendOutgoingLocked(transition);
        }
        hello?.CancelActive(request.RequestId, HelloCancellationCause.UserRejected);
        StateChanged?.Invoke(transition);
    }

    public void RejectHiddenRequest(ActiveApproval request)
    {
        HelloSessionCoordinator? hello = null;
        StateTransition transition;
        lock (_gate)
        {
            if (ReferenceEquals(_stateMachine.ActiveApproval, request)
                || (_stateMachine.ActiveApproval is { } current && current.RequestId == request.RequestId))
            {
                hello = _helloCoordinator;
                transition = _stateMachine.RejectHiddenRequest(request.RequestId);
            }
            else
            {
                transition = _stateMachine.GetState();
            }
            SendOutgoingLocked(transition);
        }
        hello?.CancelActive(request.RequestId, HelloCancellationCause.SessionLocked);
        StateChanged?.Invoke(transition);
    }

    public void RejectNonLocalHelloRequest(ActiveApproval request)
    {
        HelloSessionCoordinator? hello = null;
        StateTransition transition;
        lock (_gate)
        {
            if (ReferenceEquals(_stateMachine.ActiveApproval, request)
                || (_stateMachine.ActiveApproval is { } current && current.RequestId == request.RequestId))
            {
                hello = _helloCoordinator;
                transition = _stateMachine.RejectNonLocalHelloRequest(request.RequestId);
            }
            else
            {
                transition = _stateMachine.GetState();
            }
            SendOutgoingLocked(transition);
        }
        hello?.CancelActive(request.RequestId, HelloCancellationCause.SessionLocked);
        StateChanged?.Invoke(transition);
    }

    public void RejectUncheckedOperation(ActiveApproval request)
    {
        HelloSessionCoordinator? hello = null;
        StateTransition transition;
        lock (_gate)
        {
            if (ReferenceEquals(_stateMachine.ActiveApproval, request)
                || (_stateMachine.ActiveApproval is { } current && current.RequestId == request.RequestId))
            {
                hello = _helloCoordinator;
                transition = _stateMachine.RejectUncheckedOperation(request.RequestId);
            }
            else
            {
                transition = _stateMachine.GetState();
            }
            SendOutgoingLocked(transition);
        }
        hello?.CancelActive(request.RequestId, HelloCancellationCause.UserRejected);
        StateChanged?.Invoke(transition);
    }

    public void AcknowledgeDisplayed(ActiveApproval request, string? displayedOperationDigest = null)
    {
        StateTransition? rejectedTransition = null;
        lock (_gate)
        {
            if (_launched is { } launched
                && _stateMachine.ActiveApproval is { } active
                && active.RequestId == request.RequestId
                && _stateMachine.AcknowledgeDisplayed(
                    request.RequestId, displayedOperationDigest, out rejectedTransition) is { } command
                && !TrySendCommand(launched, command))
            {
                TerminateProxy(launched);
            }
        }
        if (rejectedTransition is not null)
            StateChanged?.Invoke(rejectedTransition);
    }

    public bool ApproveHello(ActiveApproval request, string displayedOperationDigest)
    {
        ArgumentNullException.ThrowIfNull(request);
        StateTransition transition;
        HelloSessionCoordinator? hello;
        byte[]? digestBytes;
        ActiveApproval? approvedSnapshot = null;
        byte[]? orphanToDelete = null;
        CancellationToken token;

        lock (_gate)
        {
            hello = _helloCoordinator;
            token = _readerCts?.Token ?? CancellationToken.None;
            if (hello is null)
            {
                transition = _stateMachine.RejectRequest(request.RequestId);
                SendOutgoingLocked(transition);
                digestBytes = null;
            }
            else
            {
                transition = _stateMachine.ApproveHello(request.RequestId, displayedOperationDigest, out digestBytes);
                SendOutgoingLocked(transition);
                approvedSnapshot = transition.ActiveApproval;
                if (digestBytes is not null && approvedSnapshot is not null)
                    orphanToDelete = hello.PrepareApprove(approvedSnapshot);
            }
        }

        hello?.CleanupCredentialOutsideLock(orphanToDelete);
        StateChanged?.Invoke(transition);
        if (hello is null || digestBytes is null || approvedSnapshot is null)
            return false;

        _ = Task.Run(async () =>
        {
            bool sent = await hello.SendApproveAsync(approvedSnapshot, digestBytes, token, prepared: true)
                .ConfigureAwait(false);
            if (!sent)
                RejectRequest(approvedSnapshot);
        }, CancellationToken.None);
        return true;
    }

    public async Task StopAsync(TimeSpan? gracefulTimeout = null)
    {
        LaunchedProxyProcess? launched;
        HelloSessionCoordinator? hello;
        CancellationTokenSource? cts;
        Task? stdoutTask;
        Task? helloTask;

        lock (_gate)
        {
            launched = _launched;
            hello = _helloCoordinator;
            cts = _readerCts;
            stdoutTask = _stdoutTask;
            helloTask = _helloTask;
            if (launched is null)
                return;
            _stopping = true;
            _launched = null;
            _helloCoordinator = null;
            _readerCts = null;
            _stdoutTask = null;
            _helloTask = null;
        }

        try
        {
            hello?.CancelActive(0, HelloCancellationCause.Shutdown);
            if (!launched.Process.HasExited)
            {
                TrySendCommand(launched, TrayCommand.Shutdown());
                CloseCommandPipe(launched);
                using var timeoutCts = new CancellationTokenSource(gracefulTimeout ?? TimeSpan.FromSeconds(3));
                try
                {
                    await launched.Process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    TerminateProxy(launched);
                    await launched.Process.WaitForExitAsync().ConfigureAwait(false);
                }
            }
        }
        finally
        {
            if (cts is not null)
            {
                await cts.CancelAsync().ConfigureAwait(false);
                cts.Dispose();
            }
            hello?.Dispose();
            if (stdoutTask is not null)
            {
                try { await stdoutTask.ConfigureAwait(false); }
                catch (OperationCanceledException) { /* Expected during shutdown. */ }
            }
            if (helloTask is not null)
            {
                try { await helloTask.ConfigureAwait(false); }
                catch (OperationCanceledException) { /* Expected during shutdown. */ }
            }
            launched.Dispose();
            StateTransition stopped;
            lock (_gate)
            {
                _stopping = false;
                stopped = _stateMachine.MarkStopped();
            }
            StateChanged?.Invoke(stopped);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
        }
        StopAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
    }

    private void OnHelloTestingEnrollment(ulong requestId)
    {
        StateTransition transition;
        lock (_gate)
            transition = _stateMachine.MarkHelloTestingEnrollment(requestId);
        StateChanged?.Invoke(transition);
    }

    private void OnHelloChannelFatal(LaunchedProxyProcess launched)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(_launched, launched))
                return;
            TerminateProxy(launched);
        }
    }

    private void ApplyTransition(Func<StateTransition> update)
    {
        StateTransition transition;
        lock (_gate)
        {
            transition = update();
            SendOutgoingLocked(transition);
        }
        StateChanged?.Invoke(transition);
    }

    private void SendOutgoingLocked(StateTransition transition)
    {
        if (transition.OutgoingCommand is { } command && _launched is { } launched
            && !TrySendCommand(launched, command))
        {
            TerminateProxy(launched);
        }
    }

    private async Task ReadLoopAsync(LaunchedProxyProcess launched, CancellationToken token)
    {
        const string closedStream = "proxy event stream closed";
        const int usageError = 2;
        string error = closedStream;
        try
        {
            Stream stream = launched.StandardOutput;
            byte[] buffer = new byte[1024];
            byte[] line = new byte[TrayProtocol.MaxLineLength + 1]; // Optional CR before LF.
            int length = 0;
            int count;
            while ((count = await stream.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
            {
                for (int i = 0; i < count; i++)
                {
                    if (buffer[i] == (byte)'\n')
                    {
                        int payloadLength = length > 0 && line[length - 1] == (byte)'\r' ? length - 1 : length;
                        if (payloadLength > TrayProtocol.MaxLineLength
                            || !TrayProtocol.TryParseEvent(Utf8NoBom.GetString(line, 0, payloadLength), out var proxyEvent)
                            || proxyEvent is null)
                        {
                            throw new InvalidDataException("Malformed proxy event.");
                        }

                        HandleProxyEvent(launched, proxyEvent);
                        length = 0;
                    }
                    else
                    {
                        if (length == line.Length)
                            throw new InvalidDataException("Oversized proxy event.");
                        line[length++] = buffer[i];
                    }
                }
            }
            if (await WaitForExitCodeAsync(launched, token).ConfigureAwait(false) == usageError)
                error = "pylorosctl.exe does not support this tray; install both from the same release";
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is InvalidDataException or DecoderFallbackException)
        {
            error = "invalid proxy event stream";
        }
        catch (IOException)
        {
            error = closedStream;
        }

        StateTransition stopped;
        HelloSessionCoordinator? hello;
        lock (_gate)
        {
            if (!ReferenceEquals(_launched, launched))
                return;

            TerminateProxy(launched);
            hello = _helloCoordinator;
            _helloCoordinator = null;
            _readerCts!.Cancel();
            _readerCts.Dispose();
            _readerCts = null;
            _stdoutTask = null;
            _helloTask = null;
            _launched = null;
            stopped = _stateMachine.MarkStopped(error);
        }
        hello?.Dispose();
        launched.Dispose();
        StateChanged?.Invoke(stopped);
    }

    // A proxy that closed its output normally exits at once. Null means that it still runs.
    private static async Task<int?> WaitForExitCodeAsync(LaunchedProxyProcess launched, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        try
        {
            await launched.Process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return launched.TryGetExitCode();
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return null;
        }
    }

    private void HandleProxyEvent(LaunchedProxyProcess launched, ProxyEvent proxyEvent)
    {
        StateTransition transition;
        HelloSessionCoordinator? hello;
        lock (_gate)
        {
            if (!ReferenceEquals(_launched, launched))
                return;
            hello = _helloCoordinator;
            transition = _stateMachine.HandleEvent(proxyEvent);
            if (transition.OutgoingCommand is { } command && !TrySendCommand(launched, command))
                throw new IOException("Proxy command stream closed.");
        }

        if (proxyEvent.Kind is ProxyEventKind.Approved or ProxyEventKind.Rejected or ProxyEventKind.Expired or ProxyEventKind.Failed)
            hello?.OnRequestEnded(proxyEvent.RequestId, approved: proxyEvent.Kind == ProxyEventKind.Approved);
        else if (proxyEvent.Kind == ProxyEventKind.Requested && transition.OutgoingCommand?.Kind == TrayCommandKind.Reject)
            hello?.CancelActive(proxyEvent.RequestId, HelloCancellationCause.UserRejected);

        StateChanged?.Invoke(transition);
    }

    private static async Task DrainStderrAsync(Stream stderr, CancellationToken token)
    {
        try
        {
            await stderr.CopyToAsync(Stream.Null, token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Normal cancellation or stream closure.
        }
    }

    private static bool TrySendCommand(LaunchedProxyProcess launched, TrayCommand command)
    {
        try
        {
            if (launched.Process.HasExited)
                return false;
            launched.StandardInput.WriteLine(TrayProtocol.FormatCommand(command));
            launched.StandardInput.Flush();
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException)
        {
            return false;
        }
    }

    private static void CloseCommandPipe(LaunchedProxyProcess launched)
    {
        try
        {
            launched.StandardInput.Close();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException)
        {
            // The input pipe is already unusable.
        }
    }

    private static void TerminateProxy(LaunchedProxyProcess launched)
    {
        CloseCommandPipe(launched);
        try
        {
            if (!launched.Process.HasExited)
                launched.Process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            // An exited process may disappear between HasExited and Kill.
        }
    }
}
