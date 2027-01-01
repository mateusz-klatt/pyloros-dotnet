using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Pyloros.Tray.Core;

public sealed record ProxyLaunchOptions(
    string ExecutablePath,
    string ConfigPath,
    IReadOnlyList<string>? ExtraArguments = null);

public sealed class ProxySupervisor : IDisposable
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly object _gate = new();
    private readonly TrayStateMachine _stateMachine;
    private Process? _process;
    private CancellationTokenSource? _readerCts;
    private Task? _stdoutTask;
    private bool _disposed;
    private bool _stopping;

    public ProxySupervisor(TrayStateMachine stateMachine)
    {
        _stateMachine = stateMachine ?? throw new ArgumentNullException(nameof(stateMachine));
    }

    public event Action<StateTransition>? StateChanged;

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _process is { HasExited: false };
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

        StateTransition starting;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_stopping || _process is not null)
                throw new InvalidOperationException("Proxy process is already running or stopping.");

            Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Could not start the Pyloros proxy process.");
            starting = _stateMachine.MarkStarting();
            _process = process;
            _readerCts = new CancellationTokenSource();
            CancellationToken token = _readerCts.Token;
            _stdoutTask = Task.Run(() => ReadLoopAsync(process, token), token);
            _ = DrainStderrAsync(process.StandardError.BaseStream, token);
        }

        StateChanged?.Invoke(starting);
    }

    public void OnSessionLocked() => ApplyTransition(() => _stateMachine.OnSessionLocked());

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

    public void RejectRequest(ActiveApproval request) => ApplyTransition(() =>
        ReferenceEquals(_stateMachine.ActiveApproval, request)
            ? _stateMachine.RejectRequest(request.RequestId)
            : _stateMachine.GetState());

    public void RejectHiddenRequest(ActiveApproval request) => ApplyTransition(() =>
        ReferenceEquals(_stateMachine.ActiveApproval, request)
            ? _stateMachine.RejectHiddenRequest(request.RequestId)
            : _stateMachine.GetState());

    public void RejectUncheckedOperation(ActiveApproval request) => ApplyTransition(() =>
        ReferenceEquals(_stateMachine.ActiveApproval, request)
            ? _stateMachine.RejectUncheckedOperation(request.RequestId)
            : _stateMachine.GetState());

    public void AcknowledgeDisplayed(ActiveApproval request, string? displayedOperationDigest = null)
    {
        StateTransition? rejectedTransition = null;
        lock (_gate)
        {
            if (_process is { } process && ReferenceEquals(_stateMachine.ActiveApproval, request)
                && _stateMachine.AcknowledgeDisplayed(
                    request.RequestId, displayedOperationDigest, out rejectedTransition) is { } command
                && !TrySendCommand(process, command))
            {
                TerminateProxy(process);
            }
        }
        if (rejectedTransition is not null)
            StateChanged?.Invoke(rejectedTransition);
    }

    public async Task StopAsync(TimeSpan? gracefulTimeout = null)
    {
        Process? process;
        CancellationTokenSource? cts;
        Task? stdoutTask;

        lock (_gate)
        {
            process = _process;
            cts = _readerCts;
            stdoutTask = _stdoutTask;
            if (process is null)
                return;
            _stopping = true;
            _process = null;
            _readerCts = null;
            _stdoutTask = null;
        }

        try
        {
            if (!process.HasExited)
            {
                TrySendCommand(process, TrayCommand.Shutdown());
                CloseCommandPipe(process);
                using var timeoutCts = new CancellationTokenSource(gracefulTimeout ?? TimeSpan.FromSeconds(3));
                try
                {
                    await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    TerminateProxy(process);
                    await process.WaitForExitAsync().ConfigureAwait(false);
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
            if (stdoutTask is not null)
            {
                try
                {
                    await stdoutTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected during cancellation.
                }
            }
            process.Dispose();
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

    private void ApplyTransition(Func<StateTransition> update)
    {
        StateTransition transition;
        lock (_gate)
        {
            transition = update();
            if (transition.OutgoingCommand is { } command && _process is { } process
                && !TrySendCommand(process, command))
            {
                TerminateProxy(process);
            }
        }
        StateChanged?.Invoke(transition);
    }

    private async Task ReadLoopAsync(Process process, CancellationToken token)
    {
        const string closedStream = "proxy event stream closed";
        const int usageError = 2;
        string error = closedStream;
        try
        {
            var stream = process.StandardOutput.BaseStream;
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

                        HandleProxyEvent(process, proxyEvent);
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
            if (await WaitForExitCodeAsync(process, token).ConfigureAwait(false) == usageError)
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
        lock (_gate)
        {
            if (!ReferenceEquals(_process, process))
                return;

            TerminateProxy(process);
            _readerCts!.Cancel();
            _readerCts.Dispose();
            _readerCts = null;
            _stdoutTask = null;
            _process = null;
            process.Dispose();
            stopped = _stateMachine.MarkStopped(error);
        }
        StateChanged?.Invoke(stopped);
    }

    // A proxy that closed its output normally exits at once. Null means that it still runs.
    private static async Task<int?> WaitForExitCodeAsync(Process process, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return process.ExitCode;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            return null;
        }
    }

    private void HandleProxyEvent(Process process, ProxyEvent proxyEvent)
    {
        StateTransition transition;
        lock (_gate)
        {
            if (!ReferenceEquals(_process, process))
                return;
            transition = _stateMachine.HandleEvent(proxyEvent);
            if (transition.OutgoingCommand is { } command && !TrySendCommand(process, command))
                throw new IOException("Proxy command stream closed.");
        }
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

    private static bool TrySendCommand(Process process, TrayCommand command)
    {
        try
        {
            if (process.HasExited)
                return false;
            process.StandardInput.WriteLine(TrayProtocol.FormatCommand(command));
            process.StandardInput.Flush();
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            return false;
        }
    }

    private static void CloseCommandPipe(Process process)
    {
        try
        {
            process.StandardInput.Close();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            // The input pipe is already unusable.
        }
    }

    private static void TerminateProxy(Process process)
    {
        CloseCommandPipe(process);
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            // An exited process may disappear between HasExited and Kill.
        }
    }
}
