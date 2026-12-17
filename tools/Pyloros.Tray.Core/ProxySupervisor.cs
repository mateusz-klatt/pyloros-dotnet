using System.Diagnostics;
using System.Text;

namespace Pyloros.Tray.Core;

public sealed record ProxyLaunchOptions(
    string ExecutablePath,
    string ConfigPath,
    IReadOnlyList<string>? ExtraArguments = null);

public sealed class ProxySupervisor : IDisposable
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly object _gate = new();
    private readonly TrayStateMachine _stateMachine;
    private Process? _process;
    private CancellationTokenSource? _readerCts;
    private Task? _stdoutTask;
    private bool _disposed;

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
        }

        StateTransition starting;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_process is { HasExited: false })
                throw new InvalidOperationException("Proxy process is already running.");

            starting = _stateMachine.MarkStarting();
            Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Could not start the Pyloros proxy process.");
            _process = process;
            _readerCts = new CancellationTokenSource();
            CancellationToken token = _readerCts.Token;
            _stdoutTask = Task.Run(() => ReadLoopAsync(process, token), token);
            _ = DrainStderrAsync(process, token);
        }

        StateChanged?.Invoke(starting);
    }

    public void OnSessionLocked() => ApplyTransition(() => _stateMachine.OnSessionLocked());

    public void OnSessionUnlocked() => ApplyTransition(() => _stateMachine.OnSessionUnlocked());

    public void RejectActiveRequest() => ApplyTransition(() => _stateMachine.RejectActiveRequest());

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
            _process = null;
            _readerCts = null;
            _stdoutTask = null;
        }

        if (process is null)
            return;

        try
        {
            if (!process.HasExited)
            {
                TrySendCommand(process, TrayCommand.Shutdown());
                using var timeoutCts = new CancellationTokenSource(gracefulTimeout ?? TimeSpan.FromSeconds(3));
                try
                {
                    await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    if (!process.HasExited)
                        process.Kill(entireProcessTree: true);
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
        }

        StateTransition stopped;
        lock (_gate)
        {
            stopped = _stateMachine.MarkStopped();
        }
        StateChanged?.Invoke(stopped);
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
        Process? process;
        lock (_gate)
        {
            transition = update();
            process = _process;
        }
        if (transition.OutgoingCommand is { } command && process is not null)
            TrySendCommand(process, command);
        StateChanged?.Invoke(transition);
    }

    private async Task ReadLoopAsync(Process process, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                string? line = await process.StandardOutput.ReadLineAsync(token).ConfigureAwait(false);
                if (line is null)
                    break;
                if (!TrayProtocol.TryParseEvent(line, out ProxyEvent? proxyEvent) || proxyEvent is null)
                    continue;

                StateTransition transition;
                lock (_gate)
                {
                    transition = _stateMachine.HandleEvent(proxyEvent);
                }
                if (transition.OutgoingCommand is { } command)
                    TrySendCommand(process, command);
                StateChanged?.Invoke(transition);
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (IOException)
        {
            // Process exited or closed stdout.
        }

        if (!token.IsCancellationRequested)
        {
            StateTransition? exitedTransition = null;
            lock (_gate)
            {
                if (ReferenceEquals(_process, process))
                {
                    string reason = process.HasExited ? $"exit code {process.ExitCode}" : "stream closed";
                    exitedTransition = _stateMachine.MarkStopped(reason);
                }
            }
            if (exitedTransition is not null)
                StateChanged?.Invoke(exitedTransition);
        }
    }

    private static async Task DrainStderrAsync(Process process, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                string? line = await process.StandardError.ReadLineAsync(token).ConfigureAwait(false);
                if (line is null)
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (IOException)
        {
            // Stream closed.
        }
    }

    private static void TrySendCommand(Process process, TrayCommand command)
    {
        try
        {
            if (process.HasExited)
                return;
            process.StandardInput.WriteLine(TrayProtocol.FormatCommand(command));
            process.StandardInput.Flush();
        }
        catch (IOException)
        {
            // Pipe already closed.
        }
        catch (InvalidOperationException)
        {
            // Process already exited.
        }
    }
}
