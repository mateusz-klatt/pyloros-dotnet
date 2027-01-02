using System.Diagnostics;
using System.Drawing.Imaging;
using Microsoft.Win32;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly Control _uiMarshaler = new();
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _recentActivityItem;
    private readonly ToolStripMenuItem _startItem;
    private readonly ToolStripMenuItem _stopItem;
    private readonly ToolStripMenuItem _restartItem;
    private readonly ToolStripMenuItem _autostartItem;
    private readonly ToolStripMenuItem _addClientItem;
    private readonly ProxySupervisor _supervisor;
    private readonly AutostartManager _autostart;
    private readonly ProxyLaunchOptions _launchOptions;
    private readonly string _trayExecutablePath;
    private readonly string? _explicitConfigArg;
    private readonly bool _allowAddClient;
    private readonly Icon _runningIcon;
    private readonly Icon _approvalIcon;
    private readonly Icon _stoppedIcon;
    private ApprovalDialog? _approvalDialog;
    private ActiveApproval? _dialogApproval;
    private bool _addingClient;
    private volatile bool _disposed;

    public TrayApplicationContext(
        ProxyLaunchOptions launchOptions,
        string trayExecutablePath,
        string? explicitConfigArg,
        bool allowAutostart,
        bool allowAddClient)
    {
        _launchOptions = launchOptions;
        _trayExecutablePath = trayExecutablePath;
        _explicitConfigArg = explicitConfigArg;
        _allowAddClient = allowAddClient;

        _ = _uiMarshaler.Handle;

        _runningIcon = CreateStatusIcon(Color.FromArgb(0x2E, 0x9E, 0x5B));
        _approvalIcon = CreateStatusIcon(Color.FromArgb(0xE0, 0x91, 0x1A));
        _stoppedIcon = CreateStatusIcon(Color.FromArgb(0xB8, 0x3A, 0x3A));

        _autostart = new AutostartManager(new RegistryRunKeyStore());
        _supervisor = new ProxySupervisor(
            new TrayStateMachine(),
            new ConstrainedProcessLauncher(),
            new WindowsHelloProvider(),
            ownerWindowProvider: GetActiveDialogHandle);
        _supervisor.StateChanged += OnSupervisorStateChanged;

        _statusItem = new ToolStripMenuItem("Status: Stopped") { Enabled = false };
        _recentActivityItem = new ToolStripMenuItem("Recent Activity");
        _recentActivityItem.DropDownOpening += (_, _) => PopulateRecentActivity();
        PopulateRecentActivity();
        _startItem = new ToolStripMenuItem("Start Proxy", null, (_, _) => StartProxy());
        _stopItem = new ToolStripMenuItem("Stop Proxy", null, async (_, _) => await StopProxyAsync());
        _restartItem = new ToolStripMenuItem("Restart Proxy", null, async (_, _) => await RestartProxyAsync());
        _autostartItem = new ToolStripMenuItem("Start with Windows", null, (_, _) => ToggleAutostart())
        {
            Checked = allowAutostart && _autostart.IsEnabled(),
            Enabled = allowAutostart,
            ToolTipText = allowAutostart ? string.Empty : "Autostart requires the sibling pylorosctl.exe.",
        };
        _addClientItem = new ToolStripMenuItem("Add Client...", null, async (_, _) => await AddClientAsync())
        {
            Enabled = allowAddClient,
            ToolTipText = allowAddClient
                ? string.Empty
                : "Adding clients requires the sibling pylorosctl.exe and the default proxy.conf.",
        };
        var openConfigItem = new ToolStripMenuItem("Open Config Folder", null, (_, _) => OpenConfigFolder());
        var exitItem = new ToolStripMenuItem("Exit", null, async (_, _) => await ExitAsync());

        var menu = new ContextMenuStrip();
        menu.Items.AddRange(
        [
            _statusItem,
            _recentActivityItem,
            new ToolStripSeparator(),
            _startItem,
            _stopItem,
            _restartItem,
            new ToolStripSeparator(),
            _autostartItem,
            _addClientItem,
            openConfigItem,
            new ToolStripSeparator(),
            exitItem,
        ]);

        _notifyIcon = new NotifyIcon
        {
            Icon = _stoppedIcon,
            Text = "Pyloros Proxy (Stopped)",
            ContextMenuStrip = menu,
            Visible = true,
        };

        SystemEvents.SessionSwitch += OnSessionSwitch;
        RefreshSessionState();
        StartProxy();
    }

    protected override void Dispose(bool disposing)
    {
        if (!_disposed && disposing)
        {
            _disposed = true;
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            _supervisor.StateChanged -= OnSupervisorStateChanged;
            _approvalDialog?.ClearAndClose();
            _approvalDialog?.Dispose();
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _runningIcon.Dispose();
            _approvalIcon.Dispose();
            _stoppedIcon.Dispose();
            _supervisor.Dispose();
            _uiMarshaler.Dispose();
        }
        base.Dispose(disposing);
    }

    private void StartProxy()
    {
        try
        {
            if (!_supervisor.IsRunning)
                _supervisor.Start(_launchOptions);
        }
        catch (Exception ex)
        {
            _statusItem.Text = $"Status: Error ({ex.GetType().Name})";
            _notifyIcon.Icon = _stoppedIcon;
            _notifyIcon.Text = "Pyloros Proxy (Error)";
            _notifyIcon.ShowBalloonTip(4000, "Pyloros Proxy", ex.Message, ToolTipIcon.Error);
            UpdateMenuEnabled(isRunning: false);
        }
    }

    private async Task StopProxyAsync()
    {
        await _supervisor.StopAsync();
    }

    private async Task RestartProxyAsync()
    {
        await _supervisor.StopAsync();
        if (!_disposed)
            StartProxy();
    }

    private async Task ExitAsync()
    {
        await _supervisor.StopAsync();
        ExitThread();
    }

    private void ToggleAutostart()
    {
        try
        {
            bool enabled = _autostart.Toggle(_trayExecutablePath, _explicitConfigArg);
            _autostartItem.Checked = enabled;
        }
        catch (Exception ex)
        {
            _notifyIcon.ShowBalloonTip(4000, "Pyloros Autostart", ex.Message, ToolTipIcon.Warning);
        }
    }

    private async Task AddClientAsync()
    {
        using var dialog = new AddClientDialog();
        _addingClient = true;
        UpdateAddClientItem();
        try
        {
            if (!await WaitForOpenRequestAsync() || dialog.ShowDialog() != DialogResult.OK)
                return;
            // A request can arrive while the dialog is open. The UAC prompt would cover it.
            if (!await WaitForOpenRequestAsync())
                return;
            string? folder = await AddClientHelper.AddAsync(dialog.ClientName, dialog.Folder);
            if (folder is null)
                return;
            bool ready = await RestartAfterApprovalAsync();
            if (!await WaitForOpenRequestAsync())
                return;
            string status = ready
                ? "The proxy reloaded the configuration and is ready."
                : "The proxy has not confirmed the new configuration. Check its status and restart it before using the client.";
            MessageBox.Show(
                $"{dialog.ClientName} was saved in proxy.conf. {status}\n\nIts files are in {folder}. "
                + "Move them to the client over a channel you trust, then delete them here.",
                "Pyloros", MessageBoxButtons.OK, ready ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            if (await WaitForOpenRequestAsync())
                MessageBox.Show(ex.Message, "Pyloros", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _addingClient = false;
            if (!_disposed)
                UpdateAddClientItem();
        }
    }

    // The boxes of Add Client would keep the person from answering an open request.
    private void UpdateAddClientItem() =>
        _addClientItem.Enabled = _allowAddClient && !_addingClient && _supervisor.GetState().ActiveApproval is null;

    /// <summary>
    /// Returns when no request is open, with false if the tray is closing. The window of a request closes
    /// shortly after the request ends, and a box that opens before that would close with it.
    /// </summary>
    private async Task<bool> WaitForOpenRequestAsync()
    {
        var timer = Stopwatch.StartNew();
        bool told = false;
        while (!_disposed && (_approvalDialog is not null || _supervisor.GetState().ActiveApproval is not null))
        {
            if (!told && timer.Elapsed > TimeSpan.FromSeconds(3))
            {
                told = true;
                _notifyIcon.ShowBalloonTip(
                    5000, "Pyloros Proxy", "Add Client continues when no request is open.", ToolTipIcon.Info);
            }
            await Task.Delay(250);
        }
        return !_disposed;
    }

    private async Task<bool> RestartAfterApprovalAsync()
    {
        if (!await WaitForOpenRequestAsync() || !_supervisor.IsRunning)
            return false;

        await RestartProxyAsync();
        var timer = Stopwatch.StartNew();
        while (!_disposed && _supervisor.GetState().Status == ProxyStatus.Starting
               && timer.Elapsed < TimeSpan.FromSeconds(10))
            await Task.Delay(100);
        return !_disposed && _supervisor.IsRunning && _supervisor.GetState().Status == ProxyStatus.Running;
    }

    private void OpenConfigFolder()
    {
        string? dir = Path.GetDirectoryName(_launchOptions.ConfigPath);
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            _notifyIcon.ShowBalloonTip(3000, "Pyloros Proxy", "Configuration directory does not exist yet.", ToolTipIcon.Warning);
            return;
        }
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"))
        {
            UseShellExecute = false,
        };
        startInfo.ArgumentList.Add(dir);
        _ = Process.Start(startInfo);
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        switch (e.Reason)
        {
            case SessionSwitchReason.SessionLock:
            case SessionSwitchReason.SessionLogoff:
            case SessionSwitchReason.ConsoleDisconnect:
            case SessionSwitchReason.RemoteDisconnect:
                _supervisor.OnSessionLocked();
                break;
            case SessionSwitchReason.SessionUnlock:
            case SessionSwitchReason.ConsoleConnect:
            case SessionSwitchReason.RemoteConnect:
                RefreshSessionState();
                break;
        }
    }

    private void RefreshSessionState()
    {
        if (SessionAccess.IsActiveAndUnlocked())
            _supervisor.OnSessionUnlocked();
        else
            _supervisor.OnSessionLocked();
    }

    private void OnSupervisorStateChanged(StateTransition transition)
    {
        if (_disposed || !_uiMarshaler.IsHandleCreated)
            return;
        string? notice = transition.SessionLocked ? null : transition.UserNotice;
        try
        {
            _uiMarshaler.BeginInvoke(() =>
            {
                ApplyUiTransition(_supervisor.GetState());
                if (!_disposed && notice is not null)
                    _notifyIcon.ShowBalloonTip(5000, "Pyloros Proxy", notice, ToolTipIcon.Warning);
            });
        }
        catch (InvalidOperationException) when (_disposed)
        {
            // The UI can close between the handle check and dispatch.
        }
    }

    private void ApplyUiTransition(StateTransition transition)
    {
        if (_disposed)
            return;

        bool isRunning = transition.Status is ProxyStatus.Starting or ProxyStatus.Running;
        UpdateMenuEnabled(isRunning);
        UpdateAddClientItem();

        string statusText = transition.Status switch
        {
            ProxyStatus.Running when transition.ActiveApproval is not null => "Approval Requested",
            ProxyStatus.Running when transition.SessionLocked => "Locked (Auto-Reject)",
            ProxyStatus.Running => $"Listening ({transition.ListenAddress})",
            ProxyStatus.Starting => "Starting...",
            ProxyStatus.Error => $"Error ({transition.LastError ?? "stopped"})",
            _ => "Stopped",
        };
        _statusItem.Text = $"Status: {statusText}";
        _notifyIcon.Text = TruncateTooltip($"Pyloros: {statusText}");
        _notifyIcon.Icon = transition.ActiveApproval is not null
            ? _approvalIcon
            : transition.Status == ProxyStatus.Running ? _runningIcon : _stoppedIcon;

        SyncApprovalDialog(transition.ActiveApproval);
        if (transition.WaitsForAnotherTap)
            _approvalDialog?.AskForAnotherTap();
    }

    private void UpdateMenuEnabled(bool isRunning)
    {
        _startItem.Enabled = !isRunning;
        _stopItem.Enabled = isRunning;
        _restartItem.Enabled = isRunning;
    }

    private void SyncApprovalDialog(ActiveApproval? approval)
    {
        if (ReferenceEquals(_dialogApproval, approval))
            return;

        if (_dialogApproval is not null && approval is not null && _dialogApproval.RequestId == approval.RequestId)
        {
            _dialogApproval = approval;
            if (approval.Method == ApprovalMethod.Hello)
                _approvalDialog?.UpdateHelloPhase(approval.HelloPhase);
            return;
        }

        _approvalDialog?.ClearAndClose();
        _approvalDialog?.Dispose();
        _approvalDialog = null;
        _dialogApproval = approval;
        if (approval is null)
            return;
        if (!EnsureSessionEligibleForApproval(approval))
            return;

        ApprovalDialog? dialog = CreateVerifiedApprovalDialog(
            approval,
            () => _supervisor.RejectRequest(approval),
            () =>
            {
                _dialogApproval = null;
                _supervisor.RejectUncheckedOperation(approval);
            },
            onApprove: approval.Method == ApprovalMethod.Hello
                ? digest => OnHelloApproved(approval, digest)
                : null);
        if (dialog is null)
            return;

        _approvalDialog = dialog;
        bool acknowledged = false;
        void CheckDialog()
        {
            if (!ReferenceEquals(_approvalDialog, dialog) || !dialog.Visible)
                return;
            acknowledged = UpdateAcknowledgment(
                acknowledged,
                SessionAccess.IsOnInputDesktop,
                () => AcknowledgeDialog(approval, dialog),
                () => _supervisor.RejectHiddenRequest(approval));
        }
        dialog.Shown += (_, _) => CheckDialog();
        dialog.CountdownTick += (_, _) => CheckDialog();
        dialog.Show();
        dialog.Activate();
    }

    private void OnHelloApproved(ActiveApproval approval, string displayedDigest)
    {
        if (!EnsureSessionEligibleForApproval(approval))
            return;
        if (!SessionAccess.IsOnInputDesktop())
        {
            _supervisor.RejectHiddenRequest(approval);
            return;
        }

        if (!_supervisor.ApproveHello(approval, displayedDigest))
        {
            _approvalDialog?.ClearAndClose();
            _approvalDialog?.Dispose();
            _approvalDialog = null;
            _dialogApproval = null;
        }
    }

    private bool AcknowledgeDialog(ActiveApproval approval, ApprovalDialog dialog)
    {
        dialog.Refresh();
        if (!dialog.Visible || !EnsureSessionEligibleForApproval(approval))
            return false;
        return VerifyShownDialog(
            dialog,
            displayedDigest => _supervisor.AcknowledgeDisplayed(approval, displayedDigest),
            () =>
            {
                _approvalDialog = null;
                _dialogApproval = null;
                _supervisor.RejectUncheckedOperation(approval);
            });
    }

    private bool EnsureSessionEligibleForApproval(ActiveApproval approval)
    {
        if (!SessionAccess.IsActiveAndUnlocked())
        {
            _supervisor.OnSessionLocked();
            return false;
        }
        if (approval.Method == ApprovalMethod.Hello && !SessionAccess.IsLocalInteractiveSession())
        {
            _supervisor.RejectNonLocalHelloRequest(approval);
            return false;
        }
        return true;
    }

    private nint GetActiveDialogHandle()
    {
        if (_disposed)
            return 0;
        if (!_uiMarshaler.InvokeRequired)
            return _approvalDialog is { IsDisposed: false, IsHandleCreated: true } d ? d.Handle : 0;
        try
        {
            return (nint)_uiMarshaler.Invoke(() =>
                _approvalDialog is { IsDisposed: false, IsHandleCreated: true } d ? d.Handle : 0);
        }
        catch (InvalidOperationException)
        {
            return 0;
        }
    }

    /// <summary>
    /// Runs when a dialog is shown and with every tick of its countdown, and returns whether the dialog
    /// has been acknowledged. A request that is already over counts as acknowledged, although nothing is
    /// sent for it. Nobody can see the dialog while Windows displays another desktop. Before the
    /// acknowledgment the proxy does not poll for a token, so the next tick tries again. The proxy cannot
    /// take an acknowledgment back, so after it the request is rejected.
    /// </summary>
    internal static bool UpdateAcknowledgment(
        bool acknowledged,
        Func<bool> isOnInputDesktop,
        Func<bool> acknowledge,
        Action rejectHidden)
    {
        if (isOnInputDesktop())
            return acknowledged || acknowledge();
        if (acknowledged)
            rejectHidden();
        return acknowledged;
    }

    internal static ApprovalDialog? CreateVerifiedApprovalDialog(
        ActiveApproval approval,
        Action onReject,
        Action onCheckFailed,
        Action<string>? onApprove = null,
        Func<DateTimeOffset>? clock = null,
        TimeSpan? approveGuardDuration = null)
    {
        var dialog = new ApprovalDialog(approval, onReject, onApprove, clock, approveGuardDuration);
        if (!dialog.TryComputeDisplayedOperationDigest(out _))
        {
            dialog.ClearAndClose();
            dialog.Dispose();
            onCheckFailed();
            return null;
        }
        return dialog;
    }

    internal static bool VerifyShownDialog(
        ApprovalDialog dialog,
        Action<string?> onAcknowledge,
        Action onCheckFailed)
    {
        if (dialog.TryComputeDisplayedOperationDigest(out string? displayedDigest))
        {
            onAcknowledge(displayedDigest);
            return true;
        }
        dialog.ClearAndClose();
        dialog.Dispose();
        onCheckFailed();
        return false;
    }

    private void PopulateRecentActivity()
    {
        ToolStripItemCollection items = _recentActivityItem.DropDownItems;
        while (items.Count > 0)
        {
            ToolStripItem existing = items[0];
            items.RemoveAt(0);
            existing.Dispose();
        }

        IReadOnlyList<string> lines = TrayStateMachine.FormatRecentActivity(
            _supervisor.GetRecentActivity(), TimeZoneInfo.Local, DateTimeOffset.UtcNow);
        if (lines.Count == 0)
        {
            items.Add(new ToolStripMenuItem("No activity yet") { Enabled = false });
            return;
        }

        foreach (string line in lines)
        {
            string escaped = line.Replace("&", "&&", StringComparison.Ordinal);
            items.Add(new ToolStripMenuItem(escaped) { Enabled = false });
        }
    }

    private static string TruncateTooltip(string text) =>
        text.Length <= 63 ? text : text[..63];

    private static Icon CreateStatusIcon(Color fill)
    {
        using var bmp = new Bitmap(16, 16, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.Clear(Color.Transparent);
            using var brush = new SolidBrush(fill);
            using var pen = new Pen(Color.FromArgb(0x20, 0x20, 0x20), 1f);
            g.FillEllipse(brush, 2, 2, 11, 11);
            g.DrawEllipse(pen, 2, 2, 11, 11);
        }

        using var pngStream = new MemoryStream();
        bmp.Save(pngStream, ImageFormat.Png);
        byte[] pngBytes = pngStream.ToArray();

        using var icoStream = new MemoryStream(22 + pngBytes.Length);
        using (var writer = new BinaryWriter(icoStream, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((short)0);
            writer.Write((short)1);
            writer.Write((short)1);
            writer.Write((byte)16);
            writer.Write((byte)16);
            writer.Write((byte)0);
            writer.Write((byte)0);
            writer.Write((short)1);
            writer.Write((short)32);
            writer.Write(pngBytes.Length);
            writer.Write(22);
            writer.Write(pngBytes);
        }
        icoStream.Position = 0;
        return new Icon(icoStream);
    }
}
