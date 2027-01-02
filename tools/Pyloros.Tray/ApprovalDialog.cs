using System.Runtime.InteropServices;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed partial class ApprovalDialog : Form
{
    private const int WmEnable = 0x000A;
    private const int ContentWidth = 488;
    private const int OperationValueMaxWidth = 376;
    internal static readonly TimeSpan DefaultApproveGuardDuration = TimeSpan.FromSeconds(1);

    private readonly int _protocol;
    private readonly ApprovalMethod _method;
    private readonly ApprovalPurpose _purpose;
    private readonly string? _expectedOperationDigest;
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _approveGuardDuration;
    private readonly Font _boldFont;
    private readonly Font _clientFont;
    private readonly Font _valueFont;
    private readonly Font _codeFont;
    private readonly Label _clientLabel;
    private readonly Label? _methodValueLabel;
    private readonly Label? _purposeValueLabel;
    private readonly Label? _operationNoticeLabel;
    private readonly Label? _serviceValueLabel;
    private readonly Label? _accountValueLabel;
    private readonly Label? _requesterValueLabel;
    private readonly Label? _ttyValueLabel;
    private readonly Label _codeLabel;
    private readonly Label _actionHint;
    private readonly Label _countdownLabel;
    private readonly Button? _approveButton;
    private readonly Button _rejectButton;
    private readonly System.Windows.Forms.Timer _countdownTimer;
    private readonly Action _onReject;
    private readonly Action<string>? _onApprove;
    private readonly DateTimeOffset _expiresAtUtc;
    private DateTimeOffset? _shownAtUtc;
    private bool _approveSent;
    private bool _closingByOwner;

    public ApprovalDialog(
        ActiveApproval approval,
        Action onReject,
        Action<string>? onApprove = null,
        Func<DateTimeOffset>? clock = null,
        TimeSpan? approveGuardDuration = null)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(onReject);

        _protocol = approval.Protocol;
        _method = approval.Method;
        _purpose = approval.Purpose;
        _expectedOperationDigest = approval.OperationDigest;
        _onReject = onReject;
        _onApprove = onApprove;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _approveGuardDuration = approveGuardDuration ?? DefaultApproveGuardDuration;
        _expiresAtUtc = approval.ExpiresAtUtc;

        _boldFont = new Font(Font, FontStyle.Bold);
        _clientFont = new Font("Consolas", 9.5f, FontStyle.Bold);
        _valueFont = new Font("Consolas", 9.5f, FontStyle.Regular);
        _codeFont = new Font("Consolas", 24f, FontStyle.Bold);

        bool isHello = _method == ApprovalMethod.Hello;
        bool isHelloEnroll = isHello && _purpose == ApprovalPurpose.Enroll;

        SuspendLayout();
        // The positions and sizes below are for Segoe UI, 9 points, at 96 DPI.
        AutoScaleDimensions = new SizeF(7F, 15F);
        AutoScaleMode = AutoScaleMode.Font;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Text = isHelloEnroll
            ? "Windows Hello Key Registration Requested"
            : isHello
                ? "Windows Hello Approval Requested"
                : "Pyloros Approval Requested";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.CenterScreen;
        // U1: Approve must never receive implicit Enter activation.
        AcceptButton = null;

        var layout = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(16),
            Margin = Padding.Empty,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, ContentWidth));

        var header = new Label
        {
            Text = isHelloEnroll
                ? "Match this code with the Linux terminal, then click Approve to register a new Windows Hello key:"
                : isHello
                    ? "Match this code with the remote prompt, then click Approve to continue with Windows Hello:"
                    : "Match this code with the remote prompt, then tap your token on the reader to approve:",
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(ContentWidth, 0),
            Margin = new Padding(0, 0, 0, 8),
        };
        layout.Controls.Add(header);

        // A long name moves to a line of its own, so that it is not cut in two.
        var clientPanel = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MaximumSize = new Size(ContentWidth, 0),
            Margin = new Padding(0, 0, 0, 8),
        };
        var clientCaption = new Label
        {
            Text = isHelloEnroll ? "Registration request from" : "Approval request from",
            Font = _boldFont,
            UseMnemonic = false,
            AutoSize = true,
            Margin = Padding.Empty,
        };
        _clientLabel = new Label
        {
            Text = approval.ClientHost,
            Font = _clientFont,
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(ContentWidth, 0),
            Margin = Padding.Empty,
        };
        clientPanel.Controls.AddRange([clientCaption, _clientLabel]);
        layout.Controls.Add(clientPanel);

        if (isHelloEnroll && approval.EnrollOperation is { } enroll)
        {
            var opPanel = CreateOperationTable();
            _methodValueLabel = AddOperationRow(opPanel, "Method:", "Windows Hello");
            _purposeValueLabel = AddOperationRow(opPanel, "Purpose:", "Key registration");
            _accountValueLabel = AddOperationRow(opPanel, "Account:", enroll.Account);
            layout.Controls.Add(opPanel);
        }
        else if (isHello && approval.Operation is { } helloOp)
        {
            var opPanel = CreateOperationTable();
            _methodValueLabel = AddOperationRow(opPanel, "Method:", "Windows Hello");
            _serviceValueLabel = AddOperationRow(opPanel, "Service:", helloOp.Service);
            _accountValueLabel = AddOperationRow(opPanel, "Account:", helloOp.Account);
            if (helloOp.Requester is not null)
                _requesterValueLabel = AddOperationRow(opPanel, "Requested by:", helloOp.Requester);
            if (helloOp.Tty is not null)
                _ttyValueLabel = AddOperationRow(opPanel, "Terminal:", helloOp.Tty);
            layout.Controls.Add(opPanel);
        }
        else if (approval.Protocol == 4 && approval.Operation is { } op)
        {
            var opPanel = CreateOperationTable();
            _serviceValueLabel = AddOperationRow(opPanel, "Service:", op.Service);
            _accountValueLabel = AddOperationRow(opPanel, "Account:", op.Account);
            if (op.Requester is not null)
                _requesterValueLabel = AddOperationRow(opPanel, "Requested by:", op.Requester);
            if (op.Tty is not null)
                _ttyValueLabel = AddOperationRow(opPanel, "Terminal:", op.Tty);
            layout.Controls.Add(opPanel);
        }
        else
        {
            _operationNoticeLabel = new Label
            {
                Text = "Operation: not stated (older client)",
                UseMnemonic = false,
                AutoSize = true,
                MaximumSize = new Size(ContentWidth, 0),
                Margin = new Padding(0, 0, 0, 10),
            };
            layout.Controls.Add(_operationNoticeLabel);
        }

        _codeLabel = new Label
        {
            Text = approval.ComparisonCode,
            Font = _codeFont,
            UseMnemonic = false,
            TextAlign = ContentAlignment.MiddleCenter,
            BorderStyle = BorderStyle.FixedSingle,
            Size = new Size(ContentWidth, 52),
            Margin = new Padding(0, 0, 0, 10),
        };
        layout.Controls.Add(_codeLabel);

        _actionHint = new Label
        {
            Text = isHelloEnroll
                ? "Review the host, account and code carefully. Only click Approve if you started this registration."
                : isHello
                    ? "Review the host, operation and code carefully before clicking Approve. To deny, click Reject or close this window."
                    : "Hold the token on the reader until this window closes. To deny the request, click Reject or close this window.",
            UseMnemonic = false,
            AutoSize = true,
            MinimumSize = new Size(ContentWidth, 38),
            MaximumSize = new Size(ContentWidth, 0),
            Margin = new Padding(0, 0, 0, 12),
        };
        layout.Controls.Add(_actionHint);

        var footer = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = isHello ? 3 : 2,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };

        _countdownLabel = new Label
        {
            UseMnemonic = false,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 0, 0),
        };

        _rejectButton = new Button
        {
            Text = "Reject",
            Size = new Size(100, 32),
            Anchor = AnchorStyles.Right,
            Margin = Padding.Empty,
            TabStop = !isHello,
        };
        _rejectButton.Click += (_, _) => Close();
        CancelButton = _rejectButton;

        if (isHello)
        {
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, ContentWidth - 208));
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 108));
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 100));

            _approveButton = new Button
            {
                Text = "Approve",
                Size = new Size(100, 32),
                Anchor = AnchorStyles.Right,
                Margin = new Padding(0, 0, 8, 0),
                // U1 / U9: disabled for the first second after Shown and never initially focused.
                Enabled = false,
                TabStop = false,
            };
            _approveButton.Click += (_, _) => TryInvokeApprove();

            footer.Controls.Add(_countdownLabel, 0, 0);
            footer.Controls.Add(_approveButton, 1, 0);
            footer.Controls.Add(_rejectButton, 2, 0);
        }
        else
        {
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, ContentWidth - 100));
            footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 100));
            footer.Controls.Add(_countdownLabel, 0, 0);
            footer.Controls.Add(_rejectButton, 1, 0);
        }

        layout.Controls.Add(footer);
        Controls.Add(layout);
        ResumeLayout(performLayout: true);

        _countdownTimer = new System.Windows.Forms.Timer { Interval = 250 };
        _countdownTimer.Tick += (_, _) =>
        {
            UpdateApproveGuard();
            UpdateCountdown();
        };
        _countdownTimer.Start();
        UpdateCountdown();
    }

    /// <summary>Raised periodically while the dialog is open.</summary>
    public event EventHandler? CountdownTick
    {
        add => _countdownTimer.Tick += value;
        remove => _countdownTimer.Tick -= value;
    }

    internal string DisplayedClientText => _clientLabel.Text;
    internal string? DisplayedMethod => _methodValueLabel?.Text;
    internal string? DisplayedPurpose => _purposeValueLabel?.Text;
    internal string? DisplayedOperationNotice => _operationNoticeLabel?.Text;
    internal string? DisplayedService => _serviceValueLabel?.Text;
    internal string? DisplayedAccount => _accountValueLabel?.Text;
    internal string? DisplayedRequester => _requesterValueLabel?.Text;
    internal string? DisplayedTty => _ttyValueLabel?.Text;
    internal string DisplayedCode => _codeLabel.Text;
    internal bool ApproveButtonEnabled => _approveButton?.Enabled ?? false;
    internal bool ApproveButtonFocused => _approveButton?.Focused ?? false;
    internal string DisplayedActionHint => _actionHint.Text;

    internal bool IsApproveGuardElapsed =>
        _shownAtUtc is { } shown && (_clock() - shown) >= _approveGuardDuration;

    internal void TriggerApproveForTest() => TryInvokeApprove();

    internal void RefreshApproveGuardForTest() => UpdateApproveGuard();

    internal void FocusRejectForTest() => _rejectButton.Focus();

    internal bool InvokeProcessCmdKeyForTest(Keys keyData)
    {
        Message m = default;
        return ProcessCmdKey(ref m, keyData);
    }

    public bool TryComputeDisplayedOperationDigest(out string? digestHex)
    {
        digestHex = null;
        if (_protocol == 5 && _method == ApprovalMethod.Hello)
        {
            if (_expectedOperationDigest is null || _methodValueLabel?.Text != "Windows Hello")
                return false;

            if (_purpose == ApprovalPurpose.Enroll)
            {
                if (_accountValueLabel is null || _purposeValueLabel?.Text != "Key registration"
                    || _serviceValueLabel is not null || _requesterValueLabel is not null || _ttyValueLabel is not null)
                {
                    return false;
                }
                var enroll = new HelloEnrollOperation(_accountValueLabel.Text);
                return OperationBinding.TryVerifyEnrollDigest(enroll, _expectedOperationDigest, out digestHex);
            }

            if (_purpose == ApprovalPurpose.Authenticate)
            {
                if (_serviceValueLabel is null || _accountValueLabel is null || _purposeValueLabel is not null)
                    return false;
                var displayed = new PamOperation(
                    _serviceValueLabel.Text,
                    _accountValueLabel.Text,
                    _requesterValueLabel?.Text,
                    _ttyValueLabel?.Text);
                return OperationBinding.TryVerifyDigest(displayed, _expectedOperationDigest, out digestHex);
            }

            return false;
        }

        if (_protocol == 4 && _method == ApprovalMethod.Card)
        {
            if (_serviceValueLabel is null || _accountValueLabel is null || _expectedOperationDigest is null)
                return false;

            var displayed = new PamOperation(
                _serviceValueLabel.Text,
                _accountValueLabel.Text,
                _requesterValueLabel?.Text,
                _ttyValueLabel?.Text);
            return OperationBinding.TryVerifyDigest(displayed, _expectedOperationDigest, out digestHex);
        }

        if (_protocol is 2 or 3 && _method == ApprovalMethod.Card)
        {
            return _expectedOperationDigest is null
                && _serviceValueLabel is null
                && _accountValueLabel is null
                && _requesterValueLabel is null
                && _ttyValueLabel is null;
        }

        return false;
    }

    public void UpdateHelloPhase(HelloApprovalPhase phase)
    {
        if (_method != ApprovalMethod.Hello)
            return;

        if (phase == HelloApprovalPhase.PromptingHello)
        {
            _approveSent = true;
            if (_approveButton is not null)
                _approveButton.Enabled = false;
            _actionHint.Text = _purpose == ApprovalPurpose.Enroll
                ? "Complete the Windows Hello prompt to create your new key..."
                : "Complete the Windows Hello prompt to approve this request...";
        }
        else if (phase == HelloApprovalPhase.TestingEnrollment)
        {
            _approveSent = true;
            if (_approveButton is not null)
                _approveButton.Enabled = false;
            _actionHint.Text = "Complete the second Windows Hello prompt to test the new key...";
        }
    }

    public void AskForAnotherTap()
    {
        _actionHint.Text = "The token could not be read. Lift it, tap it again and hold it there until this window closes. "
            + "To deny the request, click Reject.";
        _actionHint.ForeColor = Color.Firebrick;
    }

    public void ClearAndClose()
    {
        _closingByOwner = true;
        ClearDisplayedFields();
        if (!IsDisposed)
            Close();
    }

    protected override void OnShown(EventArgs e)
    {
        _shownAtUtc = _clock();
        if (_method == ApprovalMethod.Hello)
        {
            // U1: no button starts focused so Enter or Space immediately after open does nothing.
            ActiveControl = null;
        }
        UpdateApproveGuard();
        base.OnShown(e);
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        // U1 / U9: block Enter or Space unless explicitly focused on Reject (always allowed)
        // or on Approve after the 1-second anti-clickjacking guard has elapsed.
        if (_method == ApprovalMethod.Hello
            && (keyData == Keys.Enter || keyData == Keys.Return || keyData == Keys.Space)
            && !_rejectButton.Focused
            && (!IsApproveGuardElapsed || _approveButton is null || !_approveButton.Focused))
        {
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        _countdownTimer.Stop();
        ClearDisplayedFields();
        if (!_closingByOwner)
            _onReject();
        base.OnFormClosing(e);
    }

    // A modal dialog disables all open windows of the tray. This one must still take a Reject.
    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        if (m.Msg == WmEnable && m.WParam == 0)
            EnableWindow(Handle, enable: true);
    }

    private void UpdateApproveGuard()
    {
        if (_approveButton is null || _approveSent)
            return;
        if (IsApproveGuardElapsed && !_approveButton.Enabled)
        {
            _approveButton.Enabled = true;
            _approveButton.TabStop = true;
            _rejectButton.TabStop = true;
        }
    }

    private void TryInvokeApprove()
    {
        if (_method != ApprovalMethod.Hello || _approveSent || _onApprove is null)
            return;
        // U9: ignore clicks or synthetic invocations within the first second after Shown.
        if (!IsApproveGuardElapsed)
            return;
        // U7: re-encode and verify displayed operation digest at Approve time.
        if (!TryComputeDisplayedOperationDigest(out string? digestHex) || digestHex is null)
        {
            Close();
            return;
        }

        _approveSent = true;
        if (_approveButton is not null)
            _approveButton.Enabled = false;
        _onApprove(digestHex);
    }

    private void ClearDisplayedFields()
    {
        _codeLabel.Text = string.Empty;
        _clientLabel.Text = string.Empty;
        if (_methodValueLabel is not null)
            _methodValueLabel.Text = string.Empty;
        if (_purposeValueLabel is not null)
            _purposeValueLabel.Text = string.Empty;
        if (_operationNoticeLabel is not null)
            _operationNoticeLabel.Text = string.Empty;
        if (_serviceValueLabel is not null)
            _serviceValueLabel.Text = string.Empty;
        if (_accountValueLabel is not null)
            _accountValueLabel.Text = string.Empty;
        if (_requesterValueLabel is not null)
            _requesterValueLabel.Text = string.Empty;
        if (_ttyValueLabel is not null)
            _ttyValueLabel.Text = string.Empty;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _countdownTimer.Stop();
            _countdownTimer.Dispose();
            _boldFont.Dispose();
            _clientFont.Dispose();
            _valueFont.Dispose();
            _codeFont.Dispose();
        }
        base.Dispose(disposing);
    }

    private static TableLayoutPanel CreateOperationTable()
    {
        var opPanel = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 10),
            Padding = Padding.Empty,
        };
        opPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        opPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        return opPanel;
    }

    private Label AddOperationRow(TableLayoutPanel panel, string caption, string value)
    {
        int row = panel.RowCount++;
        panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var captionLabel = new Label
        {
            Text = caption,
            Font = _boldFont,
            UseMnemonic = false,
            AutoSize = true,
            Margin = new Padding(0, 0, 10, 2),
        };
        var valueLabel = new Label
        {
            Text = value,
            Font = _valueFont,
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(OperationValueMaxWidth, 0),
            Margin = new Padding(0, 0, 0, 2),
        };

        panel.Controls.Add(captionLabel, 0, row);
        panel.Controls.Add(valueLabel, 1, row);
        return valueLabel;
    }

    private void UpdateCountdown()
    {
        int seconds = Math.Max(0, (int)Math.Ceiling((_expiresAtUtc - _clock()).TotalSeconds));
        _countdownLabel.Text = seconds > 0 ? $"Time remaining: {seconds}s" : "Expiring...";
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnableWindow(nint window, [MarshalAs(UnmanagedType.Bool)] bool enable);
}
