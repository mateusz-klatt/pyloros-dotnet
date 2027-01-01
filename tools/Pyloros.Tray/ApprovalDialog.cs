using System.Runtime.InteropServices;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed partial class ApprovalDialog : Form
{
    private const int WmEnable = 0x000A;
    private const int ContentWidth = 488;
    private const int OperationValueMaxWidth = 376;

    private readonly int _protocol;
    private readonly string? _expectedOperationDigest;
    private readonly Font _boldFont;
    private readonly Font _clientFont;
    private readonly Font _valueFont;
    private readonly Font _codeFont;
    private readonly Label _clientLabel;
    private readonly Label? _operationNoticeLabel;
    private readonly Label? _serviceValueLabel;
    private readonly Label? _accountValueLabel;
    private readonly Label? _requesterValueLabel;
    private readonly Label? _ttyValueLabel;
    private readonly Label _codeLabel;
    private readonly Label _actionHint;
    private readonly Label _countdownLabel;
    private readonly System.Windows.Forms.Timer _countdownTimer;
    private readonly Action _onReject;
    private readonly DateTimeOffset _expiresAtUtc;
    private bool _closingByOwner;

    public ApprovalDialog(ActiveApproval approval, Action onReject)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(onReject);

        _protocol = approval.Protocol;
        _expectedOperationDigest = approval.OperationDigest;
        _onReject = onReject;
        _expiresAtUtc = approval.ExpiresAtUtc;

        _boldFont = new Font(Font, FontStyle.Bold);
        _clientFont = new Font("Consolas", 9.5f, FontStyle.Bold);
        _valueFont = new Font("Consolas", 9.5f, FontStyle.Regular);
        _codeFont = new Font("Consolas", 24f, FontStyle.Bold);

        SuspendLayout();
        // The positions and sizes below are for Segoe UI, 9 points, at 96 DPI.
        AutoScaleDimensions = new SizeF(7F, 15F);
        AutoScaleMode = AutoScaleMode.Font;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Text = "Pyloros Approval Requested";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.CenterScreen;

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
            Text = "Match this code with the remote prompt, then tap your token on the reader to approve:",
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
            Text = "Approval request from",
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

        if (approval.Protocol == 4 && approval.Operation is { } op)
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
            Text = "Hold the token on the reader until this window closes. To deny the request, click Reject or close this window.",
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
            ColumnCount = 2,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, ContentWidth - 100));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 100));

        _countdownLabel = new Label
        {
            UseMnemonic = false,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 0, 0),
        };

        var rejectButton = new Button
        {
            Text = "Reject",
            Size = new Size(100, 32),
            Anchor = AnchorStyles.Right,
            Margin = Padding.Empty,
        };
        rejectButton.Click += (_, _) => Close();
        CancelButton = rejectButton;

        footer.Controls.Add(_countdownLabel, 0, 0);
        footer.Controls.Add(rejectButton, 1, 0);
        layout.Controls.Add(footer);

        Controls.Add(layout);
        ResumeLayout(performLayout: true);

        _countdownTimer = new System.Windows.Forms.Timer { Interval = 500 };
        _countdownTimer.Tick += (_, _) => UpdateCountdown();
        _countdownTimer.Start();
        UpdateCountdown();
    }

    /// <summary>Raised twice a second while the dialog is open.</summary>
    public event EventHandler? CountdownTick
    {
        add => _countdownTimer.Tick += value;
        remove => _countdownTimer.Tick -= value;
    }

    internal string DisplayedClientText => _clientLabel.Text;
    internal string? DisplayedOperationNotice => _operationNoticeLabel?.Text;
    internal string? DisplayedService => _serviceValueLabel?.Text;
    internal string? DisplayedAccount => _accountValueLabel?.Text;
    internal string? DisplayedRequester => _requesterValueLabel?.Text;
    internal string? DisplayedTty => _ttyValueLabel?.Text;
    internal string DisplayedCode => _codeLabel.Text;

    public bool TryComputeDisplayedOperationDigest(out string? digestHex)
    {
        digestHex = null;
        if (_protocol == 4)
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

        if (_protocol is 2 or 3)
        {
            return _expectedOperationDigest is null
                && _serviceValueLabel is null
                && _accountValueLabel is null
                && _requesterValueLabel is null
                && _ttyValueLabel is null;
        }

        return false;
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

    private void ClearDisplayedFields()
    {
        _codeLabel.Text = string.Empty;
        _clientLabel.Text = string.Empty;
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

    private Label AddOperationRow(TableLayoutPanel panel, string caption, string value)
    {
        int row = panel.RowCount++;
        panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var captionLabel = new Label
        {
            Text = caption,
            UseMnemonic = false,
            AutoSize = true,
            Margin = new Padding(0, 2, 12, 2),
        };
        var valueLabel = new Label
        {
            Text = value,
            Font = _valueFont,
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(OperationValueMaxWidth, 0),
            Margin = new Padding(0, 2, 0, 2),
        };

        panel.Controls.Add(captionLabel, 0, row);
        panel.Controls.Add(valueLabel, 1, row);
        return valueLabel;
    }

    private void UpdateCountdown()
    {
        int seconds = Math.Max(0, (int)Math.Ceiling((_expiresAtUtc - DateTimeOffset.UtcNow).TotalSeconds));
        _countdownLabel.Text = seconds > 0 ? $"Time remaining: {seconds}s" : "Expiring...";
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnableWindow(nint window, [MarshalAs(UnmanagedType.Bool)] bool enable);
}
