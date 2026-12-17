using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed class ApprovalDialog : Form
{
    private readonly Label _clientLabel;
    private readonly Label _codeLabel;
    private readonly Label _countdownLabel;
    private readonly System.Windows.Forms.Timer _countdownTimer;
    private readonly Action _onReject;
    private DateTimeOffset _expiresAtUtc;
    private bool _rejected;

    public ApprovalDialog(ActiveApproval approval, Action onReject)
    {
        _onReject = onReject;
        _expiresAtUtc = approval.ExpiresAtUtc;

        Text = "Pyloros Approval Requested";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(420, 210);

        var header = new Label
        {
            Text = "Compare this code with the remote prompt, then tap your token on the reader to approve:",
            Location = new Point(16, 14),
            Size = new Size(388, 36),
        };

        _clientLabel = new Label
        {
            Text = $"Client: {approval.ClientHost}",
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            Location = new Point(16, 56),
            Size = new Size(388, 22),
        };

        _codeLabel = new Label
        {
            Text = approval.ComparisonCode,
            Font = new Font("Consolas", 24f, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter,
            BorderStyle = BorderStyle.FixedSingle,
            Location = new Point(16, 84),
            Size = new Size(388, 52),
        };

        _countdownLabel = new Label
        {
            Location = new Point(16, 144),
            Size = new Size(240, 22),
        };

        var rejectButton = new Button
        {
            Text = "Reject",
            Location = new Point(304, 162),
            Size = new Size(100, 32),
        };
        rejectButton.Click += (_, _) => TriggerReject();
        CancelButton = rejectButton;

        Controls.AddRange([header, _clientLabel, _codeLabel, _countdownLabel, rejectButton]);

        _countdownTimer = new System.Windows.Forms.Timer { Interval = 500 };
        _countdownTimer.Tick += (_, _) => UpdateCountdown();
        _countdownTimer.Start();
        UpdateCountdown();
    }

    public void UpdateApproval(ActiveApproval approval)
    {
        _expiresAtUtc = approval.ExpiresAtUtc;
        _clientLabel.Text = $"Client: {approval.ClientHost}";
        _codeLabel.Text = approval.ComparisonCode;
        UpdateCountdown();
    }

    public void ClearAndClose()
    {
        _countdownTimer.Stop();
        _codeLabel.Text = string.Empty;
        _clientLabel.Text = string.Empty;
        if (!IsDisposed)
            Close();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _countdownTimer.Stop();
            _countdownTimer.Dispose();
        }
        base.Dispose(disposing);
    }

    private void TriggerReject()
    {
        if (_rejected)
            return;
        _rejected = true;
        _onReject();
        ClearAndClose();
    }

    private void UpdateCountdown()
    {
        int seconds = Math.Max(0, (int)Math.Ceiling((_expiresAtUtc - DateTimeOffset.UtcNow).TotalSeconds));
        _countdownLabel.Text = seconds > 0 ? $"Time remaining: {seconds}s" : "Expiring...";
    }
}
