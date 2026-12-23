using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed class ApprovalDialog : Form
{
    private readonly Label _clientLabel;
    private readonly Label _codeLabel;
    private readonly Label _actionHint;
    private readonly Label _countdownLabel;
    private readonly System.Windows.Forms.Timer _countdownTimer;
    private readonly Action _onReject;
    private readonly DateTimeOffset _expiresAtUtc;
    private bool _closingByOwner;

    public ApprovalDialog(ActiveApproval approval, Action onReject)
    {
        _onReject = onReject;
        _expiresAtUtc = approval.ExpiresAtUtc;

        SuspendLayout();
        // The positions and sizes below are for Segoe UI, 9 points, at 96 DPI.
        AutoScaleDimensions = new SizeF(7F, 15F);
        AutoScaleMode = AutoScaleMode.Font;
        Text = "Pyloros Approval Requested";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(440, 246);

        var header = new Label
        {
            Text = "Match this code with the remote prompt, then tap your token on the reader to approve:",
            Location = new Point(16, 14),
            Size = new Size(408, 36),
        };

        _clientLabel = new Label
        {
            Text = $"Client: {approval.ClientHost}",
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            Location = new Point(16, 56),
            Size = new Size(408, 22),
        };

        _codeLabel = new Label
        {
            Text = approval.ComparisonCode,
            Font = new Font("Consolas", 24f, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter,
            BorderStyle = BorderStyle.FixedSingle,
            Location = new Point(16, 84),
            Size = new Size(408, 52),
        };

        _actionHint = new Label
        {
            Text = "Hold the token on the reader until this window closes. To deny the request, click Reject or close this window.",
            Location = new Point(16, 142),
            Size = new Size(408, 48),
        };

        _countdownLabel = new Label
        {
            Location = new Point(16, 198),
            Size = new Size(250, 22),
        };

        var rejectButton = new Button
        {
            Text = "Reject",
            Location = new Point(324, 194),
            Size = new Size(100, 32),
        };
        rejectButton.Click += (_, _) => Close();
        CancelButton = rejectButton;

        Controls.AddRange([header, _clientLabel, _codeLabel, _actionHint, _countdownLabel, rejectButton]);
        ResumeLayout(performLayout: true);

        _countdownTimer = new System.Windows.Forms.Timer { Interval = 500 };
        _countdownTimer.Tick += (_, _) => UpdateCountdown();
        _countdownTimer.Start();
        UpdateCountdown();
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
        if (!IsDisposed)
            Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        _countdownTimer.Stop();
        _codeLabel.Text = string.Empty;
        _clientLabel.Text = string.Empty;
        if (!_closingByOwner)
            _onReject();
        base.OnFormClosing(e);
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

    private void UpdateCountdown()
    {
        int seconds = Math.Max(0, (int)Math.Ceiling((_expiresAtUtc - DateTimeOffset.UtcNow).TotalSeconds));
        _countdownLabel.Text = seconds > 0 ? $"Time remaining: {seconds}s" : "Expiring...";
    }
}
