using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Windows.Forms;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

// No test shows a dialog, so none of them appears on the screen of the person who runs them.
[SupportedOSPlatform("windows")]
public sealed class ApprovalDialogTests
{
    private const string Digest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";

    private static readonly ProxyEvent Requested = new(
        ProxyEventKind.Requested, RequestId: 1, ClientHost: "ws-a",
        ComparisonCode: "7K3M-9QXA", RemainingMs: 60000, Protocol: 4,
        Operation: new PamOperation("sshd", "root"), OperationDigest: Digest);

    [Fact]
    public void RequestIsAcknowledgedOnTheDisplayedDesktopAndRejectedWhenItIsCovered()
    {
        OperationBindingTests.RunOnStaThread(() =>
        {
            TrayStateMachine sm = RunningStateMachine();
            ActiveApproval approval = sm.HandleEvent(Requested).ActiveApproval!;
            using var dialog = new ApprovalDialog(approval, () => { });
            bool onInputDesktop = false;
            bool acknowledged = false;
            bool checkFailed = false;
            int ticks = 0;
            var commands = new List<TrayCommand?>();
            dialog.CountdownTick += (_, _) =>
            {
                ticks++;
                acknowledged = TrayApplicationContext.UpdateAcknowledgment(
                    acknowledged,
                    () => onInputDesktop,
                    () => TrayApplicationContext.VerifyShownDialog(
                        dialog,
                        digest => commands.Add(sm.AcknowledgeDisplayed(1, digest, out _)),
                        () => checkFailed = true),
                    () => commands.Add(sm.RejectHiddenRequest(1).OutgoingCommand));
            };

            // A UAC prompt is open. The request stays open too, but the proxy hears nothing.
            WaitForTicks(1);
            Assert.Empty(commands);
            Assert.Same(approval, sm.ActiveApproval);

            // The countdown tries again, and one acknowledgment is enough.
            onInputDesktop = true;
            WaitForTicks(2);
            Assert.Equal([TrayCommand.Displayed(1, Digest)], commands);

            // The next prompt covers a request that the proxy already polls for.
            onInputDesktop = false;
            WaitForTicks(1);
            Assert.Equal([TrayCommand.Displayed(1, Digest), TrayCommand.Reject(1)], commands);
            Assert.Null(sm.ActiveApproval);
            Assert.False(checkFailed);

            void WaitForTicks(int count)
            {
                int last = ticks + count;
                var timer = Stopwatch.StartNew();
                while (ticks < last)
                {
                    Assert.True(timer.Elapsed < TimeSpan.FromSeconds(10), "The countdown does not run.");
                    Application.DoEvents();
                    Thread.Sleep(10);
                }
            }
        });
    }

    [Fact]
    public void ModalDialogsCannotDisableAnOpenRequest()
    {
        OperationBindingTests.RunOnStaThread(() =>
        {
            bool rejected = false;
            ActiveApproval approval = RunningStateMachine().HandleEvent(Requested).ActiveApproval!;
            using var dialog = new ApprovalDialog(approval, () => rejected = true);

            // ShowDialog and MessageBox.Show do this to every open window of their thread.
            EnableWindow(dialog.Handle, enable: false);
            Assert.True(IsWindowEnabled(dialog.Handle));

            dialog.Close();
            Assert.True(rejected);
        });
    }

    [Theory]
    [InlineData(ProxyConfigText.MaxClientNameLength)]
    [InlineData(253)] // The longest name that the tray accepts from the proxy.
    public void LongClientNamesFitInTheFontOfTheOtherValues(int length)
    {
        OperationBindingTests.RunOnStaThread(() =>
        {
            string host = new('W', length);
            ActiveApproval approval = RunningStateMachine().HandleEvent(Requested with { ClientHost = host }).ActiveApproval!;
            using var dialog = new ApprovalDialog(approval, () => { });
            dialog.PerformLayout();

            Label[] labels = [.. OperationBindingTests.EnumerateLabels(dialog)];
            Label caption = labels.Single(label => label.Text == "Approval request from");
            Label name = labels.Single(label => label.Text == host);
            Assert.Equal(labels.Single(label => label.Text == "sshd").Font.FontFamily, name.Font.FontFamily);
            // The name has a line of its own instead of starting beside the caption.
            Assert.True(name.Top >= caption.Bottom);
            OperationBindingTests.AssertAllLabelsFitClientBounds(dialog);
        });
    }

    private static TrayStateMachine RunningStateMachine()
    {
        var sm = new TrayStateMachine();
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        return sm;
    }

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool EnableWindow(nint window, bool enable);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool IsWindowEnabled(nint window);
}
