using System.Windows.Forms;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class HelloApprovalDialogTests
{
    [Fact]
    public void HelloAuthDialogEnforcesNoInitialFocusOneSecondGuardAndNeverMentionsTpm()
    {
        RunOnStaThread(() =>
        {
            var pam = new PamOperation("sudo", "alice", "alice", "/dev/pts/3");
            Assert.True(OperationBinding.TryComputeDigestHex(pam, out string? digest));
            DateTimeOffset now = new(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);

            var approval = new ActiveApproval(
                RequestId: 1,
                ClientHost: "holzera",
                ComparisonCode: "ABCD-EFGH",
                ExpiresAtUtc: now.AddSeconds(30),
                Protocol: 5,
                Operation: pam,
                OperationDigest: digest,
                Method: ApprovalMethod.Hello,
                Purpose: ApprovalPurpose.Authenticate);

            string? approvedDigest = null;
            int approveCount = 0;
            int rejectCount = 0;

            using var dialog = new ApprovalDialog(
                approval,
                onReject: () => rejectCount++,
                onApprove: d =>
                {
                    approveCount++;
                    approvedDigest = d;
                },
                clock: () => now,
                approveGuardDuration: TimeSpan.FromSeconds(1));

            // D1 & U11: method named explicitly, zero TPM/hardware-bound/device-bound wording.
            Assert.Equal("Windows Hello", dialog.DisplayedMethod);
            Assert.Contains("Windows Hello", dialog.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("TPM", dialog.Text + " " + dialog.DisplayedActionHint, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("hardware-bound", dialog.Text + " " + dialog.DisplayedActionHint, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("device-bound", dialog.Text + " " + dialog.DisplayedActionHint, StringComparison.OrdinalIgnoreCase);

            // U1: Approve has no AcceptButton and no initial focus.
            Assert.Null(dialog.AcceptButton);
            dialog.Show();
            Application.DoEvents();
            Assert.False(dialog.ApproveButtonFocused);
            Assert.False(dialog.ApproveButtonEnabled);
            // U1: Enter/Space immediately after open is swallowed when nothing is focused.
            Assert.True(dialog.InvokeProcessCmdKeyForTest(Keys.Enter));
            Assert.True(dialog.InvokeProcessCmdKeyForTest(Keys.Space));

            // Reject via keyboard MUST remain immediately usable even during the 1-second Approve guard.
            dialog.FocusRejectForTest();
            Assert.False(dialog.InvokeProcessCmdKeyForTest(Keys.Enter));
            Assert.False(dialog.InvokeProcessCmdKeyForTest(Keys.Space));
            dialog.ActiveControl = null;

            // U9: clicking Approve at +500ms does nothing.
            now = now.AddMilliseconds(500);
            dialog.RefreshApproveGuardForTest();
            Assert.False(dialog.ApproveButtonEnabled);
            dialog.TriggerApproveForTest();
            Assert.Equal(0, approveCount);

            // After 1s guard elapses, Approve enables and fires once with verified digest (U7).
            now = now.AddMilliseconds(500);
            dialog.RefreshApproveGuardForTest();
            Assert.True(dialog.ApproveButtonEnabled);
            dialog.TriggerApproveForTest();
            Assert.Equal(1, approveCount);
            Assert.Equal(digest, approvedDigest);
            Assert.False(dialog.ApproveButtonEnabled);

            // Second trigger is ignored (single-use).
            dialog.TriggerApproveForTest();
            Assert.Equal(1, approveCount);

            dialog.UpdateHelloPhase(HelloApprovalPhase.PromptingHello);
            Assert.Contains("Windows Hello", dialog.DisplayedActionHint, StringComparison.Ordinal);

            dialog.ClearAndClose();
            Assert.Equal(0, rejectCount);
        });
    }

    [Fact]
    public void HelloEnrollmentDialogDisplaysRegistrationPurposeAndVerifiesEnrollDigest()
    {
        RunOnStaThread(() =>
        {
            var enroll = new HelloEnrollOperation("alice");
            Assert.True(OperationBinding.TryComputeEnrollDigestHex(enroll, out string? digest));
            DateTimeOffset now = new(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);

            var approval = new ActiveApproval(
                RequestId: 2,
                ClientHost: "holzera",
                ComparisonCode: "JKMN-PQRS",
                ExpiresAtUtc: now.AddSeconds(30),
                Protocol: 5,
                Operation: null,
                OperationDigest: digest,
                Method: ApprovalMethod.Hello,
                Purpose: ApprovalPurpose.Enroll,
                EnrollOperation: enroll);

            using var dialog = new ApprovalDialog(
                approval,
                onReject: () => { },
                onApprove: _ => { },
                clock: () => now);

            Assert.Equal("Windows Hello", dialog.DisplayedMethod);
            Assert.Equal("Key registration", dialog.DisplayedPurpose);
            Assert.Equal("alice", dialog.DisplayedAccount);
            Assert.Null(dialog.DisplayedService);
            Assert.True(dialog.TryComputeDisplayedOperationDigest(out string? verified));
            Assert.Equal(digest, verified);

            dialog.UpdateHelloPhase(HelloApprovalPhase.TestingEnrollment);
            Assert.Contains("second Windows Hello prompt", dialog.DisplayedActionHint, StringComparison.OrdinalIgnoreCase);

            dialog.ClearAndClose();
        });
    }

    [Fact]
    public void MapHResultAndArgumentQuotingCoverAllBranches()
    {
        Assert.Equal(HelloStatus.Ok, WindowsHelloProvider.MapHResult(0));
        Assert.Equal(HelloStatus.UserCancelled, WindowsHelloProvider.MapHResult(unchecked((int)0x80090036)));
        Assert.Equal(HelloStatus.UserCancelled, WindowsHelloProvider.MapHResult(unchecked((int)0x800704C7)));
        Assert.Equal(HelloStatus.Timeout, WindowsHelloProvider.MapHResult(unchecked((int)0x800705B4)));
        Assert.Equal(HelloStatus.NotSupportedOrNoCredential, WindowsHelloProvider.MapHResult(unchecked((int)0x80090011)));
        Assert.Equal(HelloStatus.NotSupportedOrNoCredential, WindowsHelloProvider.MapHResult(unchecked((int)0x80090029)));
        Assert.Equal(HelloStatus.NotSupportedOrNoCredential, WindowsHelloProvider.MapHResult(unchecked((int)0x80090035)));
        Assert.Equal(HelloStatus.Error, WindowsHelloProvider.MapHResult(unchecked((int)0x80004005)));

        Assert.Equal("\"\"", ConstrainedProcessLauncher.QuoteArgument(""));
        Assert.Equal("simple", ConstrainedProcessLauncher.QuoteArgument("simple"));
        Assert.Equal("\"with spaces\"", ConstrainedProcessLauncher.QuoteArgument("with spaces"));
        Assert.Equal("\"quote\\\"here\\\\\"", ConstrainedProcessLauncher.QuoteArgument("quote\"here\\"));
    }

    private static void RunOnStaThread(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception ex) { failure = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure is not null)
            throw new InvalidOperationException("STA test failed.", failure);
    }
}
