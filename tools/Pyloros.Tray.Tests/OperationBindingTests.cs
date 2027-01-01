using System.Drawing;
using System.Runtime.Versioning;
using System.Windows.Forms;
using Pyloros.Tray;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class OperationBindingTests
{
    public static TheoryData<string, string, string?, string?, string, string> SpecVectors => new()
    {
        {
            "sudo", "alice", "alice", "/dev/pts/3",
            "010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33",
            "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7"
        },
        {
            "sshd", "root", null, null,
            "01010104737368640204726f6f74",
            "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"
        },
        {
            "su", "root", "alice", null,
            "0101010273750204726f6f740305616c696365",
            "b7c0cc4cc745146ba94431f3c3fa831463d82e706fde992a3289c7599901d6c2"
        },
    };

    [Theory]
    [MemberData(nameof(SpecVectors))]
    public void EncodingAndDigestMatchPublishedTestVectors(
        string service,
        string account,
        string? requester,
        string? tty,
        string expectedCanonicalHex,
        string expectedDigestHex)
    {
        var op = new PamOperation(service, account, requester, tty);

        Assert.True(OperationBinding.TryEncode(op, out byte[] encoded));
        Assert.Equal(expectedCanonicalHex, Convert.ToHexStringLower(encoded));

        Assert.True(OperationBinding.TryComputeDigestHex(op, out string? digest));
        Assert.Equal(expectedDigestHex, digest);

        Assert.True(OperationBinding.TryVerifyDigest(op, expectedDigestHex, out string? verified));
        Assert.Equal(expectedDigestHex, verified);
    }

    [Fact]
    public void EncodingEnforcesLengthAndCharacterBoundaries()
    {
        // Minimum encoded size: 2 + (2+1) + (2+1) = 8 bytes.
        var minOp = new PamOperation("a", "b");
        Assert.True(OperationBinding.TryEncode(minOp, out byte[] minBytes));
        Assert.Equal(OperationBinding.MinEncodedLength, minBytes.Length);

        // Maximum encoded size: 2 + 3*(2+64) + (2+32) = 234 bytes, using every allowed character class.
        string allAllowed = "AZaz09._:/@+-";
        string maxService = allAllowed + new string('s', OperationBinding.MaxServiceLength - allAllowed.Length);
        string maxAccount = "aZ09_.-" + new string('a', OperationBinding.MaxAccountLength - 7);
        string maxRequester = allAllowed + new string('r', OperationBinding.MaxRequesterLength - allAllowed.Length);
        string maxTty = "/dev/pts/" + new string('t', OperationBinding.MaxTtyLength - 9);
        var maxOp = new PamOperation(maxService, maxAccount, maxRequester, maxTty);
        Assert.True(OperationBinding.TryEncode(maxOp, out byte[] maxBytes));
        Assert.Equal(OperationBinding.MaxEncodedLength, maxBytes.Length);
        Assert.True(OperationBinding.TryComputeDigestHex(maxOp, out string? maxDigest));
        Assert.True(OperationBinding.TryVerifyDigest(maxOp, maxDigest, out _));

        // Failing cases covering every character, account, and length rule.
        PamOperation?[] invalid =
        [
            null,
            new PamOperation("", "alice"),
            new PamOperation("sudo", ""),
            new PamOperation("sudo", "alice", "", null),
            new PamOperation("sudo", "alice", null, ""),
            new PamOperation(new string('s', 65), "alice"),
            new PamOperation("sudo", new string('a', 33)),
            new PamOperation("sudo", "alice", new string('r', 65), null),
            new PamOperation("sudo", "alice", null, new string('t', 65)),
            new PamOperation("sudo", ".alice"),
            new PamOperation("sudo", "-alice"),
            new PamOperation("sudo", "alice:1"),
            new PamOperation("sudo", "alice/1"),
            new PamOperation("sudo", "alice@host"),
            new PamOperation("sudo", "alice+1"),
            new PamOperation("su do", "alice"),
            new PamOperation("sudo", "alice", @"DOMAIN\alice", null),
            new PamOperation("sudo", "alice", "alice\"quote", null),
            new PamOperation("sudo", "alice", "alice&bob", null),
            new PamOperation("sudo", "alice", null, "/dev/pts/3\n"),
            new PamOperation("sudo\u007f", "alice"),
            new PamOperation("sudoé", "alice"),
        ];
        foreach (PamOperation? bad in invalid)
        {
            Assert.False(OperationBinding.TryEncode(bad, out _));
            Assert.False(OperationBinding.TryComputeDigestHex(bad, out _));
        }

        // Digest format and value checks.
        var validOp = new PamOperation("sshd", "root");
        const string validDigest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";
        Assert.False(OperationBinding.TryVerifyDigest(validOp, validDigest.ToUpperInvariant(), out _));
        Assert.False(OperationBinding.TryVerifyDigest(validOp, validDigest[..63], out _));
        Assert.False(OperationBinding.TryVerifyDigest(validOp, validDigest + "0", out _));
        Assert.False(OperationBinding.TryVerifyDigest(validOp, "0" + validDigest[1..], out _));
        Assert.False(OperationBinding.TryVerifyDigest(validOp, null, out _));
    }

    [Theory]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":"bad","op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"ssh","service":"sshd","account":"root"},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"service":"sshd","account":"root"},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","account":"root","extra":"x"},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","service":"sshd","account":"root"},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","account":"root","requester":null},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","account":"root","requester":""},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","account":"root"},"op_digest":"41DDE3DA5557B2DB3ACB9A32B4192CA428950BE3606E354808CC82F7D75D79F0"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sshd","account":"root"},"op_digest":"0000000000000000000000000000000000000000000000000000000000000000"}""")]
    [InlineData("""{"type":"requested","id":7,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"su do","account":"root"},"op_digest":"41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0"}""")]
    public void Protocol4WithUnverifiableOperationProducesRejectableCheckFailure(string jsonLine)
    {
        Assert.True(TrayProtocol.TryParseEvent(jsonLine, out ProxyEvent? parsed));
        Assert.NotNull(parsed);
        Assert.Equal(ProxyEventKind.Requested, parsed!.Kind);
        Assert.Equal(4, parsed.Protocol);
        Assert.True(parsed.OperationCheckFailed);
        Assert.Null(parsed.Operation);
        Assert.Null(parsed.OperationDigest);

        var sm = new TrayStateMachine();
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));

        StateTransition transition = sm.HandleEvent(parsed);
        Assert.Null(transition.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(7), transition.OutgoingCommand);
        Assert.Equal("Request from ws-a rejected: the operation could not be checked.", transition.UserNotice);
        Assert.Equal(
            "Request from ws-a rejected: the operation could not be checked.",
            sm.GetRecentActivity()[^1].Summary);
    }

    [Fact]
    public void StateMachineHandlesProtocol4LockExpiredTapAgainAndAckValidation()
    {
        DateTimeOffset now = new(2026, 12, 30, 21, 0, 0, TimeSpan.Zero);
        var sm = new TrayStateMachine(() => now);
        sm.MarkStarting();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));

        var op = new PamOperation("sudo", "alice", "alice", "/dev/pts/3");
        const string digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";
        var v4Req = new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 1, ClientHost: "ws-a",
            ComparisonCode: "7K3M-9QXA", RemainingMs: 15000, Protocol: 4,
            Operation: op, OperationDigest: digest);

        // 1. Incoming protocol 4 while locked -> auto-rejected, never active.
        StateTransition lockedIncoming = sm.HandleEvent(v4Req);
        Assert.Null(lockedIncoming.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(1), lockedIncoming.OutgoingCommand);

        // 2. Unlock -> active protocol 4 -> tap_again keeps approval, operation, and digest.
        sm.OnSessionUnlocked();
        StateTransition active = sm.HandleEvent(v4Req with { RequestId = 2 });
        Assert.NotNull(active.ActiveApproval);
        Assert.Equal(4, active.ActiveApproval!.Protocol);
        Assert.Equal(op, active.ActiveApproval.Operation);
        Assert.Equal(digest, active.ActiveApproval.OperationDigest);

        StateTransition tapAgain = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.TapAgain, RequestId: 2, ClientHost: "ws-a",
            Reason: "card removed during exchange", PcscStatus: "0x80100016"));
        Assert.True(tapAgain.WaitsForAnotherTap);
        Assert.Same(active.ActiveApproval, tapAgain.ActiveApproval);
        Assert.Equal(op, tapAgain.ActiveApproval!.Operation);

        // 3. Session lock during active protocol 4 -> immediately rejects and clears state.
        StateTransition lockedActive = sm.OnSessionLocked();
        Assert.Null(lockedActive.ActiveApproval);
        Assert.False(lockedActive.WaitsForAnotherTap);
        Assert.Equal(TrayCommand.Reject(2), lockedActive.OutgoingCommand);

        // 4. Expired protocol 4 -> AcknowledgeDisplayed returns null; Expired event clears active approval.
        sm.OnSessionUnlocked();
        StateTransition expReq = sm.HandleEvent(v4Req with { RequestId = 3, RemainingMs = 5000 });
        Assert.NotNull(expReq.ActiveApproval);
        now = now.AddSeconds(6);
        Assert.Null(sm.AcknowledgeDisplayed(3, digest, out StateTransition? rejectedOnExpired));
        Assert.Null(rejectedOnExpired);
        StateTransition expired = sm.HandleEvent(new ProxyEvent(ProxyEventKind.Expired, RequestId: 3, ClientHost: "ws-a"));
        Assert.Null(expired.ActiveApproval);

        // 5. AcknowledgeDisplayed with wrong or missing digest on protocol 4 -> rejects immediately!
        StateTransition badAckReq = sm.HandleEvent(v4Req with { RequestId = 4, RemainingMs = 15000 });
        Assert.NotNull(badAckReq.ActiveApproval);
        TrayCommand? badAckCmd = sm.AcknowledgeDisplayed(4, null, out StateTransition? badAckTransition);
        Assert.Equal(TrayCommand.Reject(4), badAckCmd);
        Assert.NotNull(badAckTransition);
        Assert.Null(badAckTransition!.ActiveApproval);
        Assert.Equal("Request from ws-a rejected: the operation could not be checked.", badAckTransition.UserNotice);

        // 5b. Explicit RejectUncheckedOperation clears active approval and preserves the check-failed notice.
        StateTransition uncheckedReq = sm.HandleEvent(v4Req with { RequestId = 40, RemainingMs = 15000 });
        Assert.NotNull(uncheckedReq.ActiveApproval);
        StateTransition uncheckedRejected = sm.RejectUncheckedOperation(40);
        Assert.Null(uncheckedRejected.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(40), uncheckedRejected.OutgoingCommand);
        Assert.Equal("Request from ws-a rejected: the operation could not be checked.", uncheckedRejected.UserNotice);

        // 6. AcknowledgeDisplayed with matching digest succeeds once, ignores duplicate ack.
        StateTransition goodAckReq = sm.HandleEvent(v4Req with { RequestId = 5, RemainingMs = 15000 });
        Assert.NotNull(goodAckReq.ActiveApproval);
        TrayCommand? goodAckCmd = sm.AcknowledgeDisplayed(5, digest, out StateTransition? goodAckTransition);
        Assert.Equal(TrayCommand.Displayed(5, digest), goodAckCmd);
        Assert.Null(goodAckTransition);
        Assert.Null(sm.AcknowledgeDisplayed(5, digest, out _));
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Approved, RequestId: 5, ClientHost: "ws-a"));

        // 7. AcknowledgeDisplayed with unexpected digest on protocol 3 -> rejects immediately!
        StateTransition v3Req = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 6, ClientHost: "ws-a",
            ComparisonCode: "2345-6789", RemainingMs: 15000, Protocol: 3));
        Assert.NotNull(v3Req.ActiveApproval);
        TrayCommand? v3BadAck = sm.AcknowledgeDisplayed(6, digest, out StateTransition? v3BadTransition);
        Assert.Equal(TrayCommand.Reject(6), v3BadAck);
        Assert.NotNull(v3BadTransition);
        Assert.Null(v3BadTransition!.ActiveApproval);

        // 8. Recent activity never contains operation fields or comparison codes.
        IReadOnlyList<ActivityEntry> history = sm.GetRecentActivity();
        Assert.DoesNotContain(history, e => e.Summary.Contains("sudo", StringComparison.Ordinal));
        Assert.DoesNotContain(history, e => e.Summary.Contains("alice", StringComparison.Ordinal));
        Assert.DoesNotContain(history, e => e.Summary.Contains("/dev/pts/3", StringComparison.Ordinal));
        Assert.DoesNotContain(history, e => e.Summary.Contains("7K3M-9QXA", StringComparison.Ordinal));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void ApprovalDialogRendersPlainTextVerifiesDigestAndClearsOnClose()
    {
        RunOnStaThread(() =>
        {
            // 1. All 3 spec vectors render exact plain text with UseMnemonic = false and verify digest.
            foreach (object[] row in SpecVectors)
            {
                string service = (string)row[0];
                string account = (string)row[1];
                string? requester = (string?)row[2];
                string? tty = (string?)row[3];
                string expectedDigest = (string)row[5];

                var op = new PamOperation(service, account, requester, tty);
                var approval = new ActiveApproval(
                    RequestId: 7,
                    ClientHost: "ws&a",
                    ComparisonCode: "7K3M-9QXA",
                    ExpiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(15),
                    Protocol: 4,
                    Operation: op,
                    OperationDigest: expectedDigest);

                bool rejected = false;
                using var dialog = new ApprovalDialog(approval, () => rejected = true);
                AssertAllLabelsDisableMnemonics(dialog);
                Assert.Equal("Approval request from ws&a", dialog.DisplayedClientText);
                Assert.Equal(service, dialog.DisplayedService);
                Assert.Equal(account, dialog.DisplayedAccount);
                Assert.Equal(requester, dialog.DisplayedRequester);
                Assert.Equal(tty, dialog.DisplayedTty);
                Assert.Null(dialog.DisplayedOperationNotice);
                Assert.Equal("7K3M-9QXA", dialog.DisplayedCode);

                Assert.True(dialog.TryComputeDisplayedOperationDigest(out string? computed));
                Assert.Equal(expectedDigest, computed);

                dialog.ClearAndClose();
                Assert.False(rejected);
                Assert.Equal(string.Empty, dialog.DisplayedClientText);
                Assert.Equal(string.Empty, dialog.DisplayedService);
                Assert.Equal(string.Empty, dialog.DisplayedAccount);
                Assert.Equal(string.Empty, dialog.DisplayedCode);
            }

            // 2. Maximum allowed lengths (64 / 32 / 64 / 64) render cleanly without clipping.
            var maxOp = new PamOperation(
                new string('W', OperationBinding.MaxServiceLength),
                new string('a', OperationBinding.MaxAccountLength),
                new string('R', OperationBinding.MaxRequesterLength),
                "/" + new string('T', OperationBinding.MaxTtyLength - 1));
            Assert.True(OperationBinding.TryComputeDigestHex(maxOp, out string? maxDigest));
            var maxApproval = new ActiveApproval(
                RequestId: 8,
                ClientHost: new string('h', 63) + ".example.internal",
                ComparisonCode: "7K3M-9QXA",
                ExpiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(15),
                Protocol: 4,
                Operation: maxOp,
                OperationDigest: maxDigest);

            using (var maxDialog = new ApprovalDialog(maxApproval, () => { }))
            {
                maxDialog.PerformLayout();
                AssertAllLabelsDisableMnemonics(maxDialog);
                Assert.True(maxDialog.TryComputeDisplayedOperationDigest(out string? verifiedMax));
                Assert.Equal(maxDigest, verifiedMax);
                AssertAllLabelsFitClientBounds(maxDialog);
                maxDialog.ClearAndClose();
            }

            // 3. Protocol 2 and 3 show "Operation: not stated (older client)" and null digest.
            foreach (int legacyProtocol in new[] { 2, 3 })
            {
                var legacy = new ActiveApproval(
                    RequestId: 9,
                    ClientHost: "ws-legacy",
                    ComparisonCode: "2345-6789",
                    ExpiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(15),
                    Protocol: legacyProtocol);
                using var legacyDialog = new ApprovalDialog(legacy, () => { });
                AssertAllLabelsDisableMnemonics(legacyDialog);
                Assert.Equal("Operation: not stated (older client)", legacyDialog.DisplayedOperationNotice);
                Assert.Null(legacyDialog.DisplayedService);
                Assert.True(legacyDialog.TryComputeDisplayedOperationDigest(out string? legacyDigest));
                Assert.Null(legacyDigest);
                legacyDialog.ClearAndClose();
                Assert.Equal(string.Empty, legacyDialog.DisplayedOperationNotice);
            }

            // 4. Tampered digest fails pre-Show verification on the hidden dialog without showing or invoking onReject.
            var sm = new TrayStateMachine();
            sm.MarkStarting();
            sm.OnSessionUnlocked();
            sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
            const string vec2Digest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";
            ActiveApproval validActive = sm.HandleEvent(new ProxyEvent(
                ProxyEventKind.Requested, RequestId: 10, ClientHost: "ws-a",
                ComparisonCode: "7K3M-9QXA", RemainingMs: 15000, Protocol: 4,
                Operation: new PamOperation("sshd", "root"), OperationDigest: vec2Digest)).ActiveApproval!;

            ActiveApproval tampered = validActive with { OperationDigest = new string('0', 64) };
            bool hiddenRejectedByUser = false;
            StateTransition? hiddenFailureTransition = null;
            ApprovalDialog? hiddenDialog = TrayApplicationContext.CreateVerifiedApprovalDialog(
                tampered,
                () => hiddenRejectedByUser = true,
                () => hiddenFailureTransition = sm.RejectUncheckedOperation(tampered.RequestId));
            Assert.Null(hiddenDialog);
            Assert.False(hiddenRejectedByUser);
            Assert.NotNull(hiddenFailureTransition);
            Assert.Null(hiddenFailureTransition!.ActiveApproval);
            Assert.Equal(TrayCommand.Reject(10), hiddenFailureTransition.OutgoingCommand);
            Assert.Equal("Request from ws-a rejected: the operation could not be checked.", hiddenFailureTransition.UserNotice);
            Assert.Equal(
                "Request from ws-a rejected: the operation could not be checked.",
                sm.GetRecentActivity()[^1].Summary);

            // 5. Valid dialog passes pre-Show and post-Shown verification; late failure clears, disposes, and rejects.
            ActiveApproval validActive2 = sm.HandleEvent(new ProxyEvent(
                ProxyEventKind.Requested, RequestId: 11, ClientHost: "ws-a",
                ComparisonCode: "7K3M-9QXA", RemainingMs: 15000, Protocol: 4,
                Operation: new PamOperation("sshd", "root"), OperationDigest: vec2Digest)).ActiveApproval!;
            using (ApprovalDialog? verifiedDialog = TrayApplicationContext.CreateVerifiedApprovalDialog(
                validActive2, () => { }, () => Assert.Fail("Valid dialog must pass pre-Show check.")))
            {
                Assert.NotNull(verifiedDialog);
                Assert.False(verifiedDialog!.Visible);
                string? acknowledgedDigest = null;
                Assert.True(TrayApplicationContext.VerifyShownDialog(
                    verifiedDialog,
                    d => acknowledgedDigest = d,
                    () => Assert.Fail("Valid dialog must pass post-Shown check.")));
                Assert.Equal(vec2Digest, acknowledgedDigest);
                verifiedDialog.ClearAndClose();
            }

            bool lateRejectedByUser = false;
            StateTransition? lateFailureTransition = null;
            using var lateFailDialog = new ApprovalDialog(tampered, () => lateRejectedByUser = true);
            Assert.False(TrayApplicationContext.VerifyShownDialog(
                lateFailDialog,
                _ => Assert.Fail("Tampered dialog must not acknowledge."),
                () => lateFailureTransition = sm.RejectUncheckedOperation(validActive2.RequestId)));
            Assert.True(lateFailDialog.IsDisposed);
            Assert.False(lateRejectedByUser);
            Assert.Equal(string.Empty, lateFailDialog.DisplayedService);
            Assert.Equal(string.Empty, lateFailDialog.DisplayedCode);
            Assert.NotNull(lateFailureTransition);
            Assert.Null(lateFailureTransition!.ActiveApproval);
            Assert.Equal(TrayCommand.Reject(11), lateFailureTransition.OutgoingCommand);
            Assert.Equal("Request from ws-a rejected: the operation could not be checked.", lateFailureTransition.UserNotice);
        });
    }

    [SupportedOSPlatform("windows")]
    private static void AssertAllLabelsDisableMnemonics(Control root)
    {
        foreach (Control child in root.Controls)
        {
            if (child is Label label)
                Assert.False(label.UseMnemonic, $"Label '{label.Text}' must set UseMnemonic = false.");
            AssertAllLabelsDisableMnemonics(child);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AssertAllLabelsFitClientBounds(Form form)
    {
        foreach (Label label in EnumerateLabels(form))
        {
            Rectangle boundsInForm = form.RectangleToClient(label.Parent!.RectangleToScreen(label.Bounds));
            Assert.True(boundsInForm.Right <= form.ClientSize.Width,
                $"Label '{label.Text}' overflows form width ({boundsInForm.Right} > {form.ClientSize.Width}).");
            Assert.True(boundsInForm.Bottom <= form.ClientSize.Height,
                $"Label '{label.Text}' overflows form height ({boundsInForm.Bottom} > {form.ClientSize.Height}).");
        }
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<Label> EnumerateLabels(Control root)
    {
        foreach (Control child in root.Controls)
        {
            if (child is Label label)
                yield return label;
            foreach (Label nested in EnumerateLabels(child))
                yield return nested;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void RunOnStaThread(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure is not null)
            throw new AggregateException(failure);
    }
}
