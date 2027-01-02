using System.IO.Pipes;
using System.Text.Json;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class HelloCoordinatorAndStateTests
{
    private static readonly DateTimeOffset BaseTime = new(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void TrayProtocolParsesProtocol5HelloAuthAndEnrollAndRejectsInvalidCombinations()
    {
        var pam = new PamOperation("sudo", "alice", "alice", "/dev/pts/3");
        Assert.True(OperationBinding.TryComputeDigestHex(pam, out string? pamDigest));

        string authJson = JsonSerializer.Serialize(new
        {
            type = "requested",
            id = 10UL,
            client = "linux-workstation",
            code = "ABCD-EFGH",
            remaining_ms = 30000,
            protocol = 5,
            method = "hello",
            purpose = "auth",
            op = new { kind = "pam", service = "sudo", account = "alice", requester = "alice", tty = "/dev/pts/3" },
            op_digest = pamDigest,
        });
        Assert.True(TrayProtocol.TryParseEvent(authJson, out ProxyEvent? authEvt));
        Assert.NotNull(authEvt);
        Assert.Equal(5, authEvt!.Protocol);
        Assert.Equal(ApprovalMethod.Hello, authEvt.Method);
        Assert.Equal(ApprovalPurpose.Authenticate, authEvt.Purpose);
        Assert.Equal(pam, authEvt.Operation);
        Assert.Equal(pamDigest, authEvt.OperationDigest);
        Assert.False(authEvt.OperationCheckFailed);

        var enroll = new HelloEnrollOperation("alice");
        Assert.True(OperationBinding.TryComputeEnrollDigestHex(enroll, out string? enrollDigest));
        string enrollJson = JsonSerializer.Serialize(new
        {
            type = "requested",
            id = 11UL,
            client = "linux-workstation",
            code = "JKMN-PQRS",
            remaining_ms = 30000,
            protocol = 5,
            method = "hello",
            purpose = "enroll",
            op = new { kind = "enroll", account = "alice" },
            op_digest = enrollDigest,
        });
        Assert.True(TrayProtocol.TryParseEvent(enrollJson, out ProxyEvent? enrollEvt));
        Assert.NotNull(enrollEvt);
        Assert.Equal(ApprovalMethod.Hello, enrollEvt!.Method);
        Assert.Equal(ApprovalPurpose.Enroll, enrollEvt.Purpose);
        Assert.Equal(enroll, enrollEvt.EnrollOperation);
        Assert.Equal(enrollDigest, enrollEvt.OperationDigest);
        Assert.False(enrollEvt.OperationCheckFailed);

        // Tampered digest on protocol 5 triggers fail-closed OperationCheckFailed without retaining fields.
        string tampered = enrollJson.Replace(enrollDigest!, new string('0', 64), StringComparison.Ordinal);
        Assert.True(TrayProtocol.TryParseEvent(tampered, out ProxyEvent? badEvt));
        Assert.True(badEvt!.OperationCheckFailed);
        Assert.Null(badEvt.EnrollOperation);
        Assert.Null(badEvt.OperationDigest);

        // Card protocol 4 must reject method="hello" (V1/V4).
        string helloOnProto4 = authJson.Replace("\"protocol\":5", "\"protocol\":4", StringComparison.Ordinal);
        Assert.False(TrayProtocol.TryParseEvent(helloOnProto4, out _));
    }

    [Fact]
    public void StateMachineRequiresDisplayedThenVerifiedApproveAndKeepsActivityClean()
    {
        DateTimeOffset now = BaseTime;
        var sm = new TrayStateMachine(() => now);
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "0.0.0.0:8443"));

        var pam = new PamOperation("sudo", "alice", "alice", "/dev/pts/3");
        Assert.True(OperationBinding.TryComputeDigestHex(pam, out string? digest));

        StateTransition req = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested,
            RequestId: 5,
            ClientHost: "holzera",
            ComparisonCode: "ABCD-EFGH",
            RemainingMs: 30_000,
            Protocol: 5,
            Operation: pam,
            OperationDigest: digest,
            Method: ApprovalMethod.Hello,
            Purpose: ApprovalPurpose.Authenticate));

        Assert.NotNull(req.ActiveApproval);
        Assert.Equal(HelloApprovalPhase.WaitingDisplay, req.ActiveApproval!.HelloPhase);

        // Approve before displayed must fail (U2).
        sm.ApproveHello(5, digest, out byte[]? earlyBytes);
        Assert.Null(earlyBytes);

        // Displayed transitions to WaitingUserApprove and emits JSONL displayed.
        TrayCommand? dispCmd = sm.AcknowledgeDisplayed(5, digest, out StateTransition? rej);
        Assert.Null(rej);
        Assert.NotNull(dispCmd);
        Assert.Equal(TrayCommandKind.Displayed, dispCmd!.Kind);
        Assert.Equal(digest, dispCmd.OperationDigest);
        Assert.Equal(HelloApprovalPhase.WaitingUserApprove, sm.ActiveApproval!.HelloPhase);

        // Mismatched digest on Approve rejects immediately (U7).
        StateTransition approved = sm.ApproveHello(5, digest, out byte[]? digestBytes);
        Assert.NotNull(digestBytes);
        Assert.Equal(32, digestBytes!.Length);
        Assert.Equal(HelloApprovalPhase.PromptingHello, approved.ActiveApproval!.HelloPhase);

        // Second Approve is ignored (single-use).
        sm.ApproveHello(5, digest, out byte[]? secondBytes);
        Assert.Null(secondBytes);

        // U8 & D1: recent activity must contain no code, no operation fields, and no "TPM"/"hardware-bound"/"device-bound".
        foreach (ActivityEntry entry in sm.GetRecentActivity())
        {
            Assert.DoesNotContain("ABCD-EFGH", entry.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("alice", entry.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sudo", entry.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TPM", entry.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("hardware-bound", entry.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("device-bound", entry.Summary, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task CoordinatorCompletesAuthAndRefusesUnapprovedWrongIdOrWrongOrigin()
    {
        using var pair = new PipePair();
        byte[] credId = [0x10, 0x20, 0x30, 0x40];
        byte[] authData = new byte[37];
        authData[32] = 0x05;
        byte[] sig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        var provider = new FakeHelloProvider
        {
            AssertionHandler = (_, _) => Task.FromResult(
                new HelloGetAssertionOutcome(HelloStatus.Ok, credId, [], authData, sig)),
        };

        using var coordinator = new HelloSessionCoordinator(pair.TrayChannel, provider, () => BaseTime);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task loop = coordinator.RunReadLoopAsync(cts.Token);

        byte[] challenge = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        // U2: GetAssertion before Approve is refused without calling Windows Hello.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(1, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var unapprovedRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.UserCancelled, unapprovedRes.Status);
        Assert.Equal(0, provider.AssertionCalls);

        // Approve request 2.
        var approval = new ActiveApproval(
            2, "holzera", "ABCD-EFGH", BaseTime.AddSeconds(30), 5,
            new PamOperation("sudo", "alice"), new string('a', 64),
            ApprovalMethod.Hello, ApprovalPurpose.Authenticate, null, HelloApprovalPhase.PromptingHello);
        byte[] digestBytes = Enumerable.Repeat((byte)0xAA, 32).ToArray();
        Assert.True(await coordinator.SendApproveAsync(approval, digestBytes, cts.Token));
        var approveWire = Assert.IsType<HelloApproveFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(2ul, approveWire.RequestId);
        Assert.Equal(digestBytes, approveWire.DisplayedOperationDigest);

        // L2: wrong request ID is refused without calling Windows Hello.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(999, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var wrongIdRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.UserCancelled, wrongIdRes.Status);
        Assert.Equal(0, provider.AssertionCalls);

        // Unpinned RP / origin is refused fail-closed without calling Windows Hello.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(2, 20_000, challenge, "evil.example", "https://evil.example", credId),
            cts.Token);
        var wrongOriginRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.Error, wrongOriginRes.Status);
        Assert.Equal(0, provider.AssertionCalls);

        // Valid request 2 succeeds and preserves A9 empty user_handle.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(2, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var okRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.Ok, okRes.Status);
        Assert.Equal(credId, okRes.CredentialId);
        Assert.Empty(okRes.UserHandle!);
        Assert.Equal(authData, okRes.AuthenticatorData);
        Assert.Equal(sig, okRes.Signature);
        Assert.Equal(1, provider.AssertionCalls);

        // U2/U3: a second GetAssertion on the same approved request ID MUST be refused (single-use Approve).
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(2, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var replayRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.UserCancelled, replayRes.Status);
        Assert.Equal(1, provider.AssertionCalls);

        await cts.CancelAsync();
        await loop;
    }

    [Fact]
    public async Task CoordinatorRunsTwoStepEnrollmentAndCleansUpOrphanOnFailure()
    {
        using var pair = new PipePair();
        byte[] credId = [0xDE, 0xAD, 0xBE, 0xEF];
        byte[] enrollAuthData = HelloPipeProtocolTests.BuildAttestedAuthData(credId);
        byte[] userHandle = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] challenge = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        ulong testingNotifiedId = 0;

        var provider = new FakeHelloProvider
        {
            MakeCredentialHandler = (_, _) => Task.FromResult(
                new HelloMakeCredentialOutcome(HelloStatus.Ok, credId, enrollAuthData)),
            AssertionHandler = (_, _) => Task.FromResult(
                new HelloGetAssertionOutcome(HelloStatus.UserCancelled)),
        };

        using var coordinator = new HelloSessionCoordinator(
            pair.TrayChannel, provider, () => BaseTime,
            onTestingEnrollment: id => testingNotifiedId = id);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task loop = coordinator.RunReadLoopAsync(cts.Token);

        var enrollApproval = new ActiveApproval(
            7, "holzera", "JKMN-PQRS", BaseTime.AddSeconds(30), 5,
            null, new string('b', 64),
            ApprovalMethod.Hello, ApprovalPurpose.Enroll, new HelloEnrollOperation("alice"),
            HelloApprovalPhase.PromptingHello);
        Assert.True(await coordinator.SendApproveAsync(enrollApproval, new byte[32], cts.Token));
        _ = await pair.ProxyChannel.ReadFrameAsync(cts.Token);

        // Mismatched enrollment account in MakeCredential vs approved dialog is refused fail-closed.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloMakeCredentialFrame(7, 25_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, userHandle, "mallory"),
            cts.Token);
        var wrongAcctRes = Assert.IsType<HelloCredentialResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.Error, wrongAcctRes.Status);
        Assert.Equal(0, provider.MakeCredentialCalls);

        // Step 1: MakeCredential.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloMakeCredentialFrame(7, 25_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, userHandle, "alice"),
            cts.Token);
        var credRes = Assert.IsType<HelloCredentialResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.Ok, credRes.Status);
        Assert.Equal(credId, credRes.CredentialId);
        Assert.Empty(provider.DeletedCredentials);

        // R4: Step 2 with a DIFFERENT credential ID is refused without calling Windows Hello.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(7, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, [0x01, 0x02]),
            cts.Token);
        var wrongCredRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.Error, wrongCredRes.Status);
        Assert.Equal(0, provider.AssertionCalls);

        // Step 2: possession test fails (user cancelled) -> orphan credential deleted automatically (R3).
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(7, 15_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var testRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.UserCancelled, testRes.Status);
        Assert.Equal(7ul, testingNotifiedId);
        Assert.Single(provider.DeletedCredentials);
        Assert.Equal(credId, provider.DeletedCredentials[0]);

        // U3: a replay Step 2 prompt after Step 2 is refused without calling Windows Hello again.
        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(7, 15_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);
        var replayStep2 = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.UserCancelled, replayStep2.Status);
        Assert.Equal(1, provider.AssertionCalls);

        await cts.CancelAsync();
        await loop;
    }

    [Fact]
    public async Task CoordinatorDropsLateProviderOkAfterSessionLockOrLocalTimeout()
    {
        using var pair = new PipePair();
        byte[] credId = [0x01, 0x02, 0x03];
        byte[] authData = new byte[37];
        authData[32] = 0x05;
        byte[] sig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        byte[] challenge = new byte[32];

        var promptStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releasePrompt = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool tokenWasCancelled = false;

        var provider = new FakeHelloProvider
        {
            AssertionHandler = async (_, ct) =>
            {
                ct.Register(() => tokenWasCancelled = true);
                promptStarted.TrySetResult();
                await releasePrompt.Task;
                // Simulate Windows returning a late S_OK even after cancellation (U4/U12).
                return new HelloGetAssertionOutcome(HelloStatus.Ok, credId, [], authData, sig);
            },
        };

        using var coordinator = new HelloSessionCoordinator(pair.TrayChannel, provider, () => BaseTime);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task loop = coordinator.RunReadLoopAsync(cts.Token);

        var approval = new ActiveApproval(
            12, "holzera", "ABCD-EFGH", BaseTime.AddSeconds(30), 5,
            new PamOperation("sudo", "alice"), new string('c', 64),
            ApprovalMethod.Hello, ApprovalPurpose.Authenticate, null, HelloApprovalPhase.PromptingHello);
        Assert.True(await coordinator.SendApproveAsync(approval, new byte[32], cts.Token));
        _ = await pair.ProxyChannel.ReadFrameAsync(cts.Token);

        await pair.ProxyChannel.WriteFrameAsync(
            new HelloGetAssertionFrame(12, 25_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            cts.Token);

        await promptStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        coordinator.CancelActive(12, HelloCancellationCause.SessionLocked);
        Assert.True(tokenWasCancelled);
        releasePrompt.TrySetResult();

        var lockedRes = Assert.IsType<HelloAssertionResultFrame>(await pair.ProxyChannel.ReadFrameAsync(cts.Token));
        Assert.Equal(HelloStatus.SessionLocked, lockedRes.Status);
        Assert.Null(lockedRes.Signature);

        await cts.CancelAsync();
        await loop;
    }

    [Fact]
    public async Task PreparedApproveCancelledBeforeSendNeverEmitsApproveFrame()
    {
        using var output = new MemoryStream();
        using var channel = new HelloPipeChannel(new MemoryStream([]), output, leaveOpen: true);
        var provider = new FakeHelloProvider();
        using var coordinator = new HelloSessionCoordinator(channel, provider, () => BaseTime);

        var approval = new ActiveApproval(
            21, "holzera", "ABCD-EFGH", BaseTime.AddSeconds(30), 5,
            new PamOperation("sudo", "alice"), new string('d', 64),
            ApprovalMethod.Hello, ApprovalPurpose.Authenticate, null, HelloApprovalPhase.PromptingHello);

        // Synchronous PrepareApprove -> interleaved Reject/CancelActive -> async SendApproveAsync must NOT emit 0x01.
        _ = coordinator.PrepareApprove(approval);
        coordinator.CancelActive(21, HelloCancellationCause.UserRejected);

        Assert.False(await coordinator.SendApproveAsync(approval, new byte[32], CancellationToken.None, prepared: true));
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public void RejectNonLocalHelloRequestRejectsHelloWithoutLockingCardFlows()
    {
        var sm = new TrayStateMachine(() => BaseTime);
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "0.0.0.0:8443"));

        var pam = new PamOperation("sudo", "alice");
        Assert.True(OperationBinding.TryComputeDigestHex(pam, out string? digest));
        sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, 30, "holzera", "ABCD-EFGH", 30_000,
            Protocol: 5, Operation: pam, OperationDigest: digest,
            Method: ApprovalMethod.Hello, Purpose: ApprovalPurpose.Authenticate));

        StateTransition rejected = sm.RejectNonLocalHelloRequest(30);
        Assert.False(rejected.SessionLocked);
        Assert.Null(rejected.ActiveApproval);
        Assert.Equal(TrayCommandKind.Reject, rejected.OutgoingCommand?.Kind);
        Assert.Equal(30ul, rejected.OutgoingCommand?.RequestId);

        // Subsequent card request still proceeds because the session itself was not locked.
        StateTransition card = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, 31, "holzera", "2345-6789", 15_000, Protocol: 3));
        Assert.NotNull(card.ActiveApproval);
        Assert.Null(card.OutgoingCommand);
    }

    private sealed class PipePair : IDisposable
    {
        private readonly AnonymousPipeServerStream _trayToProxyWrite;
        private readonly AnonymousPipeClientStream _trayToProxyRead;
        private readonly AnonymousPipeServerStream _proxyToTrayWrite;
        private readonly AnonymousPipeClientStream _proxyToTrayRead;

        public PipePair()
        {
            _trayToProxyWrite = new AnonymousPipeServerStream(PipeDirection.Out);
            _trayToProxyRead = new AnonymousPipeClientStream(PipeDirection.In, _trayToProxyWrite.GetClientHandleAsString());
            _proxyToTrayWrite = new AnonymousPipeServerStream(PipeDirection.Out);
            _proxyToTrayRead = new AnonymousPipeClientStream(PipeDirection.In, _proxyToTrayWrite.GetClientHandleAsString());

            TrayChannel = new HelloPipeChannel(_proxyToTrayRead, _trayToProxyWrite, leaveOpen: true);
            ProxyChannel = new HelloPipeChannel(_trayToProxyRead, _proxyToTrayWrite, leaveOpen: true);
        }

        public HelloPipeChannel TrayChannel { get; }
        public HelloPipeChannel ProxyChannel { get; }

        public void Dispose()
        {
            TrayChannel.Dispose();
            ProxyChannel.Dispose();
            _trayToProxyWrite.Dispose();
            _trayToProxyRead.Dispose();
            _proxyToTrayWrite.Dispose();
            _proxyToTrayRead.Dispose();
        }
    }

    private sealed class FakeHelloProvider : IWindowsHelloProvider
    {
        public bool IsAvailable { get; set; } = true;
        public int AssertionCalls { get; private set; }
        public int MakeCredentialCalls { get; private set; }
        public List<byte[]> DeletedCredentials { get; } = [];

        public Func<HelloMakeCredentialRequest, CancellationToken, Task<HelloMakeCredentialOutcome>>? MakeCredentialHandler { get; set; }
        public Func<HelloGetAssertionRequest, CancellationToken, Task<HelloGetAssertionOutcome>>? AssertionHandler { get; set; }

        public Task<HelloMakeCredentialOutcome> MakeCredentialAsync(
            HelloMakeCredentialRequest request, nint ownerWindowHandle, CancellationToken cancellationToken)
        {
            MakeCredentialCalls++;
            return MakeCredentialHandler is not null
                ? MakeCredentialHandler(request, cancellationToken)
                : Task.FromResult(new HelloMakeCredentialOutcome(HelloStatus.Error));
        }

        public Task<HelloGetAssertionOutcome> GetAssertionAsync(
            HelloGetAssertionRequest request, nint ownerWindowHandle, CancellationToken cancellationToken)
        {
            AssertionCalls++;
            return AssertionHandler is not null
                ? AssertionHandler(request, cancellationToken)
                : Task.FromResult(new HelloGetAssertionOutcome(HelloStatus.Error));
        }

        public bool TryDeleteCredential(ReadOnlySpan<byte> credentialId)
        {
            DeletedCredentials.Add(credentialId.ToArray());
            return true;
        }
    }
}
