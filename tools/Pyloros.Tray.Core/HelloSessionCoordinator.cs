namespace Pyloros.Tray.Core;

public enum HelloCancellationCause
{
    None = 0,
    UserRejected = 1,
    LocalTimeout = 2,
    SessionLocked = 3,
    ProxyCancelled = 4,
    Shutdown = 5,
}

public sealed class HelloSessionCoordinator : IDisposable
{
    private readonly HelloPipeChannel _channel;
    private readonly IWindowsHelloProvider _provider;
    private readonly Func<DateTimeOffset> _clock;
    private readonly string _expectedRpId;
    private readonly string _expectedOrigin;
    private readonly Action<ulong>? _onTestingEnrollment;
    private readonly Action<string>? _onProtocolError;
    private readonly Func<nint> _ownerWindowProvider;

    private readonly object _gate = new();
    private ActiveApproval? _approvedRequest;
    private bool _makeCredentialCompleted;
    private bool _assertionConsumed;
    private byte[]? _pendingEnrolledCredentialId;
    private OperationState? _activeOperation;
    private bool _disposed;

    public HelloSessionCoordinator(
        HelloPipeChannel channel,
        IWindowsHelloProvider provider,
        Func<DateTimeOffset>? clock = null,
        string expectedRpId = HelloPipeProtocol.DefaultRpId,
        string expectedOrigin = HelloPipeProtocol.DefaultOrigin,
        Action<ulong>? onTestingEnrollment = null,
        Action<string>? onProtocolError = null,
        Func<nint>? ownerWindowProvider = null)
    {
        _channel = channel ?? throw new ArgumentNullException(nameof(channel));
        _provider = provider ?? throw new ArgumentNullException(nameof(provider));
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _expectedRpId = expectedRpId ?? throw new ArgumentNullException(nameof(expectedRpId));
        _expectedOrigin = expectedOrigin ?? throw new ArgumentNullException(nameof(expectedOrigin));
        _onTestingEnrollment = onTestingEnrollment;
        _onProtocolError = onProtocolError;
        _ownerWindowProvider = ownerWindowProvider ?? (() => 0);
    }

    public byte[]? PrepareApprove(ActiveApproval approval)
    {
        ArgumentNullException.ThrowIfNull(approval);
        if (approval.Protocol != 5 || approval.Method != ApprovalMethod.Hello)
            return null;

        lock (_gate)
        {
            if (_disposed)
                return null;
            byte[]? orphan = TakeOrphanCredentialLocked();
            _approvedRequest = approval;
            _makeCredentialCompleted = false;
            _assertionConsumed = false;
            return orphan;
        }
    }

    public void CleanupCredentialOutsideLock(byte[]? credentialId) => TryDeleteSafe(credentialId);

    public async Task<bool> SendApproveAsync(
        ActiveApproval approval,
        byte[] verifiedDigestBytes,
        CancellationToken cancellationToken,
        bool prepared = false)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(verifiedDigestBytes);
        if (approval.Protocol != 5 || approval.Method != ApprovalMethod.Hello)
            return false;

        byte[]? orphanToDelete = null;
        lock (_gate)
        {
            if (_disposed)
                return false;
            if (prepared)
            {
                // U2/U4: if Reject, session lock, or terminal proxy event cleared _approvedRequest
                // before this Task.Run executed, abort without sending 0x01 HELLO_APPROVE.
                if (!ReferenceEquals(_approvedRequest, approval))
                    return false;
            }
            else
            {
                orphanToDelete = TakeOrphanCredentialLocked();
                _approvedRequest = approval;
                _makeCredentialCompleted = false;
                _assertionConsumed = false;
            }
        }
        TryDeleteSafe(orphanToDelete);

        try
        {
            await _channel.WriteFrameAsync(
                new HelloApproveFrame(approval.RequestId, verifiedDigestBytes),
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            CancelActive(approval.RequestId, HelloCancellationCause.Shutdown);
            return false;
        }
    }

    public void CancelActive(ulong requestId, HelloCancellationCause cause)
    {
        OperationState? op;
        byte[]? orphanToDelete;
        lock (_gate)
        {
            if (_approvedRequest is { } approved && (requestId == 0 || approved.RequestId == requestId))
            {
                _approvedRequest = null;
                _makeCredentialCompleted = false;
                _assertionConsumed = false;
            }
            op = _activeOperation;
            if (op is not null && (requestId == 0 || op.RequestId == requestId))
            {
                op.TrySetCause(cause);
                _activeOperation = null;
            }
            else
            {
                op = null;
            }
            orphanToDelete = TakeOrphanCredentialLocked();
        }
        op?.CancelSafe();
        TryDeleteSafe(orphanToDelete);
    }

    public void OnRequestEnded(ulong requestId, bool approved)
    {
        OperationState? op = null;
        byte[]? orphanToDelete = null;
        lock (_gate)
        {
            if (_approvedRequest is { } current && current.RequestId == requestId)
            {
                _approvedRequest = null;
                _makeCredentialCompleted = false;
                _assertionConsumed = false;
            }
            if (_activeOperation is { } running && running.RequestId == requestId)
            {
                running.TrySetCause(HelloCancellationCause.ProxyCancelled);
                op = running;
                _activeOperation = null;
            }
            if (approved)
                _pendingEnrolledCredentialId = null;
            else
                orphanToDelete = TakeOrphanCredentialLocked();
        }
        op?.CancelSafe();
        TryDeleteSafe(orphanToDelete);
    }

    public async Task RunReadLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                HelloFrame? frame = await _channel.ReadFrameAsync(cancellationToken).ConfigureAwait(false);
                if (frame is null)
                    break;

                switch (frame)
                {
                    case HelloGetAssertionFrame getAssertion:
                        _ = Task.Run(() => HandleGetAssertionAsync(getAssertion, cancellationToken), CancellationToken.None);
                        break;

                    case HelloMakeCredentialFrame makeCred:
                        _ = Task.Run(() => HandleMakeCredentialAsync(makeCred, cancellationToken), CancellationToken.None);
                        break;

                    case HelloCancelFrame cancel:
                        CancelActive(cancel.RequestId, HelloCancellationCause.ProxyCancelled);
                        break;

                    default:
                        // Proxy must never send Tray-only frame types (0x01, 0x03, 0x05).
                        _onProtocolError?.Invoke("unexpected Hello frame from proxy");
                        return;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or ObjectDisposedException)
        {
            _onProtocolError?.Invoke("Hello channel error");
        }
        finally
        {
            CancelActive(0, HelloCancellationCause.Shutdown);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
        }
        CancelActive(0, HelloCancellationCause.Shutdown);
        _channel.Dispose();
    }

    private async Task HandleMakeCredentialAsync(HelloMakeCredentialFrame frame, CancellationToken loopToken)
    {
        if (!TryBeginOperation(
            frame.RequestId,
            isMakeCredential: true,
            frame.RpId,
            frame.Origin,
            allowedCredentialId: null,
            enrollAccount: frame.Account,
            frame.RemainingMs,
            loopToken,
            out OperationState? op,
            out HelloStatus immediateFailure))
        {
            await TryWriteFrameAsync(new HelloCredentialResultFrame(frame.RequestId, immediateFailure), loopToken)
                .ConfigureAwait(false);
            return;
        }

        byte[] clientDataJson;
        try
        {
            clientDataJson = HelloPipeProtocol.BuildClientDataJson(isCreate: true, frame.Challenge, frame.Origin);
        }
        catch (ArgumentException)
        {
            CompleteOperation(op!);
            await TryWriteFrameAsync(new HelloCredentialResultFrame(frame.RequestId, HelloStatus.Error), loopToken)
                .ConfigureAwait(false);
            return;
        }

        HelloMakeCredentialOutcome outcome;
        try
        {
            var req = new HelloMakeCredentialRequest(
                frame.RpId,
                frame.Origin,
                clientDataJson,
                frame.UserHandle,
                frame.Account,
                op!.EffectiveTimeoutMs);
            outcome = await _provider.MakeCredentialAsync(req, _ownerWindowProvider(), op.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            outcome = new HelloMakeCredentialOutcome(HelloStatus.UserCancelled);
        }
        catch (Exception)
        {
            outcome = new HelloMakeCredentialOutcome(HelloStatus.Error);
        }

        HelloCancellationCause cause = CompleteOperation(op!);

        // U4/U12: if cancelled locally or by proxy, drop any late Windows Hello result (even Ok!)
        // and clean up any credential that Windows may have created right as cancellation fired.
        if (cause != HelloCancellationCause.None)
        {
            if (outcome.Status == HelloStatus.Ok && outcome.CredentialId is { Length: > 0 })
                TryDeleteSafe(outcome.CredentialId);

            if (cause is HelloCancellationCause.ProxyCancelled or HelloCancellationCause.Shutdown)
                return;

            await TryWriteFrameAsync(new HelloCredentialResultFrame(frame.RequestId, MapCauseToStatus(cause)), loopToken)
                .ConfigureAwait(false);
            return;
        }

        if (outcome.Status != HelloStatus.Ok)
        {
            await TryWriteFrameAsync(new HelloCredentialResultFrame(frame.RequestId, outcome.Status), loopToken)
                .ConfigureAwait(false);
            return;
        }

        if (outcome.CredentialId is null || outcome.AuthenticatorData is null
            || !HelloPipeProtocol.TryVerifyEmbeddedCredentialId(outcome.AuthenticatorData, outcome.CredentialId))
        {
            if (outcome.CredentialId is { Length: > 0 })
                TryDeleteSafe(outcome.CredentialId);
            await TryWriteFrameAsync(new HelloCredentialResultFrame(frame.RequestId, HelloStatus.Error), loopToken)
                .ConfigureAwait(false);
            return;
        }

        bool savedPending;
        lock (_gate)
        {
            if (_approvedRequest is { } approved && approved.RequestId == frame.RequestId)
            {
                _makeCredentialCompleted = true;
                _pendingEnrolledCredentialId = [.. outcome.CredentialId];
                savedPending = true;
            }
            else
            {
                savedPending = false;
            }
        }
        if (!savedPending)
        {
            TryDeleteSafe(outcome.CredentialId);
            return;
        }

        await TryWriteFrameAsync(
            new HelloCredentialResultFrame(frame.RequestId, HelloStatus.Ok, outcome.CredentialId, outcome.AuthenticatorData),
            loopToken).ConfigureAwait(false);
    }

    private async Task HandleGetAssertionAsync(HelloGetAssertionFrame frame, CancellationToken loopToken)
    {
        if (!TryBeginOperation(
            frame.RequestId,
            isMakeCredential: false,
            frame.RpId,
            frame.Origin,
            frame.AllowedCredentialId,
            enrollAccount: null,
            frame.RemainingMs,
            loopToken,
            out OperationState? op,
            out HelloStatus immediateFailure))
        {
            await TryWriteFrameAsync(new HelloAssertionResultFrame(frame.RequestId, immediateFailure), loopToken)
                .ConfigureAwait(false);
            return;
        }

        if (op!.IsEnrollmentPossessionTest)
            _onTestingEnrollment?.Invoke(frame.RequestId);

        byte[] clientDataJson;
        try
        {
            clientDataJson = HelloPipeProtocol.BuildClientDataJson(isCreate: false, frame.Challenge, frame.Origin);
        }
        catch (ArgumentException)
        {
            CompleteOperation(op);
            await TryWriteFrameAsync(new HelloAssertionResultFrame(frame.RequestId, HelloStatus.Error), loopToken)
                .ConfigureAwait(false);
            return;
        }

        HelloGetAssertionOutcome outcome;
        try
        {
            var req = new HelloGetAssertionRequest(
                frame.RpId,
                frame.Origin,
                clientDataJson,
                frame.AllowedCredentialId.Length > 0 ? frame.AllowedCredentialId : null,
                op.EffectiveTimeoutMs);
            outcome = await _provider.GetAssertionAsync(req, _ownerWindowProvider(), op.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            outcome = new HelloGetAssertionOutcome(HelloStatus.UserCancelled);
        }
        catch (Exception)
        {
            outcome = new HelloGetAssertionOutcome(HelloStatus.Error);
        }

        HelloCancellationCause cause = CompleteOperation(op);

        // U4/U12: always drop late completions once cancelled.
        if (cause != HelloCancellationCause.None)
        {
            if (op.IsEnrollmentPossessionTest)
                CleanupOrphanCredential();

            if (cause is HelloCancellationCause.ProxyCancelled or HelloCancellationCause.Shutdown)
                return;

            await TryWriteFrameAsync(new HelloAssertionResultFrame(frame.RequestId, MapCauseToStatus(cause)), loopToken)
                .ConfigureAwait(false);
            return;
        }

        if (outcome.Status != HelloStatus.Ok)
        {
            if (op.IsEnrollmentPossessionTest)
                CleanupOrphanCredential();
            await TryWriteFrameAsync(new HelloAssertionResultFrame(frame.RequestId, outcome.Status), loopToken)
                .ConfigureAwait(false);
            return;
        }

        if (outcome.CredentialId is null || outcome.CredentialId.Length is < 1 or > HelloPipeProtocol.MaxCredentialIdLength
            || outcome.AuthenticatorData is null || outcome.AuthenticatorData.Length < HelloPipeProtocol.MinAssertionAuthDataLength
            || outcome.Signature is null || outcome.Signature.Length is < 1 or > HelloPipeProtocol.MaxSignatureLength
            || (outcome.UserHandle is not null && outcome.UserHandle.Length > HelloPipeProtocol.MaxUserHandleLength))
        {
            if (op.IsEnrollmentPossessionTest)
                CleanupOrphanCredential();
            await TryWriteFrameAsync(new HelloAssertionResultFrame(frame.RequestId, HelloStatus.Error), loopToken)
                .ConfigureAwait(false);
            return;
        }

        await TryWriteFrameAsync(
            new HelloAssertionResultFrame(
                frame.RequestId,
                HelloStatus.Ok,
                outcome.CredentialId,
                outcome.UserHandle ?? [],
                outcome.AuthenticatorData,
                outcome.Signature),
            loopToken).ConfigureAwait(false);
    }

    private bool TryBeginOperation(
        ulong requestId,
        bool isMakeCredential,
        string rpId,
        string origin,
        byte[]? allowedCredentialId,
        string? enrollAccount,
        uint proxyRemainingMs,
        CancellationToken loopToken,
        out OperationState? operation,
        out HelloStatus failureStatus)
    {
        operation = null;
        failureStatus = HelloStatus.Error;

        if (!HelloPipeProtocol.IsPinnedRpAndOrigin(rpId, origin, _expectedRpId, _expectedOrigin))
        {
            failureStatus = HelloStatus.Error;
            return false;
        }

        if (!_provider.IsAvailable)
        {
            failureStatus = HelloStatus.NotSupportedOrNoCredential;
            return false;
        }

        lock (_gate)
        {
            if (_disposed)
            {
                failureStatus = HelloStatus.Error;
                return false;
            }

            // L2 / U2: must match the single currently approved Hello request.
            if (_approvedRequest is not { } approved || approved.RequestId != requestId)
            {
                failureStatus = HelloStatus.UserCancelled;
                return false;
            }

            if (_activeOperation is not null)
            {
                failureStatus = HelloStatus.Error;
                return false;
            }

            bool isPossessionTest = false;
            if (isMakeCredential)
            {
                if (approved.Purpose != ApprovalPurpose.Enroll
                    || _makeCredentialCompleted
                    || approved.EnrollOperation is null
                    || !string.Equals(enrollAccount, approved.EnrollOperation.Account, StringComparison.Ordinal))
                {
                    failureStatus = HelloStatus.Error;
                    return false;
                }
            }
            else
            {
                // U2 / U3: one Approve click authorizes at most one assertion prompt (auth or enroll Step 2).
                if (_assertionConsumed)
                {
                    failureStatus = HelloStatus.UserCancelled;
                    return false;
                }

                if (approved.Purpose == ApprovalPurpose.Enroll)
                {
                    // R3/R4: possession test only immediately after Step 1 MakeCredential, for the exact new credential ID.
                    if (!_makeCredentialCompleted
                        || _pendingEnrolledCredentialId is null
                        || allowedCredentialId is null
                        || !allowedCredentialId.AsSpan().SequenceEqual(_pendingEnrolledCredentialId))
                    {
                        failureStatus = HelloStatus.Error;
                        return false;
                    }
                    isPossessionTest = true;
                }
            }

            long localRemainingMs = (long)Math.Floor((approved.ExpiresAtUtc - _clock()).TotalMilliseconds);
            long effective = Math.Min(localRemainingMs, proxyRemainingMs);
            if (effective <= 0)
            {
                failureStatus = HelloStatus.Timeout;
                return false;
            }

            if (!isMakeCredential)
                _assertionConsumed = true;

            int boundedMs = (int)Math.Min(effective, 300_000);
            operation = new OperationState(requestId, isPossessionTest, boundedMs, loopToken);
            _activeOperation = operation;
            return true;
        }
    }

    private HelloCancellationCause CompleteOperation(OperationState op)
    {
        lock (_gate)
        {
            if (ReferenceEquals(_activeOperation, op))
                _activeOperation = null;
        }
        HelloCancellationCause cause = op.Cause;
        op.Dispose();
        return cause;
    }

    private void CleanupOrphanCredential()
    {
        byte[]? toDelete;
        lock (_gate)
            toDelete = TakeOrphanCredentialLocked();
        TryDeleteSafe(toDelete);
    }

    private byte[]? TakeOrphanCredentialLocked()
    {
        byte[]? credId = _pendingEnrolledCredentialId;
        _pendingEnrolledCredentialId = null;
        return credId;
    }

    private void TryDeleteSafe(byte[]? credId)
    {
        if (credId is null || credId.Length == 0)
            return;
        try
        {
            _provider.TryDeleteCredential(credId);
        }
        catch (Exception)
        {
            // Best-effort cleanup of orphaned platform credential.
        }
    }

    private async Task TryWriteFrameAsync(HelloFrame frame, CancellationToken cancellationToken)
    {
        try
        {
            await _channel.WriteFrameAsync(frame, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Channel already closed.
        }
    }

    private static HelloStatus MapCauseToStatus(HelloCancellationCause cause) =>
        cause switch
        {
            HelloCancellationCause.LocalTimeout => HelloStatus.Timeout,
            HelloCancellationCause.SessionLocked => HelloStatus.SessionLocked,
            HelloCancellationCause.UserRejected => HelloStatus.UserCancelled,
            _ => HelloStatus.Error,
        };

    private sealed class OperationState : IDisposable
    {
        private readonly CancellationTokenSource _cts;
        private readonly Timer _deadlineTimer;
        private int _cause;
        private int _disposed;

        public OperationState(ulong requestId, bool isEnrollmentPossessionTest, int effectiveTimeoutMs, CancellationToken parentToken)
        {
            RequestId = requestId;
            IsEnrollmentPossessionTest = isEnrollmentPossessionTest;
            EffectiveTimeoutMs = effectiveTimeoutMs;
            _cts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
            _deadlineTimer = new Timer(OnDeadlineElapsed, this, effectiveTimeoutMs, Timeout.Infinite);
        }

        public ulong RequestId { get; }
        public bool IsEnrollmentPossessionTest { get; }
        public int EffectiveTimeoutMs { get; }
        public CancellationToken Token => _cts.Token;
        public HelloCancellationCause Cause => (HelloCancellationCause)Volatile.Read(ref _cause);

        public bool TrySetCause(HelloCancellationCause cause) =>
            Interlocked.CompareExchange(ref _cause, (int)cause, (int)HelloCancellationCause.None) == (int)HelloCancellationCause.None;

        public void CancelSafe()
        {
            try
            {
                if (Volatile.Read(ref _disposed) == 0)
                    _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Completed concurrently.
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            _deadlineTimer.Dispose();
            _cts.Dispose();
        }

        private static void OnDeadlineElapsed(object? state)
        {
            var self = (OperationState)state!;
            if (self.TrySetCause(HelloCancellationCause.LocalTimeout))
                self.CancelSafe();
        }
    }
}
