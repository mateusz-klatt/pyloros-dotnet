using System.Globalization;

namespace Pyloros.Tray.Core;

public enum ProxyStatus
{
    Stopped,
    Starting,
    Running,
    Error,
}

public enum HelloApprovalPhase
{
    WaitingDisplay,
    WaitingUserApprove,
    PromptingHello,
    TestingEnrollment,
}

public sealed record ActiveApproval(
    ulong RequestId,
    string ClientHost,
    string ComparisonCode,
    DateTimeOffset ExpiresAtUtc,
    int Protocol = 3,
    PamOperation? Operation = null,
    string? OperationDigest = null,
    ApprovalMethod Method = ApprovalMethod.Card,
    ApprovalPurpose Purpose = ApprovalPurpose.Authenticate,
    HelloEnrollOperation? EnrollOperation = null,
    HelloApprovalPhase HelloPhase = HelloApprovalPhase.WaitingDisplay);

public sealed record ActivityEntry(
    DateTimeOffset TimestampUtc,
    string Summary);

public sealed record StateTransition(
    ProxyStatus Status,
    bool SessionLocked,
    ActiveApproval? ActiveApproval,
    string? ListenAddress,
    string? LastError,
    TrayCommand? OutgoingCommand,
    bool WaitsForAnotherTap = false,
    string? UserNotice = null);

public sealed class TrayStateMachine
{
    public const int MaxHistoryEntries = 20;

    private readonly Func<DateTimeOffset> _clock;
    private readonly Queue<ActivityEntry> _history = new();
    private ProxyStatus _status = ProxyStatus.Stopped;
    private bool _sessionLocked = true;
    private ulong _displayedRequestId;
    private bool _waitsForAnotherTap;
    private ActiveApproval? _activeApproval;
    private string? _listenAddress;
    private string? _lastError;

    public TrayStateMachine(Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public ProxyStatus Status => _status;
    public bool SessionLocked => _sessionLocked;
    public ActiveApproval? ActiveApproval => _activeApproval;
    public string? ListenAddress => _listenAddress;
    public string? LastError => _lastError;

    public IReadOnlyList<ActivityEntry> GetRecentActivity() => [.. _history];

    public static IReadOnlyList<string> FormatRecentActivity(
        IReadOnlyList<ActivityEntry> entries,
        TimeZoneInfo? timeZone = null,
        DateTimeOffset? referenceTimeUtc = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count == 0)
            return [];

        TimeZoneInfo tz = timeZone ?? TimeZoneInfo.Local;
        DateTime referenceDate = TimeZoneInfo.ConvertTime(
            referenceTimeUtc ?? entries[^1].TimestampUtc, tz).Date;
        var lines = new List<string>(entries.Count);
        for (int i = entries.Count - 1; i >= 0; i--)
        {
            DateTimeOffset local = TimeZoneInfo.ConvertTime(entries[i].TimestampUtc, tz);
            string stamp = local.Date == referenceDate
                ? local.ToString("HH:mm:ss", CultureInfo.InvariantCulture)
                : local.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            lines.Add($"{stamp}  {entries[i].Summary}");
        }
        return lines;
    }

    internal StateTransition GetState() => Snapshot(null);

    public StateTransition MarkStarting()
    {
        _status = ProxyStatus.Starting;
        _listenAddress = null;
        _lastError = null;
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        Record("Starting proxy...");
        return Snapshot(null);
    }

    public StateTransition MarkStopped(string? reason = null)
    {
        _status = reason is null ? ProxyStatus.Stopped : ProxyStatus.Error;
        _listenAddress = null;
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        _lastError = reason;
        Record(reason is null ? "Proxy stopped." : $"Proxy stopped ({reason}).");
        return Snapshot(null);
    }

    public StateTransition OnSessionLocked()
    {
        _sessionLocked = true;
        TrayCommand? command = null;
        if (_activeApproval is { } active)
        {
            command = TrayCommand.Reject(active.RequestId);
            _activeApproval = null;
            _displayedRequestId = 0;
            _waitsForAnotherTap = false;
            Record($"Auto-rejected active request from {active.ClientHost} (session locked).");
        }
        else
        {
            Record("Session locked; incoming requests will be rejected.");
        }
        return Snapshot(command);
    }

    public StateTransition OnSessionUnlocked()
    {
        _sessionLocked = false;
        Record("Session unlocked.");
        return Snapshot(null);
    }

    public StateTransition RejectRequest(ulong requestId)
    {
        if (_activeApproval is not { } active || active.RequestId != requestId)
            return Snapshot(null);
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        Record($"Rejected request from {active.ClientHost}.");
        return Snapshot(TrayCommand.Reject(active.RequestId));
    }

    /// <summary>Rejects a request whose dialog Windows covered, for example with a UAC prompt.</summary>
    public StateTransition RejectHiddenRequest(ulong requestId)
    {
        if (_activeApproval is not { } active || active.RequestId != requestId)
            return Snapshot(null);
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        string notice = $"Request from {active.ClientHost} rejected: a Windows security screen covered it.";
        Record(notice);
        return Snapshot(TrayCommand.Reject(active.RequestId), userNotice: notice);
    }

    /// <summary>Rejects a Windows Hello request in a remote (RDP) or non-console session (U5) without locking card flows.</summary>
    public StateTransition RejectNonLocalHelloRequest(ulong requestId)
    {
        if (_activeApproval is not { } active || active.RequestId != requestId)
            return Snapshot(null);
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        string notice = $"Windows Hello request from {active.ClientHost} rejected: requires a local Windows console session.";
        Record(notice);
        return Snapshot(TrayCommand.Reject(active.RequestId), userNotice: notice);
    }

    public StateTransition RejectUncheckedOperation(ulong requestId)
    {
        if (_activeApproval is not { } active || active.RequestId != requestId)
            return Snapshot(null);
        _ = RejectUncheckedActive(active, out StateTransition rejectedTransition);
        return rejectedTransition;
    }

    internal TrayCommand? AcknowledgeDisplayed(
        ulong requestId,
        string? displayedOperationDigest,
        out StateTransition? rejectedTransition)
    {
        rejectedTransition = null;
        if (_sessionLocked || _status != ProxyStatus.Running
            || _activeApproval is not { } active || active.RequestId != requestId
            || _displayedRequestId == requestId || active.ExpiresAtUtc <= _clock())
        {
            return null;
        }

        if (active.Protocol == 4)
        {
            if (active.Operation is null
                || active.OperationDigest is null
                || !OperationBinding.TryVerifyDigest(active.Operation, displayedOperationDigest, out string? verified)
                || !OperationBinding.FixedTimeEqualsAscii(verified!, active.OperationDigest))
            {
                return RejectUncheckedActive(active, out rejectedTransition);
            }

            _displayedRequestId = requestId;
            return TrayCommand.Displayed(requestId, verified);
        }

        if (active.Protocol == 5 && active.Method == ApprovalMethod.Hello)
        {
            if (!TryVerifyActiveHelloDigest(active, displayedOperationDigest, out string? verified))
                return RejectUncheckedActive(active, out rejectedTransition);

            _displayedRequestId = requestId;
            _activeApproval = active with { HelloPhase = HelloApprovalPhase.WaitingUserApprove };
            return TrayCommand.Displayed(requestId, verified);
        }

        if (displayedOperationDigest is not null || active.Operation is not null || active.OperationDigest is not null)
            return RejectUncheckedActive(active, out rejectedTransition);

        _displayedRequestId = requestId;
        return TrayCommand.Displayed(requestId);
    }

    public StateTransition ApproveHello(
        ulong requestId,
        string? displayedOperationDigest,
        out byte[]? verifiedDigestBytes)
    {
        verifiedDigestBytes = null;
        if (_sessionLocked || _status != ProxyStatus.Running
            || _activeApproval is not { } active || active.RequestId != requestId
            || active.Protocol != 5 || active.Method != ApprovalMethod.Hello
            || _displayedRequestId != requestId
            || active.HelloPhase != HelloApprovalPhase.WaitingUserApprove
            || active.ExpiresAtUtc <= _clock())
        {
            return Snapshot(null);
        }

        if (!TryVerifyActiveHelloDigest(active, displayedOperationDigest, out string? verified)
            || !OperationBinding.TryDecodeDigestHex(verified, out byte[] digestBytes))
        {
            _ = RejectUncheckedActive(active, out StateTransition rejectedTransition);
            return rejectedTransition;
        }

        _activeApproval = active with { HelloPhase = HelloApprovalPhase.PromptingHello };
        verifiedDigestBytes = digestBytes;
        Record(active.Purpose == ApprovalPurpose.Enroll
            ? $"Approved Windows Hello key registration for {active.ClientHost}."
            : $"Approved Windows Hello prompt for {active.ClientHost}.");
        return Snapshot(null);
    }

    public StateTransition MarkHelloTestingEnrollment(ulong requestId)
    {
        if (_activeApproval is { } active
            && active.RequestId == requestId
            && active.Method == ApprovalMethod.Hello
            && active.Purpose == ApprovalPurpose.Enroll
            && active.HelloPhase == HelloApprovalPhase.PromptingHello)
        {
            _activeApproval = active with { HelloPhase = HelloApprovalPhase.TestingEnrollment };
            Record($"Testing new Windows Hello key for {active.ClientHost}.");
        }
        return Snapshot(null);
    }

    private static bool TryVerifyActiveHelloDigest(
        ActiveApproval active,
        string? displayedOperationDigest,
        out string? verified)
    {
        verified = null;
        if (active.OperationDigest is null)
            return false;

        if (active.Purpose == ApprovalPurpose.Authenticate)
        {
            return active.Operation is not null
                && OperationBinding.TryVerifyDigest(active.Operation, displayedOperationDigest, out verified)
                && OperationBinding.FixedTimeEqualsAscii(verified!, active.OperationDigest);
        }

        if (active.Purpose == ApprovalPurpose.Enroll)
        {
            return active.EnrollOperation is not null
                && OperationBinding.TryVerifyEnrollDigest(active.EnrollOperation, displayedOperationDigest, out verified)
                && OperationBinding.FixedTimeEqualsAscii(verified!, active.OperationDigest);
        }

        return false;
    }

    public StateTransition HandleEvent(ProxyEvent proxyEvent)
    {
        ArgumentNullException.ThrowIfNull(proxyEvent);
        switch (proxyEvent.Kind)
        {
            case ProxyEventKind.Ready:
                _status = ProxyStatus.Running;
                _listenAddress = proxyEvent.ListenAddress;
                _lastError = null;
                Record($"Proxy listening on {proxyEvent.ListenAddress}.");
                return Snapshot(null);

            case ProxyEventKind.Requested:
                if (_status != ProxyStatus.Running)
                    return Snapshot(TrayCommand.Reject(proxyEvent.RequestId));
                // The proxy serves one request at a time. A new one means that the previous one is over,
                // even if its final event is still on the way.
                _activeApproval = null;
                _displayedRequestId = 0;
                _waitsForAnotherTap = false;
                if (!TryValidateRequestedOperation(
                    proxyEvent, out PamOperation? operation, out HelloEnrollOperation? enrollOp, out string? verifiedDigest))
                {
                    string notice = FormatOperationCheckFailedNotice(proxyEvent.ClientHost!);
                    Record(notice);
                    return Snapshot(TrayCommand.Reject(proxyEvent.RequestId), userNotice: notice);
                }
                if (_sessionLocked)
                {
                    Record($"Auto-rejected request from {proxyEvent.ClientHost} while session locked.");
                    return Snapshot(TrayCommand.Reject(proxyEvent.RequestId));
                }
                _activeApproval = new ActiveApproval(
                    proxyEvent.RequestId,
                    proxyEvent.ClientHost!,
                    proxyEvent.ComparisonCode!,
                    _clock().AddMilliseconds(proxyEvent.RemainingMs),
                    proxyEvent.Protocol,
                    operation,
                    verifiedDigest,
                    proxyEvent.Method,
                    proxyEvent.Purpose,
                    enrollOp,
                    HelloApprovalPhase.WaitingDisplay);
                // Omit operation fields, codes and identifiers from recent activity history (U8, D1).
                Record(proxyEvent.Method == ApprovalMethod.Hello
                    ? (proxyEvent.Purpose == ApprovalPurpose.Enroll
                        ? $"Windows Hello key registration requested by {proxyEvent.ClientHost}."
                        : $"Windows Hello approval requested by {proxyEvent.ClientHost}.")
                    : $"Approval requested by {proxyEvent.ClientHost}.");
                return Snapshot(null);

            case ProxyEventKind.Approved:
            case ProxyEventKind.Rejected:
            case ProxyEventKind.Expired:
            case ProxyEventKind.Failed:
                if (_activeApproval is { } current && current.RequestId == proxyEvent.RequestId)
                {
                    _activeApproval = null;
                    _displayedRequestId = 0;
                    _waitsForAnotherTap = false;
                }
                Record($"{proxyEvent.Kind} for {proxyEvent.ClientHost}{FormatReason(proxyEvent)}.");
                return Snapshot(null);

            case ProxyEventKind.TapAgain:
                // The request stays active with the same code and deadline. The approval object must
                // stay the same too, because the open dialog uses it to reject the request.
                if (_activeApproval is { } waiting && waiting.RequestId == proxyEvent.RequestId)
                {
                    _waitsForAnotherTap = true;
                    Record($"Waiting for another tap for {proxyEvent.ClientHost}{FormatReason(proxyEvent)}.");
                }
                return Snapshot(null);

            case ProxyEventKind.Busy:
                Record($"Busy: refused concurrent request from {proxyEvent.ClientHost}.");
                return Snapshot(null);

            default:
                return Snapshot(null);
        }
    }

    private static bool TryValidateRequestedOperation(
        ProxyEvent proxyEvent,
        out PamOperation? operation,
        out HelloEnrollOperation? enrollOperation,
        out string? verifiedDigest)
    {
        operation = null;
        enrollOperation = null;
        verifiedDigest = null;
        if (proxyEvent.OperationCheckFailed)
            return false;

        if (proxyEvent.Protocol is 2 or 3)
        {
            return proxyEvent.Method == ApprovalMethod.Card
                && proxyEvent.Operation is null
                && proxyEvent.EnrollOperation is null
                && proxyEvent.OperationDigest is null;
        }

        if (proxyEvent.Protocol == 4)
        {
            if (proxyEvent.Method != ApprovalMethod.Card || proxyEvent.EnrollOperation is not null)
                return false;
            if (!OperationBinding.TryVerifyDigest(proxyEvent.Operation, proxyEvent.OperationDigest, out verifiedDigest))
                return false;
            operation = proxyEvent.Operation;
            return true;
        }

        if (proxyEvent.Protocol == 5 && proxyEvent.Method == ApprovalMethod.Hello)
        {
            if (proxyEvent.Purpose == ApprovalPurpose.Authenticate)
            {
                if (proxyEvent.EnrollOperation is not null)
                    return false;
                if (!OperationBinding.TryVerifyDigest(proxyEvent.Operation, proxyEvent.OperationDigest, out verifiedDigest))
                    return false;
                operation = proxyEvent.Operation;
                return true;
            }

            if (proxyEvent.Purpose == ApprovalPurpose.Enroll)
            {
                if (proxyEvent.Operation is not null)
                    return false;
                if (!OperationBinding.TryVerifyEnrollDigest(proxyEvent.EnrollOperation, proxyEvent.OperationDigest, out verifiedDigest))
                    return false;
                enrollOperation = proxyEvent.EnrollOperation;
                return true;
            }
        }

        return false;
    }

    private TrayCommand RejectUncheckedActive(ActiveApproval active, out StateTransition rejectedTransition)
    {
        _activeApproval = null;
        _displayedRequestId = 0;
        _waitsForAnotherTap = false;
        string notice = FormatOperationCheckFailedNotice(active.ClientHost);
        Record(notice);
        TrayCommand command = TrayCommand.Reject(active.RequestId);
        rejectedTransition = Snapshot(command, userNotice: notice);
        return command;
    }

    private static string FormatOperationCheckFailedNotice(string clientHost) =>
        $"Request from {clientHost} rejected: the operation could not be checked.";

    private static string FormatReason(ProxyEvent proxyEvent)
    {
        string status = proxyEvent.PcscStatus is null ? string.Empty : $", PC/SC {proxyEvent.PcscStatus}";
        return proxyEvent.Reason is null ? string.Empty : $" ({proxyEvent.Reason}{status})";
    }

    private void Record(string summary)
    {
        // Never persist comparison codes, operation fields, keys, challenges, or proofs in activity history.
        if (_history.Count >= MaxHistoryEntries)
            _history.Dequeue();
        _history.Enqueue(new ActivityEntry(_clock(), summary));
    }

    private StateTransition Snapshot(TrayCommand? outgoingCommand, string? userNotice = null) =>
        new(_status, _sessionLocked, _activeApproval, _listenAddress, _lastError, outgoingCommand,
            _waitsForAnotherTap && _activeApproval is not null, userNotice);
}
