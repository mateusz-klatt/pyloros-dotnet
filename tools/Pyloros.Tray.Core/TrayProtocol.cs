using System.Text.Json;

namespace Pyloros.Tray.Core;

public enum ProxyEventKind
{
    Ready,
    Requested,
    Approved,
    Rejected,
    Expired,
    Failed,
    Busy,
    TapAgain,
}

public enum ApprovalMethod
{
    Card,
    Hello,
}

public enum ApprovalPurpose
{
    Authenticate,
    Enroll,
}

public sealed record ProxyEvent(
    ProxyEventKind Kind,
    ulong RequestId = 0,
    string? ClientHost = null,
    string? ComparisonCode = null,
    long RemainingMs = 0,
    string? ListenAddress = null,
    string? Reason = null,
    string? PcscStatus = null,
    int Protocol = 0,
    PamOperation? Operation = null,
    string? OperationDigest = null,
    bool OperationCheckFailed = false,
    ApprovalMethod Method = ApprovalMethod.Card,
    ApprovalPurpose Purpose = ApprovalPurpose.Authenticate,
    HelloEnrollOperation? EnrollOperation = null);

public enum TrayCommandKind
{
    Displayed,
    Reject,
    Shutdown,
}

public sealed record TrayCommand(
    TrayCommandKind Kind,
    ulong RequestId = 0,
    string? OperationDigest = null)
{
    public static TrayCommand Displayed(ulong requestId, string? operationDigest = null) =>
        new(TrayCommandKind.Displayed, requestId, operationDigest);

    public static TrayCommand Reject(ulong requestId) => new(TrayCommandKind.Reject, requestId);
    public static TrayCommand Shutdown() => new(TrayCommandKind.Shutdown);
}

public static class TrayProtocol
{
    public const int MaxLineLength = 4096;
    private const string CrockfordBase32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private static readonly JsonDocumentOptions ParseOptions = new()
    {
        MaxDepth = 8,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
    };

    public static bool TryParseEvent(string? line, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (string.IsNullOrWhiteSpace(line) || line.Length > MaxLineLength)
            return false;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(line, ParseOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return false;
            if (!TryGetNonEmptyString(root, "type", 32, out string? type))
                return false;

            return type switch
            {
                "ready" => TryParseReady(root, out proxyEvent),
                "requested" => TryParseRequested(root, out proxyEvent),
                "approved" => TryParseTerminal(root, ProxyEventKind.Approved, out proxyEvent),
                "rejected" => TryParseTerminal(root, ProxyEventKind.Rejected, out proxyEvent),
                "expired" => TryParseTerminal(root, ProxyEventKind.Expired, out proxyEvent),
                "failed" => TryParseWithReason(root, ProxyEventKind.Failed, out proxyEvent),
                "tap_again" => TryParseWithReason(root, ProxyEventKind.TapAgain, out proxyEvent),
                "busy" => TryParseBusy(root, out proxyEvent),
                _ => false,
            };
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // GetString throws InvalidOperationException for an unpaired surrogate escape.
            return false;
        }
    }

    public static string FormatCommand(TrayCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        using var stream = new MemoryStream(128);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            switch (command.Kind)
            {
                case TrayCommandKind.Displayed:
                    if (command.RequestId == 0)
                        throw new ArgumentOutOfRangeException(nameof(command), "Approval command requires a non-zero request ID.");
                    if (command.OperationDigest is not null
                        && !OperationBinding.IsLowercaseHex(command.OperationDigest, OperationBinding.DigestHexLength))
                    {
                        throw new ArgumentException("Operation digest must be 64 lowercase hexadecimal characters.", nameof(command));
                    }
                    // The proxy parses displayed commands strictly in type, id, op_digest order.
                    writer.WriteString("type", "displayed");
                    writer.WriteNumber("id", command.RequestId);
                    if (command.OperationDigest is not null)
                        writer.WriteString("op_digest", command.OperationDigest);
                    break;

                case TrayCommandKind.Reject:
                    if (command.RequestId == 0)
                        throw new ArgumentOutOfRangeException(nameof(command), "Approval command requires a non-zero request ID.");
                    if (command.OperationDigest is not null)
                        throw new ArgumentException("Reject command must not carry an operation digest.", nameof(command));
                    writer.WriteString("type", "reject");
                    writer.WriteNumber("id", command.RequestId);
                    break;

                case TrayCommandKind.Shutdown:
                    if (command.OperationDigest is not null)
                        throw new ArgumentException("Shutdown command must not carry an operation digest.", nameof(command));
                    writer.WriteString("type", "shutdown");
                    break;

                default:
                    throw new ArgumentOutOfRangeException(nameof(command), "Unsupported tray command.");
            }
            writer.WriteEndObject();
        }
        return System.Text.Encoding.UTF8.GetString(stream.ToArray());
    }

    public static bool IsValidComparisonCode(string? code)
    {
        if (code is null || code.Length != 9 || code[4] != '-')
            return false;
        for (int i = 0; i < code.Length; i++)
        {
            if (i != 4 && !CrockfordBase32.Contains(code[i]))
                return false;
        }
        return true;
    }

    public static bool IsSafeDisplayText(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
            return false;
        foreach (char ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
                return false;
        }
        return true;
    }

    private static bool TryParseReady(JsonElement root, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (!TryGetNonEmptyString(root, "listen", 260, out string? listen))
            return false;
        proxyEvent = new ProxyEvent(ProxyEventKind.Ready, ListenAddress: listen);
        return true;
    }

    private static bool TryParseRequested(JsonElement root, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (HasDuplicateProperty(root))
            return false;
        if (!TryGetPositiveUInt64(root, "id", out ulong id)
            || !TryGetNonEmptyString(root, "client", ProxyConfigText.MaxClientNameLength, out string? client)
            || !TryGetNonEmptyString(root, "code", 9, out string? code)
            || !IsValidComparisonCode(code)
            || !TryGetPositiveInt64(root, "remaining_ms", out long remainingMs)
            || !TryGetProtocolVersion(root, out int protocol))
        {
            return false;
        }

        long boundedRemaining = Math.Min(remainingMs, 300_000);
        if (protocol is 2 or 3)
        {
            if (root.TryGetProperty("op", out _) || root.TryGetProperty("op_digest", out _)
                || root.TryGetProperty("purpose", out _)
                || !TryValidateCardMethodField(root))
            {
                return false;
            }
            proxyEvent = new ProxyEvent(
                ProxyEventKind.Requested,
                RequestId: id,
                ClientHost: client,
                ComparisonCode: code,
                RemainingMs: boundedRemaining,
                Protocol: protocol);
            return true;
        }

        if (protocol == 4)
        {
            if (root.TryGetProperty("purpose", out _) || !TryValidateCardMethodField(root))
                return false;

            if (TryVerifyProtocol4Operation(root, out PamOperation? operation, out string? verifiedDigest))
            {
                proxyEvent = new ProxyEvent(
                    ProxyEventKind.Requested,
                    RequestId: id,
                    ClientHost: client,
                    ComparisonCode: code,
                    RemainingMs: boundedRemaining,
                    Protocol: 4,
                    Operation: operation,
                    OperationDigest: verifiedDigest);
                return true;
            }

            // Never retain unverified operation fields; the state machine will immediately reject
            // the request without displaying anything from it.
            proxyEvent = new ProxyEvent(
                ProxyEventKind.Requested,
                RequestId: id,
                ClientHost: client,
                ComparisonCode: code,
                RemainingMs: boundedRemaining,
                Protocol: 4,
                OperationCheckFailed: true);
            return true;
        }

        // Protocol 5: native Windows Hello approval or enrollment.
        if (!TryGetNonEmptyString(root, "method", 16, out string? method)
            || !string.Equals(method, "hello", StringComparison.Ordinal)
            || !TryGetNonEmptyString(root, "purpose", 16, out string? purposeText))
        {
            return false;
        }

        if (string.Equals(purposeText, "auth", StringComparison.Ordinal))
        {
            if (TryVerifyProtocol4Operation(root, out PamOperation? operation, out string? verifiedDigest))
            {
                proxyEvent = new ProxyEvent(
                    ProxyEventKind.Requested,
                    RequestId: id,
                    ClientHost: client,
                    ComparisonCode: code,
                    RemainingMs: boundedRemaining,
                    Protocol: 5,
                    Operation: operation,
                    OperationDigest: verifiedDigest,
                    Method: ApprovalMethod.Hello,
                    Purpose: ApprovalPurpose.Authenticate);
                return true;
            }

            proxyEvent = new ProxyEvent(
                ProxyEventKind.Requested,
                RequestId: id,
                ClientHost: client,
                ComparisonCode: code,
                RemainingMs: boundedRemaining,
                Protocol: 5,
                OperationCheckFailed: true,
                Method: ApprovalMethod.Hello,
                Purpose: ApprovalPurpose.Authenticate);
            return true;
        }

        if (string.Equals(purposeText, "enroll", StringComparison.Ordinal))
        {
            if (TryVerifyEnrollOperation(root, out HelloEnrollOperation? enrollOp, out string? verifiedDigest))
            {
                proxyEvent = new ProxyEvent(
                    ProxyEventKind.Requested,
                    RequestId: id,
                    ClientHost: client,
                    ComparisonCode: code,
                    RemainingMs: boundedRemaining,
                    Protocol: 5,
                    OperationDigest: verifiedDigest,
                    Method: ApprovalMethod.Hello,
                    Purpose: ApprovalPurpose.Enroll,
                    EnrollOperation: enrollOp);
                return true;
            }

            proxyEvent = new ProxyEvent(
                ProxyEventKind.Requested,
                RequestId: id,
                ClientHost: client,
                ComparisonCode: code,
                RemainingMs: boundedRemaining,
                Protocol: 5,
                OperationCheckFailed: true,
                Method: ApprovalMethod.Hello,
                Purpose: ApprovalPurpose.Enroll);
            return true;
        }

        return false;
    }

    private static bool TryValidateCardMethodField(JsonElement root)
    {
        if (!root.TryGetProperty("method", out JsonElement methodElement))
            return true;
        return methodElement.ValueKind == JsonValueKind.String
            && string.Equals(methodElement.GetString(), "card", StringComparison.Ordinal);
    }

    private static bool TryVerifyEnrollOperation(
        JsonElement root,
        out HelloEnrollOperation? operation,
        out string? verifiedDigest)
    {
        operation = null;
        verifiedDigest = null;

        if (!root.TryGetProperty("op", out JsonElement opElement) || opElement.ValueKind != JsonValueKind.Object)
            return false;
        if (!root.TryGetProperty("op_digest", out JsonElement digestElement)
            || digestElement.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string? expectedDigest = digestElement.GetString();
        if (!OperationBinding.IsLowercaseHex(expectedDigest, OperationBinding.DigestHexLength))
            return false;

        string? kind = null;
        string? account = null;
        bool seenKind = false;
        bool seenAccount = false;

        foreach (JsonProperty property in opElement.EnumerateObject())
        {
            if (property.Value.ValueKind != JsonValueKind.String)
                return false;
            string? value = property.Value.GetString();
            if (value is null)
                return false;

            switch (property.Name)
            {
                case "kind":
                    if (seenKind) return false;
                    seenKind = true;
                    kind = value;
                    break;
                case "account":
                    if (seenAccount) return false;
                    seenAccount = true;
                    account = value;
                    break;
                default:
                    return false;
            }
        }

        if (!seenKind || !string.Equals(kind, "enroll", StringComparison.Ordinal)
            || !seenAccount || account is null)
        {
            return false;
        }

        var candidate = new HelloEnrollOperation(account);
        if (!OperationBinding.TryVerifyEnrollDigest(candidate, expectedDigest, out verifiedDigest))
            return false;

        operation = candidate;
        return true;
    }

    private static bool TryVerifyProtocol4Operation(
        JsonElement root,
        out PamOperation? operation,
        out string? verifiedDigest)
    {
        operation = null;
        verifiedDigest = null;

        if (!root.TryGetProperty("op", out JsonElement opElement) || opElement.ValueKind != JsonValueKind.Object)
            return false;
        if (!root.TryGetProperty("op_digest", out JsonElement digestElement)
            || digestElement.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string? expectedDigest = digestElement.GetString();
        if (!OperationBinding.IsLowercaseHex(expectedDigest, OperationBinding.DigestHexLength))
            return false;

        string? kind = null;
        string? service = null;
        string? account = null;
        string? requester = null;
        string? tty = null;
        bool seenKind = false;
        bool seenService = false;
        bool seenAccount = false;
        bool seenRequester = false;
        bool seenTty = false;

        foreach (JsonProperty property in opElement.EnumerateObject())
        {
            if (property.Value.ValueKind != JsonValueKind.String)
                return false;
            string? value = property.Value.GetString();
            if (value is null)
                return false;

            switch (property.Name)
            {
                case "kind":
                    if (seenKind) return false;
                    seenKind = true;
                    kind = value;
                    break;
                case "service":
                    if (seenService) return false;
                    seenService = true;
                    service = value;
                    break;
                case "account":
                    if (seenAccount) return false;
                    seenAccount = true;
                    account = value;
                    break;
                case "requester":
                    if (seenRequester) return false;
                    seenRequester = true;
                    requester = value;
                    break;
                case "tty":
                    if (seenTty) return false;
                    seenTty = true;
                    tty = value;
                    break;
                default:
                    return false;
            }
        }

        if (!seenKind || !string.Equals(kind, "pam", StringComparison.Ordinal)
            || !seenService || !seenAccount
            || service is null || account is null)
        {
            return false;
        }

        var candidate = new PamOperation(service, account, requester, tty);
        if (!OperationBinding.TryVerifyDigest(candidate, expectedDigest, out verifiedDigest))
            return false;

        operation = candidate;
        return true;
    }

    private static bool TryGetProtocolVersion(JsonElement root, out int protocol)
    {
        protocol = 0;
        return root.TryGetProperty("protocol", out JsonElement element)
            && element.ValueKind == JsonValueKind.Number
            && element.TryGetInt32(out protocol)
            && protocol is 2 or 3 or 4 or 5;
    }

    private static bool HasDuplicateProperty(JsonElement obj)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in obj.EnumerateObject())
        {
            if (!seen.Add(property.Name))
                return true;
        }
        return false;
    }

    private static bool TryParseTerminal(JsonElement root, ProxyEventKind kind, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (!TryGetPositiveUInt64(root, "id", out ulong id)
            || !TryGetNonEmptyString(root, "client", ProxyConfigText.MaxClientNameLength, out string? client))
        {
            return false;
        }
        proxyEvent = new ProxyEvent(kind, RequestId: id, ClientHost: client);
        return true;
    }

    private static bool TryParseWithReason(JsonElement root, ProxyEventKind kind, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (!TryGetPositiveUInt64(root, "id", out ulong id)
            || !TryGetNonEmptyString(root, "client", ProxyConfigText.MaxClientNameLength, out string? client))
        {
            return false;
        }
        if (!TryGetOptionalString(root, "reason", 128, out string? reason)
            || !TryGetOptionalString(root, "pcsc", 16, out string? pcscStatus))
        {
            return false;
        }
        proxyEvent = new ProxyEvent(
            kind, RequestId: id, ClientHost: client, Reason: reason, PcscStatus: pcscStatus);
        return true;
    }

    private static bool TryParseBusy(JsonElement root, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (!TryGetNonEmptyString(root, "client", ProxyConfigText.MaxClientNameLength, out string? client))
            return false;
        proxyEvent = new ProxyEvent(ProxyEventKind.Busy, ClientHost: client);
        return true;
    }

    private static bool TryGetNonEmptyString(JsonElement root, string name, int maxLength, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out JsonElement element) || element.ValueKind != JsonValueKind.String)
            return false;
        string? text = element.GetString();
        if (!IsSafeDisplayText(text, maxLength))
            return false;
        value = text;
        return true;
    }

    private static bool TryGetOptionalString(JsonElement root, string name, int maxLength, out string? value)
    {
        value = null;
        return !root.TryGetProperty(name, out JsonElement element)
            || element.ValueKind == JsonValueKind.Null
            || TryGetNonEmptyString(root, name, maxLength, out value);
    }

    private static bool TryGetPositiveUInt64(JsonElement root, string name, out ulong value)
    {
        value = 0;
        return root.TryGetProperty(name, out JsonElement element)
            && element.ValueKind == JsonValueKind.Number
            && element.TryGetUInt64(out value)
            && value > 0;
    }

    private static bool TryGetPositiveInt64(JsonElement root, string name, out long value)
    {
        value = 0;
        return root.TryGetProperty(name, out JsonElement element)
            && element.ValueKind == JsonValueKind.Number
            && element.TryGetInt64(out value)
            && value > 0;
    }
}
