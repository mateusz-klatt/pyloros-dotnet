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

public sealed record ProxyEvent(
    ProxyEventKind Kind,
    ulong RequestId = 0,
    string? ClientHost = null,
    string? ComparisonCode = null,
    long RemainingMs = 0,
    string? ListenAddress = null,
    string? Reason = null,
    string? PcscStatus = null);

public enum TrayCommandKind
{
    Displayed,
    Reject,
    Shutdown,
}

public sealed record TrayCommand(TrayCommandKind Kind, ulong RequestId = 0)
{
    public static TrayCommand Displayed(ulong requestId) => new(TrayCommandKind.Displayed, requestId);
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
        using var stream = new MemoryStream(64);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            switch (command.Kind)
            {
                case TrayCommandKind.Displayed:
                case TrayCommandKind.Reject:
                    if (command.RequestId == 0)
                        throw new ArgumentOutOfRangeException(nameof(command), "Approval command requires a non-zero request ID.");
                    writer.WriteString("type", command.Kind == TrayCommandKind.Displayed ? "displayed" : "reject");
                    writer.WriteNumber("id", command.RequestId);
                    break;
                case TrayCommandKind.Shutdown:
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
        if (!TryGetPositiveUInt64(root, "id", out ulong id)
            || !TryGetNonEmptyString(root, "client", 253, out string? client)
            || !TryGetNonEmptyString(root, "code", 9, out string? code)
            || !IsValidComparisonCode(code)
            || !TryGetPositiveInt64(root, "remaining_ms", out long remainingMs))
        {
            return false;
        }

        proxyEvent = new ProxyEvent(
            ProxyEventKind.Requested,
            RequestId: id,
            ClientHost: client,
            ComparisonCode: code,
            RemainingMs: Math.Min(remainingMs, 300_000));
        return true;
    }

    private static bool TryParseTerminal(JsonElement root, ProxyEventKind kind, out ProxyEvent? proxyEvent)
    {
        proxyEvent = null;
        if (!TryGetPositiveUInt64(root, "id", out ulong id)
            || !TryGetNonEmptyString(root, "client", 253, out string? client))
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
            || !TryGetNonEmptyString(root, "client", 253, out string? client))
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
        if (!TryGetNonEmptyString(root, "client", 253, out string? client))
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
