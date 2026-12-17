namespace Pyloros;

public enum AuthenticationStatus
{
    EarlyResponse = -1,
    ContractError = -2,
    DisplayFailed = -3,
    Verified = 100,
    NotVerified = 101,
    HostDenied = 102,
    Rejected = 103,
    Busy = 104,
    Timeout = 105,
    Cancelled = 106,
    Unavailable = 107,
    SigningFailed = 108,
    Unreachable = 109,
    TlsError = 110,
    ProtocolMismatch = 111,
    ProtocolError = 112,
    RemoteError = 113,
    InternalError = 114,
    PromptNotShown = 115,
    ProfileDenied = 116,
}

public sealed class AuthenticationResult
{
    public AuthenticationStatus Status { get; }
    public int? KeyIndex { get; }
    public Profile? Profile { get; }
    public bool ResponseBeforeAck { get; }
    public bool IsVerified => Status == AuthenticationStatus.Verified;

    internal AuthenticationResult(AuthenticationStatus status, int? keyIndex = null,
        Profile? profile = null, bool responseBeforeAck = false)
    {
        Status = status;
        KeyIndex = keyIndex;
        Profile = profile;
        ResponseBeforeAck = responseBeforeAck;
    }
}

public sealed record ApprovalPrompt(string Host, string ComparisonCode, TimeSpan Remaining);

public sealed class PylorosException : Exception
{
    public int ErrorCode { get; }

    internal PylorosException(string operation, int errorCode)
        : base($"Pyloros {operation} failed ({errorCode}).") => ErrorCode = errorCode;
}
