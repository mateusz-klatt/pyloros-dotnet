using System.Buffers.Binary;
using System.Text;

namespace Pyloros.Tray.Core;

public enum HelloFrameType : byte
{
    Approve = 0x01,
    GetAssertion = 0x02,
    AssertionResult = 0x03,
    MakeCredential = 0x04,
    CredentialResult = 0x05,
    Cancel = 0x06,
}

public enum HelloStatus : byte
{
    Ok = 0,
    UserCancelled = 1,
    Timeout = 2,
    SessionLocked = 3,
    NotSupportedOrNoCredential = 4,
    Error = 5,
}

public enum HelloCancelReason : byte
{
    ClientDisconnected = 1,
    DeadlineExpired = 2,
    Rejected = 3,
    Shutdown = 4,
}

public abstract record HelloFrame(HelloFrameType Type, ulong RequestId);

public sealed record HelloApproveFrame(ulong RequestId, byte[] DisplayedOperationDigest)
    : HelloFrame(HelloFrameType.Approve, RequestId);

public sealed record HelloGetAssertionFrame(
    ulong RequestId,
    uint RemainingMs,
    byte[] Challenge,
    string RpId,
    string Origin,
    byte[] AllowedCredentialId)
    : HelloFrame(HelloFrameType.GetAssertion, RequestId);

public sealed record HelloAssertionResultFrame(
    ulong RequestId,
    HelloStatus Status,
    byte[]? CredentialId = null,
    byte[]? UserHandle = null,
    byte[]? AuthenticatorData = null,
    byte[]? Signature = null)
    : HelloFrame(HelloFrameType.AssertionResult, RequestId);

public sealed record HelloMakeCredentialFrame(
    ulong RequestId,
    uint RemainingMs,
    byte[] Challenge,
    string RpId,
    string Origin,
    byte[] UserHandle,
    string Account)
    : HelloFrame(HelloFrameType.MakeCredential, RequestId);

public sealed record HelloCredentialResultFrame(
    ulong RequestId,
    HelloStatus Status,
    byte[]? CredentialId = null,
    byte[]? AuthenticatorData = null)
    : HelloFrame(HelloFrameType.CredentialResult, RequestId);

public sealed record HelloCancelFrame(ulong RequestId, HelloCancelReason Reason)
    : HelloFrame(HelloFrameType.Cancel, RequestId);

public static class HelloPipeProtocol
{
    public const byte ProtocolVersion = 0x01;
    public const int FrameLengthPrefixBytes = 4;
    public const int EnvelopeHeaderBytes = 10; // version(1) + type(1) + request_id(8)
    public const int MinFrameLength = EnvelopeHeaderBytes;
    public const int MaxFrameLength = 16384;

    public const string DefaultRpId = "pyloros.native.invalid";
    public const string DefaultOrigin = "https://pyloros.native.invalid";

    public const int ChallengeLength = 32;
    public const int DigestLength = 32;
    public const int MaxRpIdLength = 253;
    public const int MaxOriginLength = 256;
    public const int MaxCredentialIdLength = 1023;
    public const int MaxUserHandleLength = 64;
    public const int MaxAccountLength = 64;
    public const int MinAssertionAuthDataLength = 37;
    public const int MinAttestedAuthDataPrefixLength = 55; // 32 rpIdHash + 1 flags + 4 signCount + 16 aaguid + 2 credIdLen
    public const int MaxAuthDataLength = 4096;
    public const int MaxSignatureLength = 128;

    private static readonly Encoding StrictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] BuildClientDataJson(bool isCreate, ReadOnlySpan<byte> challenge32, string origin)
    {
        if (challenge32.Length != ChallengeLength)
            throw new ArgumentException("Challenge must be exactly 32 bytes.", nameof(challenge32));
        if (!IsSafeAsciiField(origin, MaxOriginLength) || origin.IndexOfAny(['"', '\\']) >= 0)
            throw new ArgumentException("Origin contains unsupported characters.", nameof(origin));

        string type = isCreate ? "webauthn.create" : "webauthn.get";
        string encodedChallenge = ToBase64UrlUnpadded(challenge32);
        string json = $"{{\"type\":\"{type}\",\"challenge\":\"{encodedChallenge}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}";
        return StrictUtf8.GetBytes(json);
    }

    public static string ToBase64UrlUnpadded(ReadOnlySpan<byte> data)
    {
        string base64 = Convert.ToBase64String(data);
        int end = base64.Length;
        while (end > 0 && base64[end - 1] == '=')
            end--;
        return string.Create(end, base64, static (dest, src) =>
        {
            for (int i = 0; i < dest.Length; i++)
            {
                dest[i] = src[i] switch
                {
                    '+' => '-',
                    '/' => '_',
                    var ch => ch,
                };
            }
        });
    }

    public static bool IsPinnedRpAndOrigin(string rpId, string origin, string expectedRpId = DefaultRpId, string expectedOrigin = DefaultOrigin) =>
        string.Equals(rpId, expectedRpId, StringComparison.Ordinal)
        && string.Equals(origin, expectedOrigin, StringComparison.Ordinal);

    public static byte[] EncodeFrame(HelloFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (frame.RequestId == 0)
            throw new ArgumentOutOfRangeException(nameof(frame), "RequestId must be non-zero.");

        byte[] payload = frame switch
        {
            HelloApproveFrame approve => EncodeApprovePayload(approve),
            HelloGetAssertionFrame getAssertion => EncodeGetAssertionPayload(getAssertion),
            HelloAssertionResultFrame assertionResult => EncodeAssertionResultPayload(assertionResult),
            HelloMakeCredentialFrame makeCred => EncodeMakeCredentialPayload(makeCred),
            HelloCredentialResultFrame credResult => EncodeCredentialResultPayload(credResult),
            HelloCancelFrame cancel => EncodeCancelPayload(cancel),
            _ => throw new ArgumentOutOfRangeException(nameof(frame), "Unsupported Hello frame type."),
        };

        int frameLen = EnvelopeHeaderBytes + payload.Length;
        if (frameLen < MinFrameLength || frameLen > MaxFrameLength)
            throw new ArgumentException($"Encoded frame length {frameLen} is outside [{MinFrameLength}, {MaxFrameLength}].", nameof(frame));

        byte[] wire = new byte[FrameLengthPrefixBytes + frameLen];
        BinaryPrimitives.WriteUInt32LittleEndian(wire.AsSpan(0, 4), (uint)frameLen);
        wire[4] = ProtocolVersion;
        wire[5] = (byte)frame.Type;
        BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(6, 8), frame.RequestId);
        payload.CopyTo(wire.AsSpan(14));
        return wire;
    }

    public static bool TryDecodeFrame(ReadOnlySpan<byte> frameBody, out HelloFrame? frame)
    {
        frame = null;
        if (frameBody.Length < MinFrameLength || frameBody.Length > MaxFrameLength)
            return false;
        if (frameBody[0] != ProtocolVersion)
            return false;

        HelloFrameType type = (HelloFrameType)frameBody[1];
        ulong requestId = BinaryPrimitives.ReadUInt64LittleEndian(frameBody.Slice(2, 8));
        if (requestId == 0)
            return false;

        ReadOnlySpan<byte> payload = frameBody.Slice(EnvelopeHeaderBytes);
        return type switch
        {
            HelloFrameType.Approve => TryDecodeApprove(requestId, payload, out frame),
            HelloFrameType.GetAssertion => TryDecodeGetAssertion(requestId, payload, out frame),
            HelloFrameType.AssertionResult => TryDecodeAssertionResult(requestId, payload, out frame),
            HelloFrameType.MakeCredential => TryDecodeMakeCredential(requestId, payload, out frame),
            HelloFrameType.CredentialResult => TryDecodeCredentialResult(requestId, payload, out frame),
            HelloFrameType.Cancel => TryDecodeCancel(requestId, payload, out frame),
            _ => false,
        };
    }

    public static bool TryVerifyEmbeddedCredentialId(ReadOnlySpan<byte> authData, ReadOnlySpan<byte> credentialId)
    {
        if (credentialId.IsEmpty || credentialId.Length > MaxCredentialIdLength)
            return false;
        if (authData.Length < MinAttestedAuthDataPrefixLength || authData.Length > MaxAuthDataLength)
            return false;
        // Attested credential data flag (AT = 0x40) must be present.
        if ((authData[32] & 0x40) == 0)
            return false;

        ushort embeddedLength = BinaryPrimitives.ReadUInt16BigEndian(authData.Slice(53, 2));
        if (embeddedLength != credentialId.Length)
            return false;
        if (MinAttestedAuthDataPrefixLength + embeddedLength > authData.Length)
            return false;

        return authData.Slice(MinAttestedAuthDataPrefixLength, embeddedLength).SequenceEqual(credentialId);
    }

    private static byte[] EncodeApprovePayload(HelloApproveFrame frame)
    {
        if (frame.DisplayedOperationDigest is null || frame.DisplayedOperationDigest.Length != DigestLength)
            throw new ArgumentException("Displayed operation digest must be 32 bytes.", nameof(frame));
        return [.. frame.DisplayedOperationDigest];
    }

    private static byte[] EncodeGetAssertionPayload(HelloGetAssertionFrame frame)
    {
        if (frame.RemainingMs == 0)
            throw new ArgumentOutOfRangeException(nameof(frame), "RemainingMs must be positive.");
        if (frame.Challenge is null || frame.Challenge.Length != ChallengeLength)
            throw new ArgumentException("Challenge must be 32 bytes.", nameof(frame));
        if (!IsSafeAsciiField(frame.RpId, MaxRpIdLength))
            throw new ArgumentException("Invalid RpId.", nameof(frame));
        if (!IsSafeAsciiField(frame.Origin, MaxOriginLength))
            throw new ArgumentException("Invalid Origin.", nameof(frame));
        if (frame.AllowedCredentialId is null || frame.AllowedCredentialId.Length > MaxCredentialIdLength)
            throw new ArgumentException("Invalid AllowedCredentialId.", nameof(frame));

        byte[] rpBytes = Encoding.ASCII.GetBytes(frame.RpId);
        byte[] originBytes = Encoding.ASCII.GetBytes(frame.Origin);
        int size = 4 + ChallengeLength + 2 + rpBytes.Length + 2 + originBytes.Length + 2 + frame.AllowedCredentialId.Length;
        byte[] buffer = new byte[size];
        int offset = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offset, 4), frame.RemainingMs);
        offset += 4;
        frame.Challenge.CopyTo(buffer.AsSpan(offset));
        offset += ChallengeLength;
        WriteLengthPrefixed(buffer, ref offset, rpBytes);
        WriteLengthPrefixed(buffer, ref offset, originBytes);
        WriteLengthPrefixed(buffer, ref offset, frame.AllowedCredentialId);
        return buffer;
    }

    private static byte[] EncodeAssertionResultPayload(HelloAssertionResultFrame frame)
    {
        if (!IsValidStatus(frame.Status))
            throw new ArgumentOutOfRangeException(nameof(frame), "Invalid HelloStatus.");
        if (frame.Status != HelloStatus.Ok)
        {
            if (frame.CredentialId is not null || frame.UserHandle is not null
                || frame.AuthenticatorData is not null || frame.Signature is not null)
            {
                throw new ArgumentException("Non-OK assertion result must not carry payload fields.", nameof(frame));
            }
            return [(byte)frame.Status];
        }

        if (frame.CredentialId is null || frame.CredentialId.Length is < 1 or > MaxCredentialIdLength)
            throw new ArgumentException("CredentialId must be 1..1023 bytes.", nameof(frame));
        byte[] userHandle = frame.UserHandle ?? [];
        if (userHandle.Length > MaxUserHandleLength)
            throw new ArgumentException("UserHandle must be 0..64 bytes.", nameof(frame));
        if (frame.AuthenticatorData is null
            || frame.AuthenticatorData.Length < MinAssertionAuthDataLength
            || frame.AuthenticatorData.Length > MaxAuthDataLength)
        {
            throw new ArgumentException("AuthenticatorData length out of range.", nameof(frame));
        }
        if (frame.Signature is null || frame.Signature.Length is < 1 or > MaxSignatureLength)
            throw new ArgumentException("Signature length out of range.", nameof(frame));

        int size = 1 + 2 + frame.CredentialId.Length + 2 + userHandle.Length
            + 2 + frame.AuthenticatorData.Length + 2 + frame.Signature.Length;
        byte[] buffer = new byte[size];
        int offset = 0;
        buffer[offset++] = (byte)frame.Status;
        WriteLengthPrefixed(buffer, ref offset, frame.CredentialId);
        WriteLengthPrefixed(buffer, ref offset, userHandle);
        WriteLengthPrefixed(buffer, ref offset, frame.AuthenticatorData);
        WriteLengthPrefixed(buffer, ref offset, frame.Signature);
        return buffer;
    }

    private static byte[] EncodeMakeCredentialPayload(HelloMakeCredentialFrame frame)
    {
        if (frame.RemainingMs == 0)
            throw new ArgumentOutOfRangeException(nameof(frame), "RemainingMs must be positive.");
        if (frame.Challenge is null || frame.Challenge.Length != ChallengeLength)
            throw new ArgumentException("Challenge must be 32 bytes.", nameof(frame));
        if (!IsSafeAsciiField(frame.RpId, MaxRpIdLength))
            throw new ArgumentException("Invalid RpId.", nameof(frame));
        if (!IsSafeAsciiField(frame.Origin, MaxOriginLength))
            throw new ArgumentException("Invalid Origin.", nameof(frame));
        if (frame.UserHandle is null || frame.UserHandle.Length is < 1 or > MaxUserHandleLength)
            throw new ArgumentException("UserHandle must be 1..64 bytes.", nameof(frame));
        if (!IsSafeAsciiField(frame.Account, MaxAccountLength))
            throw new ArgumentException("Invalid Account.", nameof(frame));

        byte[] rpBytes = Encoding.ASCII.GetBytes(frame.RpId);
        byte[] originBytes = Encoding.ASCII.GetBytes(frame.Origin);
        byte[] accountBytes = Encoding.ASCII.GetBytes(frame.Account);
        int size = 4 + ChallengeLength + 2 + rpBytes.Length + 2 + originBytes.Length
            + 2 + frame.UserHandle.Length + 2 + accountBytes.Length;
        byte[] buffer = new byte[size];
        int offset = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offset, 4), frame.RemainingMs);
        offset += 4;
        frame.Challenge.CopyTo(buffer.AsSpan(offset));
        offset += ChallengeLength;
        WriteLengthPrefixed(buffer, ref offset, rpBytes);
        WriteLengthPrefixed(buffer, ref offset, originBytes);
        WriteLengthPrefixed(buffer, ref offset, frame.UserHandle);
        WriteLengthPrefixed(buffer, ref offset, accountBytes);
        return buffer;
    }

    private static byte[] EncodeCredentialResultPayload(HelloCredentialResultFrame frame)
    {
        if (!IsValidStatus(frame.Status))
            throw new ArgumentOutOfRangeException(nameof(frame), "Invalid HelloStatus.");
        if (frame.Status != HelloStatus.Ok)
        {
            if (frame.CredentialId is not null || frame.AuthenticatorData is not null)
                throw new ArgumentException("Non-OK credential result must not carry payload fields.", nameof(frame));
            return [(byte)frame.Status];
        }

        if (frame.CredentialId is null || frame.AuthenticatorData is null
            || !TryVerifyEmbeddedCredentialId(frame.AuthenticatorData, frame.CredentialId))
        {
            throw new ArgumentException("CredentialId must match the credential ID embedded in AuthenticatorData.", nameof(frame));
        }

        int size = 1 + 2 + frame.CredentialId.Length + 2 + frame.AuthenticatorData.Length;
        byte[] buffer = new byte[size];
        int offset = 0;
        buffer[offset++] = (byte)frame.Status;
        WriteLengthPrefixed(buffer, ref offset, frame.CredentialId);
        WriteLengthPrefixed(buffer, ref offset, frame.AuthenticatorData);
        return buffer;
    }

    private static byte[] EncodeCancelPayload(HelloCancelFrame frame)
    {
        if (!IsValidCancelReason(frame.Reason))
            throw new ArgumentOutOfRangeException(nameof(frame), "Invalid HelloCancelReason.");
        return [(byte)frame.Reason];
    }

    private static bool TryDecodeApprove(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length != DigestLength)
            return false;
        frame = new HelloApproveFrame(requestId, payload.ToArray());
        return true;
    }

    private static bool TryDecodeGetAssertion(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length < 4 + ChallengeLength)
            return false;

        int offset = 0;
        uint remainingMs = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(offset, 4));
        offset += 4;
        if (remainingMs == 0)
            return false;

        byte[] challenge = payload.Slice(offset, ChallengeLength).ToArray();
        offset += ChallengeLength;

        if (!TryReadAsciiField(payload, ref offset, 1, MaxRpIdLength, out string? rpId)
            || !TryReadAsciiField(payload, ref offset, 1, MaxOriginLength, out string? origin)
            || !TryReadBytesField(payload, ref offset, 0, MaxCredentialIdLength, out byte[]? credId)
            || offset != payload.Length)
        {
            return false;
        }

        frame = new HelloGetAssertionFrame(requestId, remainingMs, challenge, rpId!, origin!, credId!);
        return true;
    }

    private static bool TryDecodeAssertionResult(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length < 1)
            return false;

        HelloStatus status = (HelloStatus)payload[0];
        if (!IsValidStatus(status))
            return false;
        if (status != HelloStatus.Ok)
        {
            if (payload.Length != 1)
                return false;
            frame = new HelloAssertionResultFrame(requestId, status);
            return true;
        }

        int offset = 1;
        if (!TryReadBytesField(payload, ref offset, 1, MaxCredentialIdLength, out byte[]? credId)
            || !TryReadBytesField(payload, ref offset, 0, MaxUserHandleLength, out byte[]? userHandle)
            || !TryReadBytesField(payload, ref offset, MinAssertionAuthDataLength, MaxAuthDataLength, out byte[]? authData)
            || !TryReadBytesField(payload, ref offset, 1, MaxSignatureLength, out byte[]? signature)
            || offset != payload.Length)
        {
            return false;
        }

        frame = new HelloAssertionResultFrame(requestId, status, credId, userHandle, authData, signature);
        return true;
    }

    private static bool TryDecodeMakeCredential(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length < 4 + ChallengeLength)
            return false;

        int offset = 0;
        uint remainingMs = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(offset, 4));
        offset += 4;
        if (remainingMs == 0)
            return false;

        byte[] challenge = payload.Slice(offset, ChallengeLength).ToArray();
        offset += ChallengeLength;

        if (!TryReadAsciiField(payload, ref offset, 1, MaxRpIdLength, out string? rpId)
            || !TryReadAsciiField(payload, ref offset, 1, MaxOriginLength, out string? origin)
            || !TryReadBytesField(payload, ref offset, 1, MaxUserHandleLength, out byte[]? userHandle)
            || !TryReadAsciiField(payload, ref offset, 1, MaxAccountLength, out string? account)
            || offset != payload.Length)
        {
            return false;
        }

        frame = new HelloMakeCredentialFrame(requestId, remainingMs, challenge, rpId!, origin!, userHandle!, account!);
        return true;
    }

    private static bool TryDecodeCredentialResult(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length < 1)
            return false;

        HelloStatus status = (HelloStatus)payload[0];
        if (!IsValidStatus(status))
            return false;
        if (status != HelloStatus.Ok)
        {
            if (payload.Length != 1)
                return false;
            frame = new HelloCredentialResultFrame(requestId, status);
            return true;
        }

        int offset = 1;
        if (!TryReadBytesField(payload, ref offset, 1, MaxCredentialIdLength, out byte[]? credId)
            || !TryReadBytesField(payload, ref offset, MinAttestedAuthDataPrefixLength, MaxAuthDataLength, out byte[]? authData)
            || offset != payload.Length
            || !TryVerifyEmbeddedCredentialId(authData!, credId!))
        {
            return false;
        }

        frame = new HelloCredentialResultFrame(requestId, status, credId, authData);
        return true;
    }

    private static bool TryDecodeCancel(ulong requestId, ReadOnlySpan<byte> payload, out HelloFrame? frame)
    {
        frame = null;
        if (payload.Length != 1)
            return false;

        HelloCancelReason reason = (HelloCancelReason)payload[0];
        if (!IsValidCancelReason(reason))
            return false;

        frame = new HelloCancelFrame(requestId, reason);
        return true;
    }

    private static void WriteLengthPrefixed(byte[] buffer, ref int offset, ReadOnlySpan<byte> data)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(offset, 2), (ushort)data.Length);
        offset += 2;
        data.CopyTo(buffer.AsSpan(offset));
        offset += data.Length;
    }

    private static bool TryReadBytesField(
        ReadOnlySpan<byte> payload,
        ref int offset,
        int minLength,
        int maxLength,
        out byte[]? bytes)
    {
        bytes = null;
        if (offset + 2 > payload.Length)
            return false;
        int length = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(offset, 2));
        offset += 2;
        if (length < minLength || length > maxLength || offset + length > payload.Length)
            return false;

        bytes = payload.Slice(offset, length).ToArray();
        offset += length;
        return true;
    }

    private static bool TryReadAsciiField(
        ReadOnlySpan<byte> payload,
        ref int offset,
        int minLength,
        int maxLength,
        out string? text)
    {
        text = null;
        if (!TryReadBytesField(payload, ref offset, minLength, maxLength, out byte[]? raw) || raw is null)
            return false;
        foreach (byte b in raw)
        {
            if (b < 0x21 || b > 0x7E)
                return false;
        }
        text = Encoding.ASCII.GetString(raw);
        return true;
    }

    private static bool IsSafeAsciiField(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
            return false;
        foreach (char ch in value)
        {
            if (ch < 0x21 || ch > 0x7E)
                return false;
        }
        return true;
    }

    private static bool IsValidStatus(HelloStatus status) =>
        status is >= HelloStatus.Ok and <= HelloStatus.Error;

    private static bool IsValidCancelReason(HelloCancelReason reason) =>
        reason is >= HelloCancelReason.ClientDisconnected and <= HelloCancelReason.Shutdown;
}
