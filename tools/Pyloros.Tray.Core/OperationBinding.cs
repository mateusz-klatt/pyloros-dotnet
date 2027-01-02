using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Pyloros.Tray.Core;

public sealed record PamOperation(
    string Service,
    string Account,
    string? Requester = null,
    string? Tty = null);

public sealed record HelloEnrollOperation(string Account);

public static class OperationBinding
{
    public const byte FormatVersion = 1;
    public const byte KindPam = 1;
    public const byte KindHelloEnroll = 2;
    public const byte TagService = 1;
    public const byte TagAccount = 2;
    public const byte TagRequester = 3;
    public const byte TagTty = 4;

    public const int MaxServiceLength = 64;
    public const int MaxAccountLength = 32;
    public const int MaxRequesterLength = 64;
    public const int MaxTtyLength = 64;
    public const int MinEncodedLength = 8;
    public const int MaxEncodedLength = 234;
    public const int MinEnrollEncodedLength = 5;
    public const int MaxEnrollEncodedLength = 36;
    public const int DigestByteLength = 32;
    public const int DigestHexLength = 64;

    private static readonly SearchValues<char> AllowedValueChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/@+-");

    private static readonly SearchValues<char> AllowedAccountChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-");

    private static readonly SearchValues<char> LowercaseHexChars =
        SearchValues.Create("0123456789abcdef");

    public static bool IsValidFieldValue(string? value, int maxLength) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= maxLength
        && value.AsSpan().IndexOfAnyExcept(AllowedValueChars) < 0;

    public static bool IsValidAccountName(string? account) =>
        !string.IsNullOrEmpty(account)
        && account.Length <= MaxAccountLength
        && account[0] != '.'
        && account[0] != '-'
        && account.AsSpan().IndexOfAnyExcept(AllowedAccountChars) < 0;

    public static bool IsLowercaseHex(string? value, int expectedLength) =>
        value is not null
        && value.Length == expectedLength
        && value.AsSpan().IndexOfAnyExcept(LowercaseHexChars) < 0;

    public static bool TryEncode(PamOperation? operation, out byte[] canonicalBytes)
    {
        canonicalBytes = [];
        if (operation is null
            || !IsValidFieldValue(operation.Service, MaxServiceLength)
            || !IsValidAccountName(operation.Account))
        {
            return false;
        }
        if (operation.Requester is not null && !IsValidFieldValue(operation.Requester, MaxRequesterLength))
            return false;
        if (operation.Tty is not null && !IsValidFieldValue(operation.Tty, MaxTtyLength))
            return false;

        int totalLength = 2
            + 2 + operation.Service.Length
            + 2 + operation.Account.Length
            + (operation.Requester is null ? 0 : 2 + operation.Requester.Length)
            + (operation.Tty is null ? 0 : 2 + operation.Tty.Length);
        if (totalLength < MinEncodedLength || totalLength > MaxEncodedLength)
            return false;

        byte[] buffer = new byte[totalLength];
        int offset = 0;
        buffer[offset++] = FormatVersion;
        buffer[offset++] = KindPam;

        WriteField(buffer, ref offset, TagService, operation.Service);
        WriteField(buffer, ref offset, TagAccount, operation.Account);
        if (operation.Requester is not null)
            WriteField(buffer, ref offset, TagRequester, operation.Requester);
        if (operation.Tty is not null)
            WriteField(buffer, ref offset, TagTty, operation.Tty);

        canonicalBytes = buffer;
        return true;
    }

    public static bool TryEncodeEnroll(HelloEnrollOperation? operation, out byte[] canonicalBytes)
    {
        canonicalBytes = [];
        if (operation is null || !IsValidAccountName(operation.Account))
            return false;

        int totalLength = 2 + 2 + operation.Account.Length;
        if (totalLength < MinEnrollEncodedLength || totalLength > MaxEnrollEncodedLength)
            return false;

        byte[] buffer = new byte[totalLength];
        int offset = 0;
        buffer[offset++] = FormatVersion;
        buffer[offset++] = KindHelloEnroll;
        WriteField(buffer, ref offset, TagAccount, operation.Account);

        canonicalBytes = buffer;
        return true;
    }

    public static bool TryComputeDigestHex(PamOperation? operation, out string? digestHex)
    {
        digestHex = null;
        if (!TryEncode(operation, out byte[] canonicalBytes))
            return false;

        byte[] hash = SHA256.HashData(canonicalBytes);
        digestHex = Convert.ToHexStringLower(hash);
        return true;
    }

    public static bool TryComputeEnrollDigestHex(HelloEnrollOperation? operation, out string? digestHex)
    {
        digestHex = null;
        if (!TryEncodeEnroll(operation, out byte[] canonicalBytes))
            return false;

        byte[] hash = SHA256.HashData(canonicalBytes);
        digestHex = Convert.ToHexStringLower(hash);
        return true;
    }

    public static bool TryVerifyDigest(
        PamOperation? operation,
        string? expectedDigestHex,
        out string? computedDigestHex)
    {
        computedDigestHex = null;
        if (!IsLowercaseHex(expectedDigestHex, DigestHexLength))
            return false;
        if (!TryComputeDigestHex(operation, out string? computed) || computed is null)
            return false;
        if (!FixedTimeEqualsAscii(computed, expectedDigestHex!))
            return false;

        computedDigestHex = computed;
        return true;
    }

    public static bool TryVerifyEnrollDigest(
        HelloEnrollOperation? operation,
        string? expectedDigestHex,
        out string? computedDigestHex)
    {
        computedDigestHex = null;
        if (!IsLowercaseHex(expectedDigestHex, DigestHexLength))
            return false;
        if (!TryComputeEnrollDigestHex(operation, out string? computed) || computed is null)
            return false;
        if (!FixedTimeEqualsAscii(computed, expectedDigestHex!))
            return false;

        computedDigestHex = computed;
        return true;
    }

    public static bool TryDecodeDigestHex(string? digestHex, out byte[] digestBytes)
    {
        digestBytes = [];
        if (!IsLowercaseHex(digestHex, DigestHexLength))
            return false;

        digestBytes = Convert.FromHexString(digestHex!);
        return digestBytes.Length == DigestByteLength;
    }

    public static bool FixedTimeEqualsAscii(string left, string right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        if (left.Length != right.Length)
            return false;

        byte[] leftBytes = Encoding.ASCII.GetBytes(left);
        byte[] rightBytes = Encoding.ASCII.GetBytes(right);
        return CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
    }

    private static void WriteField(byte[] buffer, ref int offset, byte tag, string value)
    {
        buffer[offset++] = tag;
        buffer[offset++] = (byte)value.Length;
        for (int i = 0; i < value.Length; i++)
            buffer[offset++] = (byte)value[i];
    }
}
