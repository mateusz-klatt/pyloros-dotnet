using System.Text;

namespace Pyloros;

[Flags]
public enum Profile : uint
{
    PivP256 = 1,
    MastercardCda = 2,
    VisaFdda = 4,
}

/// <summary>A public key copied from the application's trusted account registry.</summary>
public sealed class AccountKey
{
    public Profile Profile { get; }
    internal byte[] Pem { get; }

    public AccountKey(Profile profile, ReadOnlySpan<byte> publicKeyPem)
    {
        if (!Enum.IsDefined(profile))
            throw new ArgumentOutOfRangeException(nameof(profile));
        if (publicKeyPem.Length is < 1 or > 16384)
            throw new ArgumentException("Expected 1 to 16384 bytes of public key PEM.", nameof(publicKeyPem));

        Profile = profile;
        Pem = publicKeyPem.ToArray();
    }
}

/// <summary>An immutable snapshot of the account and its trusted public keys.</summary>
public sealed class AuthenticationRequest
{
    private const Profile KnownProfiles = Profile.PivP256 | Profile.MastercardCda | Profile.VisaFdda;
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    internal byte[] Account { get; }
    internal AccountKey[] Keys { get; }
    internal uint TimeoutMs { get; }
    internal bool AllowResponseBeforeAck { get; }
    public Profile AllowedProfiles { get; }

    /// <remarks>
    /// A zero timeout uses the configuration. EMV use requires the application's
    /// password check and persistent per-account failure lockout.
    /// </remarks>
    public AuthenticationRequest(string account, IEnumerable<AccountKey> keys, TimeSpan timeout = default,
        Profile allowedProfiles = Profile.PivP256, bool allowResponseBeforeAck = false)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(keys);
        if (account.Contains('\0') || Utf8.GetByteCount(account) is < 1 or > 256)
            throw new ArgumentException("Expected 1 to 256 UTF-8 bytes without NUL.", nameof(account));
        if (allowedProfiles == 0 || (allowedProfiles & ~KnownProfiles) != 0)
            throw new ArgumentOutOfRangeException(nameof(allowedProfiles));
        if (timeout != TimeSpan.Zero &&
            (timeout < TimeSpan.FromMilliseconds(100) || timeout > TimeSpan.FromMinutes(1)))
            throw new ArgumentOutOfRangeException(nameof(timeout));

        var snapshot = keys.Take(17).ToArray();
        if (snapshot.Length is < 1 or > 16)
            throw new ArgumentException("Expected 1 to 16 account keys.", nameof(keys));

        bool eligible = false;
        for (int i = 0; i < snapshot.Length; i++)
        {
            AccountKey key = snapshot[i] ?? throw new ArgumentException("An account key is null.", nameof(keys));
            for (int j = 0; j < i; j++)
                if (key.Profile == snapshot[j].Profile && key.Pem.AsSpan().SequenceEqual(snapshot[j].Pem))
                    throw new ArgumentException("The same account key appears twice.", nameof(keys));
            eligible |= (key.Profile & allowedProfiles) != 0;
        }
        if (!eligible)
            throw new ArgumentException("An account key must match an allowed profile.", nameof(keys));

        Account = Utf8.GetBytes(account);
        Keys = snapshot;
        TimeoutMs = (uint)timeout.TotalMilliseconds;
        AllowedProfiles = allowedProfiles;
        AllowResponseBeforeAck = allowResponseBeforeAck;
    }
}
