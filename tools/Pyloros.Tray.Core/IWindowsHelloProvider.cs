namespace Pyloros.Tray.Core;

public sealed record HelloMakeCredentialRequest(
    string RpId,
    string Origin,
    byte[] ClientDataJson,
    byte[] UserHandle,
    string AccountName,
    int TimeoutMs);

public sealed record HelloMakeCredentialOutcome(
    HelloStatus Status,
    byte[]? CredentialId = null,
    byte[]? AuthenticatorData = null);

public sealed record HelloGetAssertionRequest(
    string RpId,
    string Origin,
    byte[] ClientDataJson,
    byte[]? AllowedCredentialId,
    int TimeoutMs);

public sealed record HelloGetAssertionOutcome(
    HelloStatus Status,
    byte[]? CredentialId = null,
    byte[]? UserHandle = null,
    byte[]? AuthenticatorData = null,
    byte[]? Signature = null);

public interface IWindowsHelloProvider
{
    bool IsAvailable { get; }

    Task<HelloMakeCredentialOutcome> MakeCredentialAsync(
        HelloMakeCredentialRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken);

    Task<HelloGetAssertionOutcome> GetAssertionAsync(
        HelloGetAssertionRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken);

    bool TryDeleteCredential(ReadOnlySpan<byte> credentialId);
}
