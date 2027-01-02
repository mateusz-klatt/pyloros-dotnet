using System.Runtime.InteropServices;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

/// <summary>
/// Native Windows 11 WebAuthn (webauthn.dll) provider for Windows Hello approval (1.6.0).
/// Strictly targets the built-in platform authenticator with user verification required (U13),
/// supports explicit cancellation (U4, U12) and orphan platform credential cleanup (R3).
/// </summary>
internal sealed unsafe partial class WindowsHelloProvider : IWindowsHelloProvider
{
    private const uint AuthenticatorAttachmentPlatform = 1;
    private const uint UserVerificationRequired = 1;
    private const uint AttestationPreferenceNone = 1;
    private const uint CtapTransportInternal = 0x00000010;
    private const int CoseAlgorithmEs256 = -7;

    private const int HrOk = 0;
    private const int HrErrorCancelled = unchecked((int)0x800704C7);
    private const int HrErrorTimeout = unchecked((int)0x800705B4);
    private const int HrNteUserCancelled = unchecked((int)0x80090036);
    private const int HrNteNotFound = unchecked((int)0x80090011);
    private const int HrNteNotSupported = unchecked((int)0x80090029);
    private const int HrNteDeviceNotFound = unchecked((int)0x80090035);

    private const string CredentialTypePublicKey = "public-key";
    private const string HashAlgorithmSha256 = "SHA-256";
    private const string RpDisplayName = "Pyloros";

    public bool IsAvailable
    {
        get
        {
            try
            {
                return WebAuthNGetApiVersionNumber() >= 1
                    && WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out int available) == HrOk
                    && available != 0;
            }
            catch (DllNotFoundException)
            {
                return false;
            }
            catch (EntryPointNotFoundException)
            {
                return false;
            }
        }
    }

    public Task<HelloMakeCredentialOutcome> MakeCredentialAsync(
        HelloMakeCredentialRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancellationToken.IsCancellationRequested)
            return Task.FromResult(new HelloMakeCredentialOutcome(HelloStatus.UserCancelled));

        return Task.Run(() => InvokeMakeCredential(request, ownerWindowHandle, cancellationToken), CancellationToken.None);
    }

    public Task<HelloGetAssertionOutcome> GetAssertionAsync(
        HelloGetAssertionRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancellationToken.IsCancellationRequested)
            return Task.FromResult(new HelloGetAssertionOutcome(HelloStatus.UserCancelled));

        return Task.Run(() => InvokeGetAssertion(request, ownerWindowHandle, cancellationToken), CancellationToken.None);
    }

    public bool TryDeleteCredential(ReadOnlySpan<byte> credentialId)
    {
        if (credentialId.IsEmpty || credentialId.Length > HelloPipeProtocol.MaxCredentialIdLength)
            return false;
        try
        {
            if (WebAuthNGetApiVersionNumber() < 4)
                return false;
            fixed (byte* ptr = credentialId)
            {
                return WebAuthNDeletePlatformCredential((uint)credentialId.Length, ptr) == HrOk;
            }
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
    }

    internal static HelloStatus MapHResult(int hr) =>
        hr switch
        {
            HrOk => HelloStatus.Ok,
            HrNteUserCancelled or HrErrorCancelled => HelloStatus.UserCancelled,
            HrErrorTimeout => HelloStatus.Timeout,
            HrNteNotFound or HrNteDeviceNotFound or HrNteNotSupported => HelloStatus.NotSupportedOrNoCredential,
            _ => HelloStatus.Error,
        };

    private static HelloMakeCredentialOutcome InvokeMakeCredential(
        HelloMakeCredentialRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken)
    {
        uint apiVersion = WebAuthNGetApiVersionNumber();
        if (apiVersion < 2)
            return new HelloMakeCredentialOutcome(HelloStatus.NotSupportedOrNoCredential);

        Guid cancellationId = Guid.Empty;
        bool hasCancellationId = WebAuthNGetCancellationId(out cancellationId) == HrOk;
        using CancellationTokenRegistration cancelReg = hasCancellationId
            ? cancellationToken.Register(static state =>
            {
                Guid id = (Guid)state!;
                _ = WebAuthNCancelCurrentOperation(in id);
            }, cancellationId)
            : default;

        if (cancellationToken.IsCancellationRequested)
            return new HelloMakeCredentialOutcome(HelloStatus.UserCancelled);

        nint attestationPtr = 0;
        try
        {
            fixed (char* rpIdPtr = request.RpId)
            fixed (char* rpNamePtr = RpDisplayName)
            fixed (char* accountPtr = request.AccountName)
            fixed (char* credTypePtr = CredentialTypePublicKey)
            fixed (char* hashAlgPtr = HashAlgorithmSha256)
            fixed (byte* userIdPtr = request.UserHandle)
            fixed (byte* clientDataPtr = request.ClientDataJson)
            {
                var rpInfo = new WebAuthnRpEntityInformation
                {
                    dwVersion = 1,
                    pwszId = rpIdPtr,
                    pwszName = rpNamePtr,
                    pwszIcon = null,
                };

                var userInfo = new WebAuthnUserEntityInformation
                {
                    dwVersion = 1,
                    cbId = (uint)request.UserHandle.Length,
                    pbId = userIdPtr,
                    pwszName = accountPtr,
                    pwszIcon = null,
                    pwszDisplayName = accountPtr,
                };

                var algParam = new WebAuthnCoseCredentialParameter
                {
                    dwVersion = 1,
                    pwszCredentialType = credTypePtr,
                    lAlg = CoseAlgorithmEs256,
                };

                var credParams = new WebAuthnCoseCredentialParameters
                {
                    cCredentialParameters = 1,
                    pCredentialParameters = &algParam,
                };

                var clientData = new WebAuthnClientData
                {
                    dwVersion = 1,
                    cbClientDataJSON = (uint)request.ClientDataJson.Length,
                    pbClientDataJSON = clientDataPtr,
                    pwszHashAlgId = hashAlgPtr,
                };

                Guid localCancelId = cancellationId;
                var options = new WebAuthnMakeCredentialOptionsV4
                {
                    dwVersion = Math.Min(apiVersion, 4u),
                    dwTimeoutMilliseconds = (uint)Math.Max(1000, request.TimeoutMs),
                    dwAuthenticatorAttachment = AuthenticatorAttachmentPlatform,
                    bRequireResidentKey = 0,
                    dwUserVerificationRequirement = UserVerificationRequired,
                    dwAttestationConveyancePreference = AttestationPreferenceNone,
                    dwFlags = 0,
                    pCancellationId = hasCancellationId ? &localCancelId : null,
                    pExcludeCredentialList = null,
                    dwEnterpriseAttestation = 0,
                    dwLargeBlobSupport = 0,
                    bPreferResidentKey = 0,
                };

                int hr = WebAuthNAuthenticatorMakeCredential(
                    ownerWindowHandle,
                    in rpInfo,
                    in userInfo,
                    in credParams,
                    in clientData,
                    in options,
                    out attestationPtr);

                if (hr != HrOk || attestationPtr == 0)
                    return new HelloMakeCredentialOutcome(MapHResult(hr));

                WebAuthnCredentialAttestationV1* att = (WebAuthnCredentialAttestationV1*)attestationPtr;
                if (att->cbCredentialId == 0 || att->cbCredentialId > HelloPipeProtocol.MaxCredentialIdLength
                    || att->pbCredentialId == null
                    || att->cbAuthenticatorData == 0 || att->cbAuthenticatorData > HelloPipeProtocol.MaxAuthDataLength
                    || att->pbAuthenticatorData == null)
                {
                    return new HelloMakeCredentialOutcome(HelloStatus.Error);
                }

                byte[] credId = new ReadOnlySpan<byte>(att->pbCredentialId, (int)att->cbCredentialId).ToArray();
                byte[] authData = new ReadOnlySpan<byte>(att->pbAuthenticatorData, (int)att->cbAuthenticatorData).ToArray();
                return new HelloMakeCredentialOutcome(HelloStatus.Ok, credId, authData);
            }
        }
        finally
        {
            if (attestationPtr != 0)
                WebAuthNFreeCredentialAttestation(attestationPtr);
        }
    }

    private static HelloGetAssertionOutcome InvokeGetAssertion(
        HelloGetAssertionRequest request,
        nint ownerWindowHandle,
        CancellationToken cancellationToken)
    {
        uint apiVersion = WebAuthNGetApiVersionNumber();
        if (apiVersion < 3)
            return new HelloGetAssertionOutcome(HelloStatus.NotSupportedOrNoCredential);

        Guid cancellationId = Guid.Empty;
        bool hasCancellationId = WebAuthNGetCancellationId(out cancellationId) == HrOk;
        using CancellationTokenRegistration cancelReg = hasCancellationId
            ? cancellationToken.Register(static state =>
            {
                Guid id = (Guid)state!;
                _ = WebAuthNCancelCurrentOperation(in id);
            }, cancellationId)
            : default;

        if (cancellationToken.IsCancellationRequested)
            return new HelloGetAssertionOutcome(HelloStatus.UserCancelled);

        nint assertionPtr = 0;
        try
        {
            byte[] allowedCred = request.AllowedCredentialId ?? [];
            fixed (char* credTypePtr = CredentialTypePublicKey)
            fixed (char* hashAlgPtr = HashAlgorithmSha256)
            fixed (byte* clientDataPtr = request.ClientDataJson)
            fixed (byte* allowedCredPtr = allowedCred)
            {
                var clientData = new WebAuthnClientData
                {
                    dwVersion = 1,
                    cbClientDataJSON = (uint)request.ClientDataJson.Length,
                    pbClientDataJSON = clientDataPtr,
                    pwszHashAlgId = hashAlgPtr,
                };

                var cred = new WebAuthnCredential
                {
                    dwVersion = 1,
                    cbId = (uint)allowedCred.Length,
                    pbId = allowedCred.Length > 0 ? allowedCredPtr : null,
                    pwszCredentialType = credTypePtr,
                };
                var credEx = new WebAuthnCredentialEx
                {
                    dwVersion = 1,
                    cbId = (uint)allowedCred.Length,
                    pbId = allowedCred.Length > 0 ? allowedCredPtr : null,
                    pwszCredentialType = credTypePtr,
                    dwTransports = CtapTransportInternal,
                };
                WebAuthnCredentialEx* credExPtr = &credEx;
                var allowList = new WebAuthnCredentialList
                {
                    cCredentials = allowedCred.Length > 0 ? 1u : 0u,
                    ppCredentials = allowedCred.Length > 0 ? &credExPtr : null,
                };

                Guid localCancelId = cancellationId;
                var options = new WebAuthnGetAssertionOptionsV4
                {
                    dwVersion = Math.Min(apiVersion, 4u),
                    dwTimeoutMilliseconds = (uint)Math.Max(1000, request.TimeoutMs),
                    CredentialList = (apiVersion < 4 && allowedCred.Length > 0)
                        ? new WebAuthnCredentials { cCredentials = 1, pCredentials = &cred }
                        : default,
                    dwAuthenticatorAttachment = AuthenticatorAttachmentPlatform,
                    dwUserVerificationRequirement = UserVerificationRequired,
                    dwFlags = 0,
                    pwszU2fAppId = null,
                    pbU2fAppId = null,
                    pCancellationId = hasCancellationId ? &localCancelId : null,
                    pAllowCredentialList = (apiVersion >= 4 && allowedCred.Length > 0) ? &allowList : null,
                };

                int hr = WebAuthNAuthenticatorGetAssertion(
                    ownerWindowHandle,
                    request.RpId,
                    in clientData,
                    in options,
                    out assertionPtr);

                if (hr != HrOk || assertionPtr == 0)
                    return new HelloGetAssertionOutcome(MapHResult(hr));

                WebAuthnAssertionV1* ass = (WebAuthnAssertionV1*)assertionPtr;
                if (ass->Credential.cbId == 0 || ass->Credential.cbId > HelloPipeProtocol.MaxCredentialIdLength
                    || ass->Credential.pbId == null
                    || ass->cbAuthenticatorData == 0 || ass->cbAuthenticatorData > HelloPipeProtocol.MaxAuthDataLength
                    || ass->pbAuthenticatorData == null
                    || ass->cbSignature == 0 || ass->cbSignature > HelloPipeProtocol.MaxSignatureLength
                    || ass->pbSignature == null
                    || ass->cbUserId > HelloPipeProtocol.MaxUserHandleLength)
                {
                    return new HelloGetAssertionOutcome(HelloStatus.Error);
                }

                byte[] credId = new ReadOnlySpan<byte>(ass->Credential.pbId, (int)ass->Credential.cbId).ToArray();
                byte[] authData = new ReadOnlySpan<byte>(ass->pbAuthenticatorData, (int)ass->cbAuthenticatorData).ToArray();
                byte[] signature = new ReadOnlySpan<byte>(ass->pbSignature, (int)ass->cbSignature).ToArray();
                // A9: omit user handle (length 0) if Windows reports cbUserId == 0.
                byte[] userHandle = (ass->cbUserId > 0 && ass->pbUserId != null)
                    ? new ReadOnlySpan<byte>(ass->pbUserId, (int)ass->cbUserId).ToArray()
                    : [];

                return new HelloGetAssertionOutcome(HelloStatus.Ok, credId, userHandle, authData, signature);
            }
        }
        finally
        {
            if (assertionPtr != 0)
                WebAuthNFreeAssertion(assertionPtr);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnRpEntityInformation
    {
        public uint dwVersion;
        public char* pwszId;
        public char* pwszName;
        public char* pwszIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnUserEntityInformation
    {
        public uint dwVersion;
        public uint cbId;
        public byte* pbId;
        public char* pwszName;
        public char* pwszIcon;
        public char* pwszDisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnClientData
    {
        public uint dwVersion;
        public uint cbClientDataJSON;
        public byte* pbClientDataJSON;
        public char* pwszHashAlgId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCoseCredentialParameter
    {
        public uint dwVersion;
        public char* pwszCredentialType;
        public int lAlg;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCoseCredentialParameters
    {
        public uint cCredentialParameters;
        public WebAuthnCoseCredentialParameter* pCredentialParameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCredential
    {
        public uint dwVersion;
        public uint cbId;
        public byte* pbId;
        public char* pwszCredentialType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCredentials
    {
        public uint cCredentials;
        public WebAuthnCredential* pCredentials;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnExtensions
    {
        public uint cExtensions;
        public nint pExtensions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCredentialEx
    {
        public uint dwVersion;
        public uint cbId;
        public byte* pbId;
        public char* pwszCredentialType;
        public uint dwTransports;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCredentialList
    {
        public uint cCredentials;
        public WebAuthnCredentialEx** ppCredentials;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnMakeCredentialOptionsV4
    {
        public uint dwVersion;
        public uint dwTimeoutMilliseconds;
        public WebAuthnCredentials CredentialList;
        public WebAuthnExtensions Extensions;
        public uint dwAuthenticatorAttachment;
        public int bRequireResidentKey;
        public uint dwUserVerificationRequirement;
        public uint dwAttestationConveyancePreference;
        public uint dwFlags;
        public Guid* pCancellationId;
        public WebAuthnCredentialList* pExcludeCredentialList;
        public uint dwEnterpriseAttestation;
        public uint dwLargeBlobSupport;
        public int bPreferResidentKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnGetAssertionOptionsV4
    {
        public uint dwVersion;
        public uint dwTimeoutMilliseconds;
        public WebAuthnCredentials CredentialList;
        public WebAuthnExtensions Extensions;
        public uint dwAuthenticatorAttachment;
        public uint dwUserVerificationRequirement;
        public uint dwFlags;
        public char* pwszU2fAppId;
        public int* pbU2fAppId;
        public Guid* pCancellationId;
        public WebAuthnCredentialList* pAllowCredentialList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnCredentialAttestationV1
    {
        public uint dwVersion;
        public char* pwszFormatType;
        public uint cbAuthenticatorData;
        public byte* pbAuthenticatorData;
        public uint cbAttestation;
        public byte* pbAttestation;
        public uint dwAttestationDecodeType;
        public nint pvAttestationDecode;
        public uint cbAttestationObject;
        public byte* pbAttestationObject;
        public uint cbCredentialId;
        public byte* pbCredentialId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WebAuthnAssertionV1
    {
        public uint dwVersion;
        public uint cbAuthenticatorData;
        public byte* pbAuthenticatorData;
        public uint cbSignature;
        public byte* pbSignature;
        public WebAuthnCredential Credential;
        public uint cbUserId;
        public byte* pbUserId;
    }

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WebAuthNGetApiVersionNumber();

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out int available);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNGetCancellationId(out Guid cancellationId);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNCancelCurrentOperation(in Guid cancellationId);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNAuthenticatorMakeCredential(
        nint hWnd,
        in WebAuthnRpEntityInformation pRpInformation,
        in WebAuthnUserEntityInformation pUserInformation,
        in WebAuthnCoseCredentialParameters pPubKeyCredParams,
        in WebAuthnClientData pWebAuthNClientData,
        in WebAuthnMakeCredentialOptionsV4 pWebAuthNMakeCredentialOptions,
        out nint ppWebAuthNCredentialAttestation);

    [LibraryImport("webauthn.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNAuthenticatorGetAssertion(
        nint hWnd,
        string pwszRpId,
        in WebAuthnClientData pWebAuthNClientData,
        in WebAuthnGetAssertionOptionsV4 pWebAuthNGetAssertionOptions,
        out nint ppWebAuthNAssertion);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WebAuthNFreeCredentialAttestation(nint pWebAuthNCredentialAttestation);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WebAuthNFreeAssertion(nint pWebAuthNAssertion);

    [LibraryImport("webauthn.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WebAuthNDeletePlatformCredential(uint cbCredentialId, byte* pbCredentialId);
}
