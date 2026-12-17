using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace Pyloros.Interop.Tests;

[SupportedOSPlatform("windows")]
[Trait("Category", "Windows")]
public sealed class WindowsAccessTests
{
    private const string UserSid = "S-1-5-21-1-2-3-1001";
    private const string ForeignSid = "S-1-5-21-1-2-3-1002";
    private const uint ForbiddenFileRights = (uint)(FileSystemRights.WriteData | FileSystemRights.AppendData
        | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);

    [WindowsFact]
    public void EveryoneCanReadButCannotWrite()
    {
        var user = new SecurityIdentifier(UserSid);

        WindowsNativeLibrary.VerifyAccess(new RawSecurityDescriptor("O:SYD:(A;;GR;;;WD)"), user, ForbiddenFileRights);
        Assert.Throws<UnauthorizedAccessException>(() => WindowsNativeLibrary.VerifyAccess(
            new RawSecurityDescriptor("O:SYD:(A;;GW;;;WD)"), user, ForbiddenFileRights));
        Assert.Throws<UnauthorizedAccessException>(() => WindowsNativeLibrary.VerifyAccess(
            new RawSecurityDescriptor("O:SYD:(A;;GA;;;WD)"), user, ForbiddenFileRights));
    }

    [WindowsFact]
    public void OwnerMustBeTrustedEvenWithAnEmptyDacl()
    {
        var user = new SecurityIdentifier(UserSid);
        var trusted = new RawSecurityDescriptor($"O:{UserSid}D:");
        var foreign = new RawSecurityDescriptor($"O:{ForeignSid}D:");

        WindowsNativeLibrary.VerifyAccess(trusted, user, ForbiddenFileRights);
        Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsNativeLibrary.VerifyAccess(foreign, user, ForbiddenFileRights));
    }

    [WindowsFact]
    public void NullDaclIsRejectedEvenForATrustedOwner()
    {
        var user = new SecurityIdentifier(UserSid);
        var descriptor = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, user, null, null, null);

        Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsNativeLibrary.VerifyAccess(descriptor, user, ForbiddenFileRights));
    }

    [WindowsFact]
    public void InheritOnlyWriteDoesNotGrantAccessToTheCurrentObject()
    {
        var user = new SecurityIdentifier(UserSid);
        var descriptor = new RawSecurityDescriptor("O:SYD:(A;OIIO;GW;;;WD)");

        WindowsNativeLibrary.VerifyAccess(descriptor, user, ForbiddenFileRights);
    }

    private sealed class WindowsFactAttribute : FactAttribute
    {
        public WindowsFactAttribute()
        {
            if (!OperatingSystem.IsWindows())
                Skip = "Windows security descriptor tests require Windows.";
        }
    }
}
