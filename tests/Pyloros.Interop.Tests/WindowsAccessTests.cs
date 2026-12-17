using System.Runtime.InteropServices;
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

    [WindowsFact]
    public void NetworkDeviceAndDriveRelativePathsAreRejected()
    {
        string[] paths = [@"\\example.invalid\share\pyloros.dll", @"\\?\C:\pyloros.dll",
            @"\\.\C:\pyloros.dll", @"\??\C:\pyloros.dll", "C:pyloros.dll"];
        foreach (string path in paths)
            Assert.Throws<ArgumentException>(() => WindowsNativeLibrary.ResolvePath(path));
    }

    [WindowsFact]
    public void OnlyTheCurrentDirectLocalDeviceMappingIsAccepted()
    {
        const string localVolume = "\\Device\\HarddiskVolume7\0";
        const string mappedDirectory = "\\??\\C:\\Fixtures\0";
        const string prefixedDirectory = "\\Device\\HarddiskVolume7\\Fixtures\0";

        Assert.True(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Fixed, localVolume + mappedDirectory));
        Assert.False(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Fixed, mappedDirectory + localVolume));
        Assert.False(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Fixed, prefixedDirectory));
        Assert.False(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Network, localVolume));
        Assert.False(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Unknown, localVolume));
        Assert.False(WindowsNativeLibrary.IsDirectLocalDrive(DriveType.Fixed, localVolume.TrimEnd('\0')));
    }

    [WindowsFact]
    public void LoadedFixtureMustMatchTheOriginalFile()
    {
        string fixtureDirectory = Environment.GetEnvironmentVariable("PYLOROS_TEST_NATIVE_DIR")
            ?? throw new InvalidOperationException("Set PYLOROS_TEST_NATIVE_DIR to the native fixture output directory.");
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            $"PylorosLoaderTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        string file = Path.Combine(directory, "pyloros.dll");
        string other = Path.Combine(directory, "another-fixture.dll");
        try
        {
            File.Copy(Path.Combine(fixtureDirectory, "pyloros.dll"), file);
            File.Copy(file, other);
            string path = WindowsNativeLibrary.ResolvePath(file);
            using var parents = WindowsNativeLibrary.PinParents(path);
            using var image = File.OpenRead(path);
            WindowsNativeLibrary.VerifyFile(path, image.SafeFileHandle);
            nint module = WindowsNativeLibrary.LoadImage(path);
            try
            {
                WindowsNativeLibrary.VerifyLoadedImage(module, image.SafeFileHandle);
                Assert.Throws<InvalidOperationException>(() => WindowsNativeLibrary.LoadImage(path));
                using var anotherImage = File.OpenRead(other);
                Assert.Throws<BadImageFormatException>(() =>
                    WindowsNativeLibrary.VerifyLoadedImage(module, anotherImage.SafeFileHandle));
            }
            finally
            {
                NativeLibrary.Free(module);
            }
        }
        finally
        {
            File.Delete(other);
            File.Delete(file);
            Directory.Delete(directory);
        }
    }

    [WindowsFact]
    public void FileAndParentRejectUntrustedWritePermissions()
    {
        var directory = Directory.CreateDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            $"PylorosAccessTest-{Guid.NewGuid():N}"));
        var file = new FileInfo(Path.Combine(directory.FullName, "permissions.txt"));
        var foreign = new SecurityIdentifier(ForeignSid);
        try
        {
            File.WriteAllText(file.FullName, "Test fixture for Windows access checks.");
            var fileAccess = file.GetAccessControl();
            fileAccess.AddAccessRule(new FileSystemAccessRule(
                foreign, FileSystemRights.WriteData, AccessControlType.Allow));
            file.SetAccessControl(fileAccess);
            using (var stream = file.OpenRead())
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    WindowsNativeLibrary.VerifyFile(file.FullName, stream.SafeFileHandle));
            }

            var directoryAccess = directory.GetAccessControl();
            directoryAccess.AddAccessRule(new FileSystemAccessRule(
                foreign, FileSystemRights.DeleteSubdirectoriesAndFiles, AccessControlType.Allow));
            directory.SetAccessControl(directoryAccess);
            Assert.Throws<UnauthorizedAccessException>(() =>
            {
                using var handles = WindowsNativeLibrary.PinParents(file.FullName);
            });
        }
        finally
        {
            file.Delete();
            directory.Delete();
        }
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
