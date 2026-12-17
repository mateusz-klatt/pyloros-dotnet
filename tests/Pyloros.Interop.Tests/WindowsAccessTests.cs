using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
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

    [WindowsFact]
    public void UnsupportedAceAndInvalidHandlesAreRejected()
    {
        var user = new SecurityIdentifier(UserSid);
        var callbackDescriptor = new RawSecurityDescriptor("O:SYD:");
        callbackDescriptor.DiscretionaryAcl!.InsertAce(
            0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, 0x00120089, user, isCallback: true, opaque: [0, 0, 0, 0]));
        Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsNativeLibrary.VerifyAccess(callbackDescriptor, user, ForbiddenFileRights));

        var directory = Directory.CreateDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            $"PylorosHandleTest-{Guid.NewGuid():N}"));
        string first = Path.Combine(directory.FullName, "first.dll");
        string second = Path.Combine(directory.FullName, "second.dll");
        try
        {
            File.WriteAllText(first, "first");
            File.WriteAllText(second, "second");

            using var invalidHandle = new SafeFileHandle(0, ownsHandle: false);
            Assert.Throws<Win32Exception>(() => WindowsNativeLibrary.VerifyFile(first, invalidHandle));

            using (var stream = File.OpenRead(first))
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    WindowsNativeLibrary.VerifyFile(second, stream.SafeFileHandle));
                Assert.Throws<Win32Exception>(() =>
                    WindowsNativeLibrary.VerifyLoadedImage((nint)0x1234, stream.SafeFileHandle));
                Assert.Throws<Win32Exception>(() =>
                    WindowsNativeLibrary.SameFile(invalidHandle, stream.SafeFileHandle));
            }

            using (var dirHandle = WindowsLoaderInterop.OpenFile(
                       directory.FullName, WindowsLoaderInterop.ReadAttributes,
                       FileShare.Read | FileShare.Write | FileShare.Delete, 0,
                       WindowsLoaderInterop.OpenExisting,
                       WindowsLoaderInterop.BackupSemantics | WindowsLoaderInterop.OpenReparsePoint, 0))
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    WindowsNativeLibrary.VerifyFile(directory.FullName, dirHandle));
            }

            using (var noReadControl = WindowsLoaderInterop.OpenFile(
                       first, WindowsLoaderInterop.ReadAttributes, FileShare.Read, 0,
                       WindowsLoaderInterop.OpenExisting, WindowsLoaderInterop.OpenReparsePoint, 0))
            {
                Assert.Throws<Win32Exception>(() =>
                    WindowsNativeLibrary.VerifyFile(first, noReadControl));
            }

            Assert.Throws<Win32Exception>(() =>
                WindowsNativeLibrary.PinParents(Path.Combine(directory.FullName, "missing", "pyloros.dll")));
            Assert.Throws<Win32Exception>(() =>
                WindowsNativeLibrary.LoadImage(Path.Combine(directory.FullName, "missing.dll")));
            Assert.Throws<BadImageFormatException>(() =>
                Native.LoadCompatibleLibrary(Path.Combine(Environment.SystemDirectory, "version.dll")));
        }
        finally
        {
            File.Delete(second);
            File.Delete(first);
            directory.Delete();
        }
    }

    [WindowsFact]
    public void JunctionsLoopsAndSubstDrivesAreHandledSafely()
    {
        var root = Directory.CreateDirectory(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            $"PylorosLinkTest-{Guid.NewGuid():N}"));
        string targetDir = Path.Combine(root.FullName, "target");
        string junctionDir = Path.Combine(root.FullName, "junction");
        string loopA = Path.Combine(root.FullName, "loop-a");
        string loopB = Path.Combine(root.FullName, "loop-b");
        string targetFile = Path.Combine(targetDir, "pyloros.dll");
        char? substDrive = FindUnusedDriveLetter();
        bool substMounted = false;
        try
        {
            Directory.CreateDirectory(targetDir);
            File.WriteAllText(targetFile, "fixture");

            CreateJunction(junctionDir, targetDir);
            Assert.Equal(targetFile, WindowsNativeLibrary.ResolvePath(Path.Combine(junctionDir, "pyloros.dll")));

            // Junction pointing to an untrusted target directory is resolved and rejected by PinParents.
            var targetInfo = new DirectoryInfo(targetDir);
            var targetAccess = targetInfo.GetAccessControl();
            targetAccess.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(ForeignSid), FileSystemRights.WriteData, AccessControlType.Allow));
            targetInfo.SetAccessControl(targetAccess);
            string resolvedViaJunction = WindowsNativeLibrary.ResolvePath(Path.Combine(junctionDir, "pyloros.dll"));
            Assert.Throws<UnauthorizedAccessException>(() =>
            {
                using var handles = WindowsNativeLibrary.PinParents(resolvedViaJunction);
            });

            // Cyclic directory junctions stop at the link limit instead of looping forever.
            CreateJunction(loopA, loopB);
            CreateJunction(loopB, loopA);
            Assert.Throws<IOException>(() =>
                WindowsNativeLibrary.ResolvePath(Path.Combine(loopA, "pyloros.dll")));

            if (substDrive is { } drive)
            {
                Assert.Throws<Win32Exception>(() =>
                    WindowsNativeLibrary.ResolvePath($@"{drive}:\pyloros.dll"));

                RunSystemTool("subst.exe", [$"{drive}:", targetDir]);
                substMounted = true;
                Assert.Throws<UnauthorizedAccessException>(() =>
                    WindowsNativeLibrary.ResolvePath($@"{drive}:\pyloros.dll"));
            }
        }
        finally
        {
            if (substMounted && substDrive is { } drive)
                RunSystemTool("subst.exe", [$"{drive}:", "/D"]);
            if (Directory.Exists(loopA))
                Directory.Delete(loopA);
            if (Directory.Exists(loopB))
                Directory.Delete(loopB);
            if (Directory.Exists(junctionDir))
                Directory.Delete(junctionDir);
            if (File.Exists(targetFile))
                File.Delete(targetFile);
            if (Directory.Exists(targetDir))
                Directory.Delete(targetDir);
            if (Directory.Exists(root.FullName))
                root.Delete();
        }
    }

    private static char? FindUnusedDriveLetter()
    {
        var used = new HashSet<char>(
            DriveInfo.GetDrives().Select(drive => char.ToUpperInvariant(drive.Name[0])));
        for (char letter = 'Z'; letter >= 'D'; letter--)
        {
            if (!used.Contains(letter) && !Directory.Exists($@"{letter}:\"))
                return letter;
        }
        return null;
    }

    private static void CreateJunction(string linkPath, string targetPath) =>
        RunSystemTool("cmd.exe", ["/c", "mklink", "/J", linkPath, targetPath]);

    private static void RunSystemTool(string executable, string[] arguments)
    {
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, executable))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments)
            startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Failed to start {executable}.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(15000) && process.ExitCode == 0,
            $"{executable} failed ({process.ExitCode}): {stdout}{stderr}");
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
