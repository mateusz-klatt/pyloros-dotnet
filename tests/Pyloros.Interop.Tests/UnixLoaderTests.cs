using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Xunit;
using static Pyloros.Interop.Tests.LoaderProbe;

namespace Pyloros.Interop.Tests;

/// <summary>
/// The Linux and macOS rules of <see cref="PylorosNativeLibrary.Load"/>, checked with real files.
/// Each test starts with a copy of the library that passes, so a refusal can come only from the one
/// change that the test makes after that.
/// </summary>
[UnsupportedOSPlatform("windows")]
[Trait("Category", "Unix")]
public sealed class UnixLoaderTests : IDisposable
{
    internal const UnixFileMode OnlyOwnerWrites = UnixFileMode.UserRead | UnixFileMode.UserWrite
        | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    private const string OpenToOthers = "can be changed by its group or by everybody";
    private const string AnotherOwner = "belongs to another account";

    private readonly string _above;
    private readonly string _directory;
    private readonly string _library;
    private string? _pathWithAccessList;

    public UnixLoaderTests()
    {
        string fixtures = Environment.GetEnvironmentVariable("PYLOROS_TEST_NATIVE_DIR")
            ?? throw new InvalidOperationException("Set PYLOROS_TEST_NATIVE_DIR to the native fixture output directory.");
        string fixture = Path.Combine(fixtures, "libpyloros_during_load" + (OperatingSystem.IsMacOS() ? ".dylib" : ".so"));
        byte[] content = File.ReadAllBytes(fixture); // A missing fixture must not leave a directory behind.

        // On macOS this is below ~/Library, which has an access list entry of the system.
        _above = Path.Combine(UnixNativeLibrary.ResolvePath(LoaderProcessTests.SafeDirectory),
            $"PylorosLoaderRules-{Guid.NewGuid():N}");
        _directory = Path.Combine(_above, "lib");
        _library = Path.Combine(_directory, "library");
        Directory.CreateDirectory(_directory);
        File.WriteAllBytes(_library, content);
        foreach (string path in new[] { _above, _directory, _library })
            File.SetUnixFileMode(path, OnlyOwnerWrites);
        UnixNativeLibrary.VerifyLocation(_library);
    }

    public void Dispose()
    {
        if (_pathWithAccessList is not null)
            Run("/bin/chmod", "-N", _pathWithAccessList); // An entry against deletion would stop the next line.
        Directory.Delete(_above, recursive: true);
    }

    [UnixTheory]
    [InlineData("library", UnixFileMode.GroupWrite)]
    [InlineData("library", UnixFileMode.OtherWrite)]
    [InlineData("directory", UnixFileMode.GroupWrite)]
    [InlineData("directory", UnixFileMode.OtherWrite)]
    [InlineData("above", UnixFileMode.GroupWrite)]
    [InlineData("above", UnixFileMode.OtherWrite)]
    // Like /tmp: others may add files there, but not delete those of this account.
    [InlineData("above", UnixFileMode.OtherWrite | UnixFileMode.StickyBit)]
    public void WritePermissionForOthersIsRefused(string target, UnixFileMode permission)
    {
        string path = PathOf(target);
        File.SetUnixFileMode(path, OnlyOwnerWrites | permission);
        AssertRefused(path, OpenToOthers);
    }

    [NewOwnerTheory]
    [InlineData("library")]
    [InlineData("directory")]
    [InlineData("above")]
    public void OwnerMustBeRootOrThisAccount(string target)
    {
        string path = PathOf(target);
        try
        {
            Run("/usr/bin/sudo", "-n", "chown", "0", path);
            UnixNativeLibrary.VerifyLocation(_library);
            Run("/usr/bin/sudo", "-n", "chown", "1", path); // daemon, on Linux and macOS
            AssertRefused(path, AnotherOwner);
        }
        finally
        {
            Run("/usr/bin/sudo", "-n", "chown", $"{UnixNativeLibrary.EffectiveUser}", path);
        }
    }

    [UnixTheory]
    [InlineData(0u, 501u, null)]
    [InlineData(501u, 501u, null)]
    [InlineData(502u, 501u, AnotherOwner)]
    [InlineData(501u, 0u, AnotherOwner)]
    public void OwnerIsComparedWithTheEffectiveUser(uint owner, uint user, string? problem)
    {
        var entry = new UnixEntry(
            UnixNativeLibrary.FileType | (uint)OnlyOwnerWrites, owner, Device: 1, Inode: 1,
            Size: 1, ModifiedSeconds: 1, ModifiedNanoseconds: 0);
        Assert.Equal(problem, UnixNativeLibrary.FindProblem(entry, UnixNativeLibrary.FileType, user));
    }

    [MacTheory]
    [InlineData("library", "everyone allow write")]
    [InlineData("library", "everyone allow append")]
    [InlineData("library", "everyone allow delete")]
    [InlineData("library", "everyone allow writeattr")]
    [InlineData("library", "everyone allow writeextattr")]
    [InlineData("library", "everyone allow writesecurity")]
    [InlineData("library", "everyone allow chown")]
    [InlineData("directory", "everyone allow add_file")]
    [InlineData("directory", "everyone allow add_subdirectory")]
    [InlineData("directory", "everyone allow delete_child")]
    [InlineData("above", "everyone allow delete_child")]
    public void AccessListForChangesIsRefused(string target, string entry)
    {
        string path = PathOf(target);
        AddAccess(path, "daemon allow readattr", position: 0);
        UnixNativeLibrary.VerifyLocation(_library);
        AddAccess(path, entry, position: 1);
        AssertRefused(path, "has an access list that allows changes");
    }

    [MacTheory]
    [InlineData("library", "everyone allow read,execute,readattr,readextattr,readsecurity")]
    [InlineData("directory", "everyone allow list,search,readattr,readextattr,readsecurity")]
    [InlineData("directory", "everyone deny delete")]
    [InlineData("above", "everyone deny delete,delete_child,add_file")]
    public void AccessListWithoutNewRightsIsAccepted(string target, string entry)
    {
        AddAccess(PathOf(target), entry, position: 0);
        UnixNativeLibrary.VerifyLocation(_library);
    }

    [MacTheory]
    [InlineData("library")]
    [InlineData("directory")]
    public void UnreadableAccessListIsRefused(string target)
    {
        string path = PathOf(target);
        AddAccess(path, "everyone deny readsecurity", position: 0);
        AssertRefused(path, "cannot be checked");
    }

    [UnixFact]
    public void AnythingElseThatCannotBeReadIsRefused()
    {
        string tooLong = Path.Combine(_directory, new string('x', 300));
        var error = Assert.Throws<UnauthorizedAccessException>(() => UnixNativeLibrary.VerifyLocation(tooLong));
        Assert.Contains($"{tooLong} cannot be checked (", error.Message);
    }

    [UnixFact]
    public void MissingLibraryIsReportedAsMissing()
    {
        File.Delete(_library);
        var error = Assert.Throws<FileNotFoundException>(() => UnixNativeLibrary.VerifyLocation(_library));
        Assert.Equal(_library, error.FileName);
    }

    [UnixTheory]
    [InlineData("library", "is not a regular file")]
    [InlineData("directory", "is not a directory")]
    public void LinkThatReplacesAResolvedPathIsRefused(string target, string reason)
    {
        string path = PathOf(target);
        Directory.Move(path, path + ".moved");
        File.CreateSymbolicLink(path, path + ".moved");
        AssertRefused(path, reason);
    }

    [UnixFact]
    public void LinksLeadToTheRealPath()
    {
        // In "deep/..", the system goes to the parent of the real directory.
        Directory.CreateDirectory(Path.Combine(_directory, "inner"));
        File.CreateSymbolicLink(Path.Combine(_above, "deep"), "lib/./inner");
        File.CreateSymbolicLink(Path.Combine(_above, "relative"), "deep/../library");
        string absolute = Path.Combine(_above, "absolute");
        File.CreateSymbolicLink(absolute, Path.Combine(_above, "relative"));

        Assert.Equal(File.ReadAllBytes(_library), File.ReadAllBytes(absolute));
        Assert.Equal(_library, UnixNativeLibrary.ResolvePath(absolute));
        // In the given path, two dots are removed before any link is followed.
        Assert.Equal(Path.Combine(_above, "library"),
            UnixNativeLibrary.ResolvePath(Path.Combine(_above, "deep", "..", "library")));
        Assert.Equal("/", UnixNativeLibrary.ResolvePath("/"));
    }

    [UnixFact]
    public void EndlessLinksAreRefused()
    {
        string first = Path.Combine(_above, "first");
        File.CreateSymbolicLink(first, "second");
        File.CreateSymbolicLink(Path.Combine(_above, "second"), "first");
        Assert.Throws<IOException>(() => UnixNativeLibrary.ResolvePath(first));
    }

    [UnixFact]
    public void OverwrittenLibraryWithSameInodeIsRefused()
    {
        UnixEntry verified = UnixNativeLibrary.VerifyLocation(_library);
        UnixNativeLibrary.VerifyUnchanged(_library, verified);

        // Same file, new timestamp only.
        DateTime originalTime = File.GetLastWriteTimeUtc(_library);
        File.SetLastWriteTimeUtc(_library, originalTime.AddSeconds(2));
        UnixEntry retimed = UnixNativeLibrary.VerifyLocation(_library);
        Assert.Equal(verified.Inode, retimed.Inode);
        Assert.Equal(verified.Size, retimed.Size);
        Assert.NotEqual(verified.ModifiedSeconds, retimed.ModifiedSeconds);
        Assert.Throws<BadImageFormatException>(() => UnixNativeLibrary.VerifyUnchanged(_library, verified));

        // Same file and timestamp, new size only.
        using (FileStream stream = new(_library, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            stream.Seek(0, SeekOrigin.End);
            stream.WriteByte(0);
        }
        File.SetLastWriteTimeUtc(_library, originalTime);
        UnixEntry resized = UnixNativeLibrary.VerifyLocation(_library);
        Assert.Equal(verified.Inode, resized.Inode);
        Assert.Equal(verified.Size + 1, resized.Size);
        Assert.Throws<BadImageFormatException>(() => UnixNativeLibrary.VerifyUnchanged(_library, verified));

        // Synthetic sub-second change (filesystems vary in timestamp precision).
        Assert.Throws<BadImageFormatException>(() =>
            UnixNativeLibrary.VerifyUnchanged(_library, resized with { ModifiedNanoseconds = resized.ModifiedNanoseconds + 1 }));
    }

    [UnixFact]
    public Task RefusedLoadCanBeRepeated() => Probe(UnixLoaderProbe.RefusesThenLoads);

    [UnixFact]
    public Task LibraryThatIsReplacedDuringTheLoadIsRefused() => Probe(UnixLoaderProbe.RefusesReplacedLibrary);

    private Task Probe(string scenario) => LoaderProcessTests.RunProbe(scenario, _library, _library);

    private string PathOf(string target) => target switch
    {
        "library" => _library,
        "directory" => _directory,
        "above" => _above,
        _ => throw new ArgumentOutOfRangeException(nameof(target), target, "Unknown target."),
    };

    private void AddAccess(string path, string entry, int position)
    {
        _pathWithAccessList = path;
        Run("/bin/chmod", "+a#", $"{position}", entry, path);
    }

    private void AssertRefused(string path, string reason)
    {
        var error = Assert.Throws<UnauthorizedAccessException>(() => UnixNativeLibrary.VerifyLocation(_library));
        Assert.Contains($"because {path} {reason}", error.Message);
    }

    private static void Run(string program, params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(program, arguments) { RedirectStandardError = true })!;
        string errors = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"{program} {string.Join(' ', arguments)}: {errors}");
    }
}

/// <summary>The part of <see cref="UnixLoaderTests"/> that runs in the fresh process.</summary>
[UnsupportedOSPlatform("windows")]
internal static class UnixLoaderProbe
{
    internal const string Prefix = "unix-";
    internal const string RefusesThenLoads = Prefix + "refuses-then-loads";
    internal const string RefusesReplacedLibrary = Prefix + "refuses-replaced-library";

    internal static int Run(string scenario, string library)
    {
        byte[] digest = SHA256.HashData(File.ReadAllBytes(library));
        void Load() => PylorosNativeLibrary.Load(library, digest);
        switch (scenario)
        {
            case RefusesThenLoads:
                string directory = Path.GetDirectoryName(library)!;
                File.SetUnixFileMode(directory, UnixLoaderTests.OnlyOwnerWrites | UnixFileMode.OtherWrite);
                Assert.Throws<UnauthorizedAccessException>(Load);
                AssertNothingLoaded(library);

                File.SetUnixFileMode(directory, UnixLoaderTests.OnlyOwnerWrites);
                string link = library + "-link";
                File.CreateSymbolicLink(link, library);
                PylorosNativeLibrary.Load(link, digest);
                Load(); // The same file, so this does nothing.
                UseLibrary(library);
                return 0;

            case RefusesReplacedLibrary:
                // This library moves the update into its own place while it is being loaded. It only
                // finds the update if the real path is loaded, and not the link.
                string update = library + ".update";
                File.Copy(library, update);
                string other = library + "-link";
                File.CreateSymbolicLink(other, library);
                Assert.Throws<BadImageFormatException>(() => PylorosNativeLibrary.Load(other, digest));
                Assert.False(File.Exists(update));
                Assert.IsType<BadImageFormatException>(Assert.Throws<InvalidOperationException>(Load).InnerException);
                return 0;
        }
        return 2;
    }
}
