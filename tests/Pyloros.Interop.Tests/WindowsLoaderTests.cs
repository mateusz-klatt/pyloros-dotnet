using System.ComponentModel;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Xunit;

namespace Pyloros.Interop.Tests;

/// <summary>
/// The Windows rules of <see cref="PylorosNativeLibrary.Load"/>, checked with real files in fresh processes.
/// Where a load must fail, the same copy of the library first loads from the same place.
/// The failure can therefore come only from the one change that the test makes after that.
/// </summary>
[SupportedOSPlatform("windows")]
[Trait("Category", "Windows")]
public sealed class WindowsLoaderTests
{
    [ElevatedWindowsFact]
    public async Task LibraryUnderProgramFilesLoadsWithInheritedPermissions()
    {
        using var copy = new LibraryCopy(place: Environment.SpecialFolder.ProgramFiles);
        Assert.False(new DirectoryInfo(copy.Above).GetAccessControl().AreAccessRulesProtected);
        Assert.False(new DirectoryInfo(copy.Folder).GetAccessControl().AreAccessRulesProtected);
        Assert.False(new FileInfo(copy.Library).GetAccessControl().AreAccessRulesProtected);

        await Probe(WindowsLoaderProbe.Loads, copy);
    }

    [NewAccountFact]
    public async Task LibraryThatAnAdministratorInstalledLoadsForANormalUser()
    {
        using var copy = new LibraryCopy(place: Environment.SpecialFolder.ProgramFiles);
        using var user = new WindowsNormalUser(copy.Above, copy.Original);
        Assert.Equal(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            new FileInfo(copy.Library).GetAccessControl().GetOwner(typeof(SecurityIdentifier)));

        await user.RunProbe(WindowsLoaderProbe.LoadsForNormalUser, copy.Library);
    }

    [NewAccountTheory]
    [InlineData("directory")]
    [InlineData("above")]
    public async Task PermissionsThatTheUserCannotReadAreRefused(string target)
    {
        // An administrator or the owner could read them anyway.
        using var copy = new LibraryCopy(place: Environment.SpecialFolder.ProgramFiles);
        using var user = new WindowsNormalUser(copy.Above, copy.Original);
        await user.RunProbe(WindowsLoaderProbe.LoadsForNormalUser, copy.Library);

        copy.DenyReadingPermissions(target, user.Name);

        await user.RunProbe(WindowsLoaderProbe.RefusesUnreadablePermissions, copy.Library);
    }

    [WindowsFact]
    public async Task LoadedLibraryCannotBeWrittenRenamedOrDeleted()
    {
        using var copy = new LibraryCopy();

        await Probe(WindowsLoaderProbe.KeepsFileOpen, copy);
    }

    [WindowsFact]
    public async Task LibraryCannotBeChangedWhileItIsBeingLoaded()
    {
        // This library tries the changes in its DllMain. The renames work when Windows alone loads it.
        using var copy = new LibraryCopy("pyloros_during_load.dll");
        await Probe(WindowsLoaderProbe.OrdinaryLoadAllowsRenames, copy);

        // While no process has it loaded, the file can also be written and deleted.
        File.WriteAllBytes(copy.Library, File.ReadAllBytes(copy.Original));
        File.Delete(copy.Library);
        File.Copy(copy.Original, copy.Library);
        await Probe(WindowsLoaderProbe.PreventsChangesDuringLoad, copy);
    }

    [WindowsFact]
    public async Task FileMappedForWritingIsRefused()
    {
        using var copy = new LibraryCopy();
        await Probe(WindowsLoaderProbe.Loads, copy);

        using (MemoryMappedViewAccessor view = MapForWriting(copy.Library))
        {
            // Only the mapping is left. An open handle would prevent the rename, see MapForWriting.
            File.Move(copy.Library, copy.Library + ".moved");
            File.Move(copy.Library + ".moved", copy.Library);

            // Change one byte through the mapping, see it in the file, and put it back.
            byte[] original = File.ReadAllBytes(copy.Original);
            long last = original.Length - 1;
            byte changed = (byte)~original[last];
            view.Write(last, changed);
            Assert.Equal(changed, ReadShared(copy.Library)[last]);
            view.Write(last, original[last]);
            Assert.Equal(original, ReadShared(copy.Library));

            await Probe(WindowsLoaderProbe.RefusesOpenWriter, copy);
        }

        await Probe(WindowsLoaderProbe.Loads, copy);
    }

    [ElevatedWindowsFact]
    public async Task LinkToANetworkShareIsRefused()
    {
        using var copy = new LibraryCopy();
        string link = Path.Combine(copy.Above, "link");
        string linkedLibrary = Path.Combine(link, "pyloros.dll");
        Directory.CreateSymbolicLink(link, copy.Folder);
        await Probe(WindowsLoaderProbe.Loads, copy, linkedLibrary);

        // The same directory, now through the administrative share of this computer.
        Directory.Delete(link);
        Directory.CreateSymbolicLink(link, $@"\\localhost\{copy.Folder[0]}$\{copy.Folder[3..]}");
        Assert.Equal(File.ReadAllBytes(copy.Original), File.ReadAllBytes(linkedLibrary));

        await Probe(WindowsLoaderProbe.RefusesNetworkPath, copy, linkedLibrary);
    }

    [WindowsFact]
    public async Task AnotherLoadedModuleWithTheSameNameDoesNotMatter()
    {
        using var copy = new LibraryCopy();
        string other = WindowsLoaderProbe.OtherModule(copy.Library);
        Directory.CreateDirectory(Path.GetDirectoryName(other)!);
        File.Copy(Path.Combine(Environment.SystemDirectory, "version.dll"), other);

        await Probe(WindowsLoaderProbe.IgnoresOtherModule, copy);
    }

    // The letters are those of icacls.
    [WindowsTheory]
    [InlineData("file", "WD")]
    [InlineData("file", "AD")]
    [InlineData("file", "DE")]
    [InlineData("file", "WDAC")]
    [InlineData("file", "WO")]
    [InlineData("directory", "WD")]
    [InlineData("directory", "DC")]
    [InlineData("directory", "DE")]
    [InlineData("directory", "WDAC")]
    [InlineData("directory", "WO")]
    [InlineData("above", "DC")]
    [InlineData("above", "DE")]
    [InlineData("above", "WDAC")]
    [InlineData("above", "WO")]
    public async Task OneForbiddenPermissionForAnotherAccountIsRefused(string target, string permission)
    {
        using var copy = new LibraryCopy();
        await Probe(WindowsLoaderProbe.Loads, copy);

        copy.GrantEveryone(target, permission);

        await Probe(WindowsLoaderProbe.RefusesPermission, copy);
    }

    [WindowsTheory]
    [InlineData("file", "RX")]
    [InlineData("directory", "RX")]
    [InlineData("above", "RX")]
    // Another account may add directories next to the library, and files or directories further up.
    [InlineData("directory", "AD")]
    [InlineData("above", "WD")]
    [InlineData("above", "AD")]
    public async Task HarmlessPermissionForAnotherAccountIsAccepted(string target, string permission)
    {
        using var copy = new LibraryCopy();

        copy.GrantEveryone(target, permission);

        await Probe(WindowsLoaderProbe.Loads, copy);
    }

    private static Task Probe(string scenario, LibraryCopy copy, string? library = null) =>
        LoaderProcessTests.RunProbe(scenario, library ?? copy.Library, copy.Original);

    // Only the mapped view stays open when this returns. The file is opened without FileShare.Delete.
    private static MemoryMappedViewAccessor MapForWriting(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        using var mapping = MemoryMappedFile.CreateFromFile(file, mapName: null, capacity: 0,
            MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: true);
        return mapping.CreateViewAccessor(0, 0, MemoryMappedFileAccess.ReadWrite);
    }

    private static byte[] ReadShared(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var content = new byte[file.Length];
        file.ReadExactly(content);
        return content;
    }

    /// <summary>A copy of the test library in <c>lib\pyloros.dll</c> under a new directory.</summary>
    private sealed class LibraryCopy : IDisposable
    {
        internal LibraryCopy(string fixture = "pyloros.dll",
            Environment.SpecialFolder place = Environment.SpecialFolder.LocalApplicationData)
        {
            string fixtures = Environment.GetEnvironmentVariable("PYLOROS_TEST_NATIVE_DIR")
                ?? throw new InvalidOperationException("Set PYLOROS_TEST_NATIVE_DIR to the native fixture output directory.");
            Original = Path.GetFullPath(Path.Combine(fixtures, fixture));
            byte[] content = File.ReadAllBytes(Original); // A missing fixture must not leave a directory behind.
            Above = Path.Combine(Environment.GetFolderPath(place), $"PylorosLoaderRules-{Guid.NewGuid():N}");
            Folder = Path.Combine(Above, "lib");
            Library = Path.Combine(Folder, "pyloros.dll");
            Directory.CreateDirectory(Folder);
            File.WriteAllBytes(Library, content);
        }

        internal string Original { get; }

        internal string Above { get; }

        internal string Folder { get; }

        internal string Library { get; }

        internal void GrantEveryone(string target, string permission) =>
            ChangePermissions(target, "/grant", $"*S-1-1-0:({permission})");

        internal void DenyReadingPermissions(string target, string account) =>
            ChangePermissions(target, "/deny", $"{account}:(RC)");

        private void ChangePermissions(string target, string change, string entry)
        {
            string path = target switch
            {
                "file" => Library,
                "directory" => Folder,
                "above" => Above,
                _ => throw new ArgumentOutOfRangeException(nameof(target), target, "Unknown target."),
            };
            WindowsAccessTests.RunSystemTool("icacls.exe", [path, change, entry]);
        }

        public void Dispose() => Directory.Delete(Above, recursive: true);
    }
}

/// <summary>The part of <see cref="WindowsLoaderTests"/> that runs in the fresh process.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsLoaderProbe
{
    internal const string Prefix = "windows-";
    internal const string Loads = Prefix + "loads";
    internal const string LoadsForNormalUser = Prefix + "loads-for-normal-user";
    internal const string KeepsFileOpen = Prefix + "keeps-file-open";
    internal const string OrdinaryLoadAllowsRenames = Prefix + "ordinary-load-allows-renames";
    internal const string PreventsChangesDuringLoad = Prefix + "prevents-changes-during-load";
    internal const string IgnoresOtherModule = Prefix + "ignores-other-module";
    internal const string RefusesPermission = Prefix + "refuses-permission";
    internal const string RefusesUnreadablePermissions = Prefix + "refuses-unreadable-permissions";
    internal const string RefusesNetworkPath = Prefix + "refuses-network-path";
    internal const string RefusesOpenWriter = Prefix + "refuses-open-writer";

    private const int AccessDenied = 5;
    private const int SharingViolation = 32;

    internal static string OtherModule(string library) => Path.Combine(
        Path.GetDirectoryName(Path.GetDirectoryName(library))!, "other", "pyloros.dll");

    internal static int Run(string scenario, string library, string original)
    {
        byte[] content = File.ReadAllBytes(original);
        byte[] digest = SHA256.HashData(content);
        void Load() => PylorosNativeLibrary.Load(library, digest);
        switch (scenario)
        {
            case Loads:
                Load();
                UseLibrary(library);
                return 0;

            case LoadsForNormalUser:
                // An administrator could write there.
                Assert.Throws<UnauthorizedAccessException>(() => File.WriteAllBytes(library + ".new", content));
                Load();
                UseLibrary(library);
                return 0;

            case KeepsFileOpen:
                ChangeBeforeAndAfter(Load, library, content);
                UseLibrary(library);
                return 0;

            case OrdinaryLoadAllowsRenames:
                NativeLibrary.Load(library);
                Assert.Equal([0, 0, 0], ErrorsDuringLoad(library)[1..4]);
                return 0;

            case PreventsChangesDuringLoad:
                Load();
                Assert.Equal(Enumerable.Repeat(SharingViolation, 5), ErrorsDuringLoad(library));
                UseLibrary(library);
                return 0;

            case IgnoresOtherModule:
                nint other = NativeLibrary.Load(OtherModule(library));
                Assert.Equal(other, WindowsLoaderInterop.FindLoadedModule("pyloros.dll"));
                Assert.False(NativeLibrary.TryGetExport(other, "pyloros_abi_version", out _));
                Load();
                Assert.NotEqual(other, WindowsLoaderInterop.FindLoadedModule(library));
                UseLibrary(library);
                return 0;

            case RefusesPermission:
                Assert.Throws<UnauthorizedAccessException>(Load);
                AssertNothingLoaded(library);
                return 0;

            case RefusesUnreadablePermissions:
                Assert.Equal(AccessDenied, Assert.Throws<Win32Exception>(Load).NativeErrorCode);
                AssertNothingLoaded(library);
                return 0;

            case RefusesNetworkPath:
                Assert.Throws<ArgumentException>("libraryPath", Load);
                AssertNothingLoaded(library);
                return 0;

            case RefusesOpenWriter:
                AssertFails(SharingViolation, Load);
                AssertNothingLoaded(library);
                return 0;
        }
        return 2;
    }

    private static void ChangeBeforeAndAfter(Action load, string library, byte[] content)
    {
        string folder = Path.GetDirectoryName(library)!;
        string movedLibrary = library + ".moved";
        string movedFolder = folder + "-moved";
        void Write()
        {
            // Windows refuses this for every loaded library. Rename and Delete are what shows that the
            // loader keeps the file open.
            using var file = new FileStream(library, FileMode.Open, FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete);
            file.Write(content);
        }
        void Rename() => File.Move(library, movedLibrary);
        void Delete() => File.Delete(library);
        void RenameFolder() => Directory.Move(folder, movedFolder);

        Write();
        Rename();
        File.Move(movedLibrary, library);
        RenameFolder();
        Directory.Move(movedFolder, folder);
        Delete();
        Assert.False(File.Exists(library));
        File.WriteAllBytes(library, content);

        load();

        AssertFails(SharingViolation, Write);
        AssertFails(SharingViolation, Rename);
        AssertFails(SharingViolation, Delete);
        AssertFails(AccessDenied, RenameFolder);
    }

    // In this order: write, rename, rename the directory, rename the directory above it, delete.
    private static int[] ErrorsDuringLoad(string library)
    {
        nint module = WindowsLoaderInterop.FindLoadedModule(library);
        var errors = new int[5];
        Marshal.Copy(NativeLibrary.GetExport(module, "pyloros_test_errors_during_load"), errors, 0, errors.Length);
        return errors;
    }

    private static void AssertFails(int windowsError, Action action)
    {
        var error = Assert.Throws<IOException>(action);
        Assert.Equal(unchecked((int)0x80070000) | windowsError, error.HResult);
    }

    private static void UseLibrary(string library)
    {
        Assert.Equal(Native.RequiredAbi, Native.AbiVersion());
        using (PylorosClient.FromConfig(ConfigFor(library)))
        {
        }
    }

    // A failure after the module was loaded would be the inner exception here.
    private static void AssertNothingLoaded(string library)
    {
        var error = Assert.Throws<InvalidOperationException>(() => PylorosClient.FromConfig(ConfigFor(library)));
        Assert.Null(error.InnerException);
    }

    private static string ConfigFor(string library) => Path.Combine(Path.GetDirectoryName(library)!, "fixture");
}
