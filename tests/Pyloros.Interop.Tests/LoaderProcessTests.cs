using System.Diagnostics;
using System.Runtime.Loader;
using System.Security.Cryptography;
using Xunit;

namespace Pyloros.Interop.Tests;

[Trait("Category", "Mock")]
public sealed class LoaderProcessTests
{
    internal static readonly string OutputDirectory = Path.GetDirectoryName(typeof(LoaderProcessTests).Assembly.Location)!;

    // The loader accepts this place on every system. The temporary directory can be open to other accounts.
    internal static readonly string SafeDirectory = Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create);

    private delegate void LoadLibraryDelegate(string libraryPath, ReadOnlySpan<byte> expectedSha256);

    [Fact]
    public void LoadRejectsRelativePathsShortDigestsAndNonDefaultLoadContext()
    {
        byte[] digest = new byte[32];
        Assert.Throws<ArgumentException>(() => PylorosNativeLibrary.Load("relative-pyloros", digest));
        Assert.Throws<ArgumentException>(() => PylorosNativeLibrary.Load(Path.GetFullPath("pyloros.bin"), new byte[31]));

        var isolated = new AssemblyLoadContext("pyloros-non-default-test", isCollectible: true);
        try
        {
            var assembly = isolated.LoadFromAssemblyPath(typeof(PylorosNativeLibrary).Assembly.Location);
            var loaderType = assembly.GetType(typeof(PylorosNativeLibrary).FullName!, throwOnError: true)!;
            var load = loaderType.GetMethod(nameof(PylorosNativeLibrary.Load))!
                .CreateDelegate<LoadLibraryDelegate>();
            Assert.Throws<InvalidOperationException>(() => load(Path.GetFullPath("pyloros.bin"), digest));
        }
        finally
        {
            isolated.Unload();
        }
    }

    [Theory]
    [InlineData("digest-retry")]
    [InlineData("abi-refusal")]
    public async Task VerifiedLoaderUsesFreshProcessState(string scenario)
    {
        string fixtures = Environment.GetEnvironmentVariable("PYLOROS_TEST_NATIVE_DIR")
            ?? throw new InvalidOperationException("Set PYLOROS_TEST_NATIVE_DIR to the native fixture output directory.");
        string directory = Path.Combine(SafeDirectory, $"PylorosLoaderProbe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(directory, UnixLoaderTests.OnlyOwnerWrites);
        string prefix = OperatingSystem.IsWindows() ? "" : "lib";
        string suffix = OperatingSystem.IsWindows() ? ".dll" : OperatingSystem.IsMacOS() ? ".dylib" : ".so";
        string compatible = Path.Combine(directory, $"{prefix}pyloros{suffix}");
        string incompatible = Path.Combine(directory, $"{prefix}pyloros_incompatible{suffix}");
        try
        {
            File.Copy(Path.Combine(fixtures, Path.GetFileName(compatible)), compatible);
            File.Copy(Path.Combine(fixtures, Path.GetFileName(incompatible)), incompatible);
            await RunProbe(scenario, compatible, incompatible);
        }
        finally
        {
            File.Delete(incompatible);
            File.Delete(compatible);
            Directory.Delete(directory);
        }
    }

    /// <param name="account">Another account that runs the child, and as working directory its copy of the assemblies.</param>
    internal static async Task RunProbe(string scenario, string library, string secondLibrary,
        ProcessStartInfo? account = null)
    {
        // By default the child runs the same test and SDK assemblies that Coverlet has instrumented.
        string program = account?.WorkingDirectory ?? OutputDirectory;
        ProcessStartInfo startInfo = account ?? new ProcessStartInfo();
        startInfo.FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        startInfo.UseShellExecute = false;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.ArgumentList.Add(Path.Combine(program, Path.GetFileName(typeof(LoaderProcessTests).Assembly.Location)));
        startInfo.ArgumentList.Add("--loader-probe");
        startInfo.ArgumentList.Add(scenario);
        startInfo.ArgumentList.Add(Path.Combine(program, Path.GetFileName(typeof(PylorosNativeLibrary).Assembly.Location)));
        startInfo.ArgumentList.Add(library);
        startInfo.ArgumentList.Add(secondLibrary);

        using Process child = Process.Start(startInfo)
            ?? throw new InvalidOperationException("The Pyloros loader probe did not start.");
        Task<string> stdout = child.StandardOutput.ReadToEndAsync();
        Task<string> stderr = child.StandardError.ReadToEndAsync();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await child.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException) when (limit.IsCancellationRequested)
        {
            if (!child.HasExited)
                child.Kill();
            await child.WaitForExitAsync();
            throw new TimeoutException("The Pyloros loader probe did not finish in time.");
        }

        Assert.True(child.ExitCode == 0,
            $"Loader probe {scenario} exited {child.ExitCode}.{Environment.NewLine}{await stdout}{await stderr}");
    }
}

internal static class LoaderProbe
{
    internal static int Main(string[] args)
    {
        if (args.Length != 5 || args[0] != "--loader-probe")
            return 2;

        try
        {
            Assert.Equal(args[2], typeof(PylorosNativeLibrary).Assembly.Location);
            if (OperatingSystem.IsWindows() && args[1].StartsWith(WindowsLoaderProbe.Prefix, StringComparison.Ordinal))
                return WindowsLoaderProbe.Run(args[1], args[3], args[4]);
            if (!OperatingSystem.IsWindows() && args[1].StartsWith(UnixLoaderProbe.Prefix, StringComparison.Ordinal))
                return UnixLoaderProbe.Run(args[1], args[3]);

            string compatible = args[3];
            byte[] digest = SHA256.HashData(File.ReadAllBytes(compatible));
            string config = ConfigFor(compatible);
            switch (args[1])
            {
                case "digest-retry":
                    byte[] wrongDigest = (byte[])digest.Clone();
                    wrongDigest[0] ^= 0xff;
                    Assert.Throws<InvalidDataException>(() => PylorosNativeLibrary.Load(compatible, wrongDigest));
                    PylorosNativeLibrary.Load(compatible, digest);
                    PylorosNativeLibrary.Load(compatible, digest);
                    if (OperatingSystem.IsWindows())
                        PylorosNativeLibrary.Load(compatible.ToUpperInvariant(), digest);
                    string sameDigestCopy = Path.Combine(
                        Path.GetDirectoryName(compatible)!, "copy-" + Path.GetFileName(compatible));
                    File.Copy(compatible, sameDigestCopy);
                    try
                    {
                        Assert.Throws<InvalidOperationException>(() => PylorosNativeLibrary.Load(sameDigestCopy, digest));
                    }
                    finally
                    {
                        File.Delete(sameDigestCopy);
                    }
                    Assert.Throws<InvalidOperationException>(() => Native.Register(compatible));
                    Assert.Throws<InvalidOperationException>(() => PylorosNativeLibrary.Load(compatible, wrongDigest));
                    using (PylorosClient.FromConfig(config))
                    {
                    }
                    return 0;

                case "abi-refusal":
                    string incompatible = args[4];
                    byte[] incompatibleDigest = SHA256.HashData(File.ReadAllBytes(incompatible));
                    Assert.Throws<BadImageFormatException>(() => PylorosNativeLibrary.Load(incompatible, incompatibleDigest));
                    var retry = Assert.Throws<InvalidOperationException>(() => PylorosNativeLibrary.Load(compatible, digest));
                    Assert.IsType<BadImageFormatException>(retry.InnerException);
                    var open = Assert.Throws<InvalidOperationException>(() => PylorosClient.FromConfig(config));
                    Assert.IsType<BadImageFormatException>(open.InnerException);
                    return 0;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
        return 2;
    }

    internal static void UseLibrary(string library)
    {
        Assert.Equal(Native.RequiredAbi, Native.AbiVersion());
        using (PylorosClient.FromConfig(ConfigFor(library)))
        {
        }
    }

    // A failure after the module was loaded would be the inner exception here.
    internal static void AssertNothingLoaded(string library)
    {
        var error = Assert.Throws<InvalidOperationException>(() => PylorosClient.FromConfig(ConfigFor(library)));
        Assert.Null(error.InnerException);
    }

    private static string ConfigFor(string library) => Path.Combine(Path.GetDirectoryName(library)!, "fixture");
}
