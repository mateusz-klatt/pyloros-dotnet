using System.Diagnostics;
using System.Runtime.Loader;
using System.Security.Cryptography;
using Xunit;

namespace Pyloros.Interop.Tests;

[Trait("Category", "Mock")]
public sealed class LoaderProcessTests
{
    internal static readonly string OutputDirectory = Path.GetDirectoryName(typeof(LoaderProcessTests).Assembly.Location)!;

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
        string directory = OperatingSystem.IsWindows()
            ? Directory.CreateDirectory(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                $"PylorosLoaderProbe-{Guid.NewGuid():N}")).FullName
            : Directory.CreateTempSubdirectory("pyloros-loader-probe-").FullName;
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

    internal static Task RunProbe(string scenario, string library, string secondLibrary) =>
        // The child runs the same test and SDK assemblies that Coverlet has instrumented.
        RunProbe(new ProcessStartInfo(), OutputDirectory, scenario, library, secondLibrary);

    /// <param name="startInfo">Says under which account the child runs. The rest is set here.</param>
    /// <param name="program">The directory with the test and SDK assemblies.</param>
    internal static async Task RunProbe(ProcessStartInfo startInfo, string program, string scenario,
        string library, string secondLibrary)
    {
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

            string compatible = args[3];
            byte[] digest = SHA256.HashData(File.ReadAllBytes(compatible));
            string config = Path.Combine(Path.GetDirectoryName(compatible)!, "fixture");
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
}
