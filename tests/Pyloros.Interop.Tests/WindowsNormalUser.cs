using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Pyloros.Interop.Tests;

/// <summary>A new local account without administrator rights. It is deleted at the end.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsNormalUser : IDisposable
{
    private const string CreateAccount = """
        $ErrorActionPreference = 'Stop'
        $password = ConvertTo-SecureString $env:PYLOROS_TEST_PASSWORD -AsPlainText -Force
        New-LocalUser -Name $env:PYLOROS_TEST_ACCOUNT -Password $password | Out-Null
        try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $env:PYLOROS_TEST_ACCOUNT }
        catch { Remove-LocalUser -Name $env:PYLOROS_TEST_ACCOUNT; throw }
        """;

    // The prefix has all kinds of characters that Windows asks for.
    private readonly string _password = "Aa1!" + RandomNumberGenerator.GetHexString(32);
    private readonly string _program;
    private readonly string _original;

    /// <param name="directory">Gets a copy of the test program, because the account may not read the build directory.</param>
    /// <param name="library">The library whose digest the program expects.</param>
    internal WindowsNormalUser(string directory, string library)
    {
        if (Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            throw new InvalidOperationException("Only a machine that GitHub deletes afterwards gets a new account.");

        _program = Directory.CreateDirectory(Path.Combine(directory, "app")).FullName;
        _original = Path.Combine(_program, "original.bin");
        File.Copy(library, _original);
        string tests = typeof(WindowsNormalUser).Assembly.Location;
        // Without a .deps.json file, dotnet looks for the assemblies in this directory.
        string[] files =
        [
            tests,
            Path.ChangeExtension(tests, ".runtimeconfig.json"),
            .. Directory.GetFiles(LoaderProcessTests.OutputDirectory, "xunit.*.dll"),
            // The one that Coverlet has changed would write to a directory of the administrator.
            Path.Combine(LoaderProcessTests.OutputDirectory, "original", "Pyloros.Managed.dll"),
        ];
        foreach (string file in files)
            File.Copy(file, Path.Combine(_program, Path.GetFileName(file)));

        WindowsAccessTests.RunSystemTool(@"WindowsPowerShell\v1.0\powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", CreateAccount], environment =>
            {
                environment["PYLOROS_TEST_ACCOUNT"] = Name;
                environment["PYLOROS_TEST_PASSWORD"] = _password;
                // PowerShell 7 started the tests. Its modules do not fit this older version.
                environment.Remove("PSModulePath");
            });
    }

    internal string Name { get; } = "pyloros-" + RandomNumberGenerator.GetHexString(8, lowercase: true);

    internal Task RunProbe(string scenario, string library) =>
        LoaderProcessTests.RunProbe(scenario, library, _original, new ProcessStartInfo
        {
            UserName = Name,
            Domain = ".", // this computer
            PasswordInClearText = _password,
            WorkingDirectory = _program,
        });

    public void Dispose() => WindowsAccessTests.RunSystemTool("net.exe", ["user", Name, "/delete"]);
}
