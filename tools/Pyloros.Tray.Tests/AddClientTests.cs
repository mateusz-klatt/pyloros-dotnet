using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class AddClientChannelTests
{
    [Fact]
    public async Task TrayChecksTheCandidateChosenByTheIssuer()
    {
        using var pipe = new MemoryStream();
        using var sent = new ClientFiles(Guid.NewGuid(), [1], [2], [3]);
        await AddClientChannel.SendFilesAsync(pipe, sent, CancellationToken.None);
        pipe.Position = 0;
        using var received = await AddClientChannel.ReceiveFilesAsync(pipe, CancellationToken.None);
        Assert.Equal(sent.CandidateId, received.CandidateId);
        Assert.Equal(sent.Key, received.Key);
    }

    [Fact]
    public async Task InvalidCandidateIdentifierIsRejectedBeforeReadingFiles()
    {
        using var pipe = new MemoryStream();
        using var sent = new ClientFiles(Guid.NewGuid(), [1], [2], [3]);
        await AddClientChannel.SendFilesAsync(pipe, sent, CancellationToken.None);
        pipe.GetBuffer()[1] = 15; // Length of the first frame, one byte short of a GUID.
        pipe.Position = 0;
        await Assert.ThrowsAsync<IOException>(() => AddClientChannel.ReceiveFilesAsync(pipe, CancellationToken.None));
    }
}

[SupportedOSPlatform("windows")]
public sealed class AddClientTests : IDisposable
{
    private static readonly string Fingerprint = new('a', 64);
    private static readonly SecurityIdentifier Me = WindowsIdentity.GetCurrent().User!;
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    private readonly string _root;
    private readonly string _install;
    private readonly string _output;
    private readonly PylorosPaths _paths;
    private readonly PathTrust _trust = new(Me);
    private Func<string, bool> _confirm = _ => true;

    public AddClientTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"pyloros-add-client-{Guid.NewGuid():N}");
        _install = Path.Combine(_root, "app");
        _output = Path.Combine(_root, "out");
        _paths = new PylorosPaths(Path.Combine(_root, "data"));

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            Me, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.CreateDirectory(_root);
        Directory.CreateDirectory(_install);
        File.WriteAllText(Path.Combine(_install, "pylorosctl.exe"), string.Empty);
        Directory.CreateDirectory(_output);
        Directory.CreateDirectory(_paths.CaDirectory);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData("workstation-a", true)]
    [InlineData("a", true)]
    [InlineData("build_2.example.internal", true)]
    [InlineData("", false)]
    [InlineData("-a", false)]
    [InlineData("--force", false)]
    [InlineData(".", false)]
    [InlineData("a.", false)]
    [InlineData("a b", false)]
    [InlineData("a\nallow_client", false)]
    [InlineData("..\\a", false)]
    [InlineData("a/b", false)]
    [InlineData("\"a\"", false)]
    [InlineData("stacja-\u0105", false)]
    public void ClientNameIsRestricted(string name, bool valid) =>
        Assert.Equal(valid, ProxyConfigText.IsValidClientName(name));

    [Fact]
    public void MissingAndLongClientNamesAreRefused()
    {
        Assert.False(ProxyConfigText.IsValidClientName(null));
        Assert.True(ProxyConfigText.IsValidClientName(new string('a', 64)));
        Assert.False(ProxyConfigText.IsValidClientName(new string('a', 65)));
    }

    [Theory]
    [InlineData("listen_port = 1\n", "listen_port = 1\nallow_client = {0} b\n")]
    [InlineData("listen_port = 1", "listen_port = 1\nallow_client = {0} b\n")]
    [InlineData("# c\r\nlisten_port = 1\r\n", "# c\r\nlisten_port = 1\r\nallow_client = {0} b\r\n")]
    public void ClientIsAppendedWithoutChangingOtherLines(string before, string after) =>
        Assert.Equal(string.Format(after, Fingerprint), ProxyConfigText.AddClient(before, Fingerprint, "b"));

    [Fact]
    public void DuplicateClientsAndOversizedConfigurationsAreRefused()
    {
        string config = $"# allow_client = {Fingerprint} old\n  allow_client={Fingerprint} \t Host-A\r\n";
        Assert.True(ProxyConfigText.HasClient(config, "host-a"));
        Assert.False(ProxyConfigText.HasClient(config, "old"));
        AddClientException duplicate = Assert.Throws<AddClientException>(() => ProxyConfigText.AddClient(config, Fingerprint, "HOST-A"));
        Assert.Contains("Choose another name", duplicate.Message, StringComparison.Ordinal);
        Assert.Contains("allow_client", duplicate.Message, StringComparison.Ordinal);
        Assert.Throws<AddClientException>(() => ProxyConfigText.AddClient(string.Empty, "xyz", "b"));
        Assert.Throws<AddClientException>(
            () => ProxyConfigText.AddClient(new string('#', ProxyConfigText.MaxSize), Fingerprint, "b"));
    }

    [Fact]
    public void FilesThatOtherAccountsCanChangeOrReadAreRefused()
    {
        string file = Path.Combine(_root, "file");
        File.WriteAllText(file, "x");
        // An elevated process creates files owned by Administrators, which are trusted as well.
        _trust.RequireProtected(file);
        _trust.RequirePrivate(file);

        Allow(new FileInfo(file), Users, FileSystemRights.ReadAndExecute);
        _trust.RequireProtected(file);
        AddClientException privateError = Assert.Throws<AddClientException>(() => _trust.RequirePrivate(file));
        Assert.Contains("Administrators and SYSTEM only", privateError.Message, StringComparison.Ordinal);
        Assert.Contains("CA key", privateError.Message, StringComparison.Ordinal);

        Allow(new FileInfo(file), Users, FileSystemRights.WriteData);
        AddClientException protectedError = Assert.Throws<AddClientException>(() => _trust.RequireProtected(file));
        Assert.Contains("Restrict write access to Administrators and SYSTEM only", protectedError.Message, StringComparison.Ordinal);
        Assert.Throws<AddClientException>(() => _trust.RequireProtected(Path.Combine(_root, "missing")));
    }

    [Fact]
    public void FoldersOfOrdinaryAccountsAreRefused()
    {
        _trust.RequireProtected(_paths.DataDirectory);
        Assert.Throws<AddClientException>(() => new PathTrust().RequireProtected(_paths.DataDirectory));

        var info = new DirectoryInfo(_paths.DataDirectory);
        DirectorySecurity security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.CreateFiles, AccessControlType.Allow));
        info.SetAccessControl(security);
        Assert.Throws<AddClientException>(() => _trust.RequireProtected(_paths.DataDirectory));
    }

    [Fact]
    public void RulesForFilesCreatedLaterAreChecked()
    {
        AllowLater(new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null), FileSystemRights.FullControl);
        _trust.RequirePrivate(_paths.CaDirectory);

        AllowLater(Users, FileSystemRights.Read);
        _trust.RequireProtected(_paths.CaDirectory);
        Assert.Throws<AddClientException>(() => _trust.RequirePrivate(_paths.CaDirectory));

        AllowLater(Users, FileSystemRights.WriteData);
        Assert.Throws<AddClientException>(() => _trust.RequireProtected(_paths.CaDirectory));

        void AllowLater(SecurityIdentifier sid, FileSystemRights rights)
        {
            var info = new DirectoryInfo(_paths.CaDirectory);
            DirectorySecurity security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                sid, rights, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
    }

    [Fact]
    public void ProgramFilesIsProtected() =>
        new PathTrust().RequireProtected(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));

    [Fact]
    public async Task ClientIsIssuedSavedAndAdded()
    {
        string before = WriteProxyFiles();
        string folder = await AddAsync(new FakeCtl(), "host-b");

        Assert.Equal(Path.Combine(_output, "pyloros-host-b"), folder);
        Assert.Equal("certificate host-b", File.ReadAllText(Path.Combine(folder, "client.pem")));
        Assert.Equal("key host-b", File.ReadAllText(Path.Combine(folder, "client.key")));
        Assert.Equal(File.ReadAllText(_paths.CaCertificate), File.ReadAllText(Path.Combine(folder, "ca.pem")));
        Assert.Equal($"{before}allow_client = {Fingerprint} host-b\n", File.ReadAllText(_paths.Config));
        AssertNoLeftovers();
        AssertPrivate(new FileInfo(Path.Combine(folder, "client.key")).GetAccessControl());
    }

    [Fact]
    public void SuggestedFolderIsNotInDocuments() =>
        OperationBindingTests.RunOnStaThread(() =>
        {
            using var dialog = new AddClientDialog();
            Assert.Equal(
                Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Pyloros", "clients"),
                dialog.Folder);
        });

    [Fact]
    public async Task MissingParentFoldersAreCreatedAndArePrivateToo()
    {
        WriteProxyFiles();
        string parent = Path.Combine(_output, "Pyloros", "clients");
        string folder = await AddAsync(new FakeCtl(), "host-b", parent);

        Assert.Equal(Path.Combine(parent, "pyloros-host-b"), folder);
        Assert.Equal("key host-b", File.ReadAllText(Path.Combine(folder, "client.key")));
        AssertPrivate(new DirectoryInfo(parent).GetAccessControl());
        AssertPrivate(new DirectoryInfo(Path.GetDirectoryName(parent)!).GetAccessControl());
    }

    [Fact]
    public async Task NothingChangesWhenTheProxyRejectsTheConfiguration()
    {
        string before = WriteProxyFiles();
        var ctl = new FakeCtl { ConfigIsValid = false };
        await Assert.ThrowsAsync<AddClientException>(() => AddAsync(ctl, "host-b"));
        Assert.True(ctl.Issued);
        AssertUnchanged(before);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExistingFilesArePreservedWhetherTheTrayAcceptsOrRejects(bool accept)
    {
        string before = WriteProxyFiles();
        string existing = Path.Combine(_paths.DataDirectory, "proxy.conf.new");
        File.WriteAllText(existing, "left over");
        Allow(new FileInfo(existing), Users, FileSystemRights.Write);
        string other = Directory.CreateDirectory(Path.Combine(_paths.CaDirectory, "issue-backup")).FullName;
        File.WriteAllText(Path.Combine(other, "client.key"), "other key");
        string? candidate = null;
        using var ctl = new FakeCtl
        {
            ConfigIsValid = accept,
            OnCheck = path =>
            {
                candidate = path;
                Assert.Equal(_paths.DataDirectory, Path.GetDirectoryName(path));
                Assert.Matches(@"^proxy\.conf\.[a-f0-9]{32}\.new$", Path.GetFileName(path));
                _trust.RequireProtected(path);
                Assert.True(ProxyConfigText.HasClient(File.ReadAllText(path), "host-b"));
            },
        };
        if (accept)
            await AddAsync(ctl, "host-b");
        else
            await Assert.ThrowsAsync<AddClientException>(() => AddAsync(ctl, "host-b"));
        Assert.NotNull(candidate);
        Assert.False(File.Exists(candidate));
        _trust.RequireProtected(_paths.Config);
        Assert.Equal(accept ? $"{before}allow_client = {Fingerprint} host-b\n" : before, File.ReadAllText(_paths.Config));
        Assert.Equal("left over", File.ReadAllText(existing));
        Assert.Equal("other key", File.ReadAllText(Path.Combine(other, "client.key")));
        Assert.Equal(other, Assert.Single(Directory.GetDirectories(_paths.CaDirectory)));
    }

    [Fact]
    public async Task ExistingLockIsLeftIntact()
    {
        string before = WriteProxyFiles();
        string existing = Path.Combine(_paths.CaDirectory, "add-client.lock");
        File.WriteAllText(existing, "other request");
        using var ctl = new FakeCtl();
        await Assert.ThrowsAsync<AddClientException>(() => AddAsync(ctl, "host-b"));
        Assert.False(ctl.Issued);
        Assert.Equal("other request", File.ReadAllText(existing));
        Assert.Equal(before, File.ReadAllText(_paths.Config));
    }

    [Fact]
    public async Task ConfirmationDoesNotHoldTheIssuanceLock()
    {
        WriteProxyFiles();
        bool? held = null;
        _confirm = _ =>
        {
            held = File.Exists(Path.Combine(_paths.CaDirectory, "add-client.lock"));
            return true;
        };
        using var ctl = new FakeCtl();
        await AddAsync(ctl, "host-b");
        Assert.False(held);
    }

    [Fact]
    public async Task EditDuringConfirmationStopsIssuance()
    {
        string edited = WriteProxyFiles().Replace("host-a", "host-c", StringComparison.Ordinal);
        _confirm = _ =>
        {
            File.WriteAllText(_paths.Config, edited);
            return true;
        };
        await AssertNotIssuedAsync("host-b", "proxy.conf changed");
        AssertUnchanged(edited);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EditDuringTrayCheckIsNotOverwritten(bool replace)
    {
        string edited = WriteProxyFiles().Replace("host-a", "host-c", StringComparison.Ordinal);
        using var ctl = new FakeCtl
        {
            OnCheck = _ =>
            {
                if (replace)
                {
                    string saved = _paths.Config + ".edit";
                    File.WriteAllText(saved, edited);
                    File.Replace(saved, _paths.Config, destinationBackupFileName: null);
                }
                else
                    File.WriteAllText(_paths.Config, edited);
            },
        };
        var error = await Assert.ThrowsAsync<AddClientException>(() => AddAsync(ctl, "host-b"));
        Assert.Contains("proxy.conf changed", error.Message, StringComparison.Ordinal);
        Assert.Equal(edited, File.ReadAllText(_paths.Config));
        Assert.True(File.Exists(Path.Combine(_output, "pyloros-host-b", "client.key")));
        AssertNoLeftovers();
    }

    [Fact]
    public async Task NothingChangesWhenTheOutputFolderExists()
    {
        string before = WriteProxyFiles();
        string existing = Path.Combine(_output, "pyloros-host-b");
        Directory.CreateDirectory(existing);
        await Assert.ThrowsAsync<AddClientException>(() => AddAsync(new FakeCtl(), "host-b"));
        Directory.Delete(existing);
        AssertUnchanged(before);
    }

    [Fact]
    public async Task ClientIsAddedWhenATemporaryFileCannotBeRemoved()
    {
        WriteProxyFiles();
        using var ctl = new FakeCtl { KeepWorkFolderOpen = true };
        string folder = await AddAsync(ctl, "host-b");
        Assert.True(File.Exists(Path.Combine(folder, "client.key")));
        Assert.True(ProxyConfigText.HasClient(File.ReadAllText(_paths.Config), "host-b"));
        string old = Assert.Single(Directory.GetDirectories(_paths.CaDirectory));

        ctl.Dispose();
        await AddAsync(new FakeCtl(), "host-c");
        Assert.Equal(old, Assert.Single(Directory.GetDirectories(_paths.CaDirectory)));
        Assert.Equal(Path.Combine(old, "client.key.open"), Assert.Single(Directory.GetFileSystemEntries(old)));
    }

    [Fact]
    public async Task NothingIsIssuedWhenTheAdministratorDeclines()
    {
        string before = WriteProxyFiles();
        string other = Directory.CreateDirectory(Path.Combine(_paths.CaDirectory, $"issue-{Guid.NewGuid():N}")).FullName;
        File.WriteAllText(Path.Combine(other, "client.key"), "other key");
        _confirm = _ => false;
        await AssertNotIssuedAsync("host-b", "declined");
        Assert.Equal("other key", File.ReadAllText(Path.Combine(other, "client.key")));
        Assert.Equal(before, File.ReadAllText(_paths.Config));
        Assert.Empty(Directory.GetFileSystemEntries(_output));
    }

    [Fact]
    public async Task ClientFilesStayWhenTheLastStepFails()
    {
        string before = WriteProxyFiles();
        AddClientException error;
        using (new FileStream(_paths.Config, FileMode.Open, FileAccess.Read, FileShare.Read))
            error = await Assert.ThrowsAsync<AddClientException>(() => AddAsync(new FakeCtl(), "host-b"));
        string folder = Path.Combine(_output, "pyloros-host-b");
        Assert.Contains(folder, error.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(folder, "client.key")));
        Assert.Equal(before, File.ReadAllText(_paths.Config));
        AssertNoLeftovers();
    }

    [Fact]
    public async Task ElevatedStepRefusesAReplaceablePylorosctl()
    {
        string before = WriteProxyFiles();
        Allow(new FileInfo(Path.Combine(_install, "pylorosctl.exe")), Users, FileSystemRights.Write);
        await AssertNotIssuedAsync("host-b", "pylorosctl.exe");
        AssertUnchanged(before);
    }

    [Theory]
    [InlineData("-bad")]
    [InlineData("host-a")]
    [InlineData("HOST_A")]
    public async Task ElevatedStepRefusesInvalidAndExistingNames(string name)
    {
        string before = WriteProxyFiles();
        await AssertNotIssuedAsync(name, "name");
        AssertUnchanged(before);
    }

    [Fact]
    public async Task ElevatedStepRefusesAReadableCaKey()
    {
        string before = WriteProxyFiles();
        Allow(new FileInfo(_paths.CaKey), Users, FileSystemRights.Read);
        await AssertNotIssuedAsync("host-b", "ca.key");
        AssertUnchanged(before);
    }

    [Fact]
    public async Task ElevatedStepRefusesACaTheProxyDoesNotUse()
    {
        string before = WriteProxyFiles();
        File.WriteAllText(_paths.CaCertificate, CreateCa());
        await AssertNotIssuedAsync("host-b", "does not accept");
        AssertUnchanged(before);
    }

    [Fact]
    public async Task PylorosctlDoesNotGetTheUsersEnvironment()
    {
        string script = Path.Combine(_root, "ctl.cmd");
        string seen = Path.Combine(_root, "environment.txt");
        File.WriteAllText(script, $"@set > \"{seen}\"\r\n");
        Environment.SetEnvironmentVariable("OPENSSL_CONF", "planted.cnf");
        try
        {
            Assert.True(await new PylorosCtl(script).CheckConfigAsync("unused", CancellationToken.None));
        }
        finally
        {
            Environment.SetEnvironmentVariable("OPENSSL_CONF", null);
        }
        string environment = File.ReadAllText(seen);
        Assert.Contains("SystemRoot=", environment, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("OPENSSL_CONF", environment, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Runs only when PYLOROS_TEST_CTL names a real pylorosctl.exe, as in CI.</summary>
    [Fact]
    public async Task RealPylorosctlAcceptsTheNewClient()
    {
        string? executable = Environment.GetEnvironmentVariable("PYLOROS_TEST_CTL");
        if (string.IsNullOrEmpty(executable))
            return;

        Pki("init-ca", "--out-dir", _paths.CaDirectory);
        string ca = Path.Combine(_paths.DataDirectory, "ca.pem");
        File.Copy(_paths.CaCertificate, ca);
        // pylorosctl grants the key to the account that ran it, as the README explains.
        string server = Path.Combine(_paths.DataDirectory, "server");
        Pki("issue-server", "--ca-cert", _paths.CaCertificate, "--ca-key", _paths.CaKey,
            "--dns", "reader.example.internal", "--out-cert", server + ".pem", "--out-key", server + ".key");
        File.WriteAllText(_paths.Config, $"""
            listen_host = 127.0.0.1
            listen_port = 18944
            expected_host_header = reader.example.internal:18944
            ca_cert = {ca}
            server_cert = {server}.pem
            server_key = {server}.key
            allow_client = {Fingerprint} host-a
            """);

        var ctl = new PylorosCtl(executable);
        string folder = await AddAsync(ctl, "host-b");

        using var certificate = X509Certificate2.CreateFromPemFile(
            Path.Combine(folder, "client.pem"), Path.Combine(folder, "client.key"));
        string fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        Assert.True(certificate.HasPrivateKey);
        Assert.EndsWith(
            $"allow_client = {fingerprint} host-b", File.ReadAllText(_paths.Config).TrimEnd(), StringComparison.Ordinal);
        Assert.True(await ctl.CheckConfigAsync(_paths.Config, CancellationToken.None));
        AssertNoLeftovers();

        void Pki(params string[] arguments)
        {
            using Process process = Process.Start(executable, ["pki", .. arguments]);
            process.WaitForExit();
            Assert.Equal(0, process.ExitCode);
        }
    }

    /// <summary>
    /// Runs only when PYLOROS_TEST_HELPER names the installed helper, in an elevated process on a
    /// machine prepared by scripts/test_add_client.ps1.
    /// </summary>
    [Fact]
    public async Task InstalledHelperRefusesInvalidNamesAndPipesOfOtherPrograms()
    {
        string? helper = Environment.GetEnvironmentVariable("PYLOROS_TEST_HELPER");
        if (string.IsNullOrEmpty(helper))
            return;

        Assert.Equal(2, await RunHelperAsync(helper, "-bad", Guid.NewGuid()));

        var id = Guid.NewGuid();
        await using var pipe = new NamedPipeServerStream(
            AddClientChannel.PipeName(id), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task<int> exitCode = RunHelperAsync(helper, "host-b", id);
        await pipe.WaitForConnectionAsync(timeout.Token);
        Assert.Equal(0, await pipe.ReadAsync(new byte[1], timeout.Token));
        Assert.Equal(2, await exitCode);
    }

    private static async Task<int> RunHelperAsync(string path, string name, Guid id)
    {
        using Process process = Process.Start(path, [name, id.ToString("N")]);
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    private async Task AssertNotIssuedAsync(string name, string reason)
    {
        var ctl = new FakeCtl();
        var error = await Assert.ThrowsAsync<AddClientException>(() => AddAsync(ctl, name));
        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
        Assert.False(ctl.Issued);
    }

    private async Task<string> AddAsync(IPylorosCtl ctl, string name, string? parent = null)
    {
        string pipeName = $"pyloros-test-{Guid.NewGuid():N}";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var server = new NamedPipeServerStream(
            pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        Task elevated = Task.Run(async () =>
        {
            await using var client = new NamedPipeClientStream(
                ".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(timeout.Token);
            await new ClientIssuer(_paths, _install, ctl, _trust, _confirm).RunAsync(name, client, timeout.Token);
        });
        try
        {
            await server.WaitForConnectionAsync(timeout.Token);
            return await new ClientReceiver(_paths, ctl).ReceiveAsync(server, name, parent ?? _output, timeout.Token);
        }
        finally
        {
            // The tray closes the pipe when it gives up, and the elevated step then cleans up.
            await server.DisposeAsync();
            Assert.True(await Record.ExceptionAsync(() => elevated) is null or IOException);
        }
    }

    private string WriteProxyFiles()
    {
        string ca = Path.Combine(_paths.DataDirectory, "ca.pem");
        File.WriteAllText(ca, CreateCa());
        File.Copy(ca, _paths.CaCertificate);
        File.WriteAllText(_paths.CaKey, "ca key");
        string config = $"ca_cert = {ca}\nallow_client = {new string('b', 64)} host-a\n";
        File.WriteAllText(_paths.Config, config);
        return config;
    }

    private void AssertUnchanged(string config)
    {
        Assert.Equal(config, File.ReadAllText(_paths.Config));
        Assert.Empty(Directory.GetFileSystemEntries(_output));
        AssertNoLeftovers();
    }

    private void AssertNoLeftovers()
    {
        Assert.Empty(Directory.GetFiles(_paths.DataDirectory, "proxy.conf*.new"));
        Assert.Equal(
            ["ca.key", "ca.pem"],
            Directory.GetFileSystemEntries(_paths.CaDirectory).Select(path => Path.GetFileName(path)).Order());
    }

    private static void AssertPrivate(FileSystemSecurity security) =>
        Assert.Equal(
            new HashSet<IdentityReference> { Me, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) },
            security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Select(rule => rule.IdentityReference).ToHashSet());

    private static string CreateCa()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test CA", key, HashAlgorithmName.SHA256);
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        return certificate.ExportCertificatePem();
    }

    private static void Allow(FileInfo file, SecurityIdentifier sid, FileSystemRights rights)
    {
        FileSecurity security = file.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(sid, rights, AccessControlType.Allow));
        file.SetAccessControl(security);
    }

    private sealed class FakeCtl : IPylorosCtl, IDisposable
    {
        private FileStream? _open;

        public bool KeepWorkFolderOpen { get; init; }
        public Action<string>? OnCheck { get; init; }
        public bool ConfigIsValid { get; init; } = true;
        public bool Issued { get; private set; }

        public async Task<string> IssueClientAsync(
            string caCertificate, string caKey, string name, string certificate, string key, CancellationToken token)
        {
            Issued = true;
            await File.WriteAllTextAsync(certificate, $"certificate {name}", token);
            await File.WriteAllTextAsync(key, $"key {name}", token);
            if (KeepWorkFolderOpen)
                _open = new FileStream(key + ".open", FileMode.CreateNew, FileAccess.Write, FileShare.None);
            return Fingerprint;
        }

        public Task<bool> CheckConfigAsync(string configPath, CancellationToken token)
        {
            OnCheck?.Invoke(configPath);
            return Task.FromResult(ConfigIsValid && File.Exists(configPath));
        }

        public void Dispose() => _open?.Dispose();
    }
}
