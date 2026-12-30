using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

[SupportedOSPlatform("windows")]
public sealed class RealProxyProtocol4Tests : IDisposable
{
    private const string TestReaderName = "Pyloros Test Reader";
    private const string Vector1OperationHex = "010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33";
    private const string Vector1Digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";
    private const string Vector2OperationHex = "01010104737368640204726f6f74";
    private const string Vector2Digest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";

    private readonly string? _root;

    public RealProxyProtocol4Tests()
    {
        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PYLOROS_TEST_PROXY_EXE"))
            || !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PYLOROS_TEST_PROXY_HARNESS_EXE")))
        {
            _root = Path.Combine(Path.GetTempPath(), $"pyloros-tray-p4-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_root);
            RestrictDirectoryToCurrentUser(_root);
        }
    }

    public void Dispose()
    {
        if (_root is not null && Directory.Exists(_root))
        {
            try { Directory.Delete(_root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task RealProxyNegotiatesJsonl3Protocol4AndProtocol3()
    {
        string? proxyExe = Environment.GetEnvironmentVariable("PYLOROS_TEST_PROXY_EXE");
        string? harnessExe = Environment.GetEnvironmentVariable("PYLOROS_TEST_PROXY_HARNESS_EXE");
        if (string.IsNullOrWhiteSpace(proxyExe) && string.IsNullOrWhiteSpace(harnessExe))
            return;

        Assert.False(string.IsNullOrWhiteSpace(proxyExe), "PYLOROS_TEST_PROXY_EXE must be set alongside PYLOROS_TEST_PROXY_HARNESS_EXE.");
        Assert.False(string.IsNullOrWhiteSpace(harnessExe), "PYLOROS_TEST_PROXY_HARNESS_EXE must be set alongside PYLOROS_TEST_PROXY_EXE.");
        Assert.True(File.Exists(proxyExe), $"PYLOROS_TEST_PROXY_EXE not found: {proxyExe}");
        Assert.True(File.Exists(harnessExe), $"PYLOROS_TEST_PROXY_HARNESS_EXE not found: {harnessExe}");

        // 1. Verify production pylorosctl.exe advertises literal --jsonl-events 1|2|3 (matching tray-release.yml guard).
        (int helpCode, string helpOut, string helpErr) = await RunToolAsync(proxyExe, ["serve-proxy", "--help"]);
        Assert.Contains(helpCode, new[] { 0, 2 });
        Assert.Contains("--jsonl-events 1|2|3", helpOut + "\n" + helpErr, StringComparison.Ordinal);

        // 2. Provision ephemeral PKI with production pylorosctl.exe and validate proxy.conf offline.
        using TestProxyFixture fixture = await ProvisionFixtureAsync(proxyExe, _root!);
        (int checkCode, _, string checkErr) = await RunToolAsync(
            proxyExe, ["serve-proxy", "--config", fixture.ConfigPath, "--check-config"]);
        Assert.True(checkCode == 0, checkErr);

        // 3. Run each independent case against a fresh test proxy harness (avoids the 2000 ms cooldown
        //    after reserved non-signing outcomes while executing the pinned core src/proxy_cli.cpp).
        await AssertSupervisorProtocol4DisplayedAcceptedAsync(harnessExe, fixture);
        await AssertSupervisorProtocol4RejectedAsync(harnessExe, fixture);
        await AssertSupervisorProtocol3DisplayedAcceptedAsync(harnessExe, fixture);
        await AssertBadDisplayedDigestRejectedByProxyAsync(harnessExe, fixture);
        await AssertProtocol4RefusedUnderJsonl2Async(harnessExe, fixture);
    }

    private static async Task AssertSupervisorProtocol4DisplayedAcceptedAsync(string harnessExe, TestProxyFixture fixture)
    {
        var sm = new TrayStateMachine();
        using var supervisor = new ProxySupervisor(sm);
        var readyTcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var promptTcs = new TaskCompletionSource<ActiveApproval>(TaskCreationOptions.RunContinuationsAsynchronously);
        var failedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        supervisor.StateChanged += transition =>
        {
            if (transition.Status == ProxyStatus.Running && transition.ActiveApproval is null && !readyTcs.Task.IsCompleted)
                readyTcs.TrySetResult(transition);
            if (transition.ActiveApproval is { } active && !promptTcs.Task.IsCompleted)
                promptTcs.TrySetResult(active);
            if (supervisor.GetRecentActivity().Any(e => e.Summary.StartsWith("Failed for ", StringComparison.Ordinal)))
                failedTcs.TrySetResult(true);
        };

        supervisor.OnSessionUnlocked();
        supervisor.Start(new ProxyLaunchOptions(harnessExe, fixture.ConfigPath));
        await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Task<List<HttpResponseHead>> clientTask = SendChallengeAsync(
            fixture, protocol: 4, tokenKinds: "piv-p256", operationHex: Vector1OperationHex);

        ActiveApproval approval = await promptTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("ws-a", approval.ClientHost);
        Assert.Equal(4, approval.Protocol);
        Assert.Equal(new PamOperation("sudo", "alice", "alice", "/dev/pts/3"), approval.Operation);
        Assert.Equal(Vector1Digest, approval.OperationDigest);

        Assert.True(OperationBinding.TryVerifyDigest(approval.Operation, approval.OperationDigest, out string? computed));
        supervisor.AcknowledgeDisplayed(approval, computed);

        List<HttpResponseHead> responses = await clientTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(2, responses.Count);
        Assert.Equal(102, responses[0].StatusCode);
        Assert.Equal("4", responses[0].ProtocolHeader);
        // Accepting displayed(type,id,op_digest) advances to the harness reader poll which returns unavailable -> 503 (never 403).
        Assert.Equal(503, responses[1].StatusCode);
        Assert.Equal("4", responses[1].ProtocolHeader);
        Assert.True(await failedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10)));

        await supervisor.StopAsync(TimeSpan.FromSeconds(5));
    }

    private static async Task AssertSupervisorProtocol4RejectedAsync(string harnessExe, TestProxyFixture fixture)
    {
        var sm = new TrayStateMachine();
        using var supervisor = new ProxySupervisor(sm);
        var readyTcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var promptTcs = new TaskCompletionSource<ActiveApproval>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rejectedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        supervisor.StateChanged += transition =>
        {
            if (transition.Status == ProxyStatus.Running && transition.ActiveApproval is null && !readyTcs.Task.IsCompleted)
                readyTcs.TrySetResult(transition);
            if (transition.ActiveApproval is { } active && !promptTcs.Task.IsCompleted)
                promptTcs.TrySetResult(active);
            if (supervisor.GetRecentActivity().Any(e => e.Summary.StartsWith("Rejected for ", StringComparison.Ordinal)))
                rejectedTcs.TrySetResult(true);
        };

        supervisor.OnSessionUnlocked();
        supervisor.Start(new ProxyLaunchOptions(harnessExe, fixture.ConfigPath));
        await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Task<List<HttpResponseHead>> clientTask = SendChallengeAsync(
            fixture, protocol: 4, tokenKinds: "piv-p256", operationHex: Vector2OperationHex);

        ActiveApproval approval = await promptTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(4, approval.Protocol);
        Assert.Equal(new PamOperation("sshd", "root"), approval.Operation);
        Assert.Equal(Vector2Digest, approval.OperationDigest);
        supervisor.RejectRequest(approval);

        List<HttpResponseHead> responses = await clientTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(2, responses.Count);
        Assert.Equal(102, responses[0].StatusCode);
        Assert.Equal("4", responses[0].ProtocolHeader);
        Assert.Equal(403, responses[1].StatusCode);
        Assert.True(await rejectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10)));

        await supervisor.StopAsync(TimeSpan.FromSeconds(5));
    }

    private static async Task AssertSupervisorProtocol3DisplayedAcceptedAsync(string harnessExe, TestProxyFixture fixture)
    {
        var sm = new TrayStateMachine();
        using var supervisor = new ProxySupervisor(sm);
        var readyTcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var promptTcs = new TaskCompletionSource<ActiveApproval>(TaskCreationOptions.RunContinuationsAsynchronously);
        var failedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        supervisor.StateChanged += transition =>
        {
            if (transition.Status == ProxyStatus.Running && transition.ActiveApproval is null && !readyTcs.Task.IsCompleted)
                readyTcs.TrySetResult(transition);
            if (transition.ActiveApproval is { } active && !promptTcs.Task.IsCompleted)
                promptTcs.TrySetResult(active);
            if (supervisor.GetRecentActivity().Any(e => e.Summary.StartsWith("Failed for ", StringComparison.Ordinal)))
                failedTcs.TrySetResult(true);
        };

        supervisor.OnSessionUnlocked();
        supervisor.Start(new ProxyLaunchOptions(harnessExe, fixture.ConfigPath));
        await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Task<List<HttpResponseHead>> clientTask = SendChallengeAsync(
            fixture, protocol: 3, tokenKinds: "piv-p256", operationHex: null);

        ActiveApproval approval = await promptTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(3, approval.Protocol);
        Assert.Null(approval.Operation);
        Assert.Null(approval.OperationDigest);
        // Plain displayed(type,id) without op_digest is accepted by the proxy under --jsonl-events 3.
        supervisor.AcknowledgeDisplayed(approval);

        List<HttpResponseHead> responses = await clientTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(2, responses.Count);
        Assert.Equal(102, responses[0].StatusCode);
        Assert.Equal("3", responses[0].ProtocolHeader);
        Assert.Equal(503, responses[1].StatusCode);
        Assert.True(await failedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10)));

        await supervisor.StopAsync(TimeSpan.FromSeconds(5));
    }

    private static async Task AssertBadDisplayedDigestRejectedByProxyAsync(string harnessExe, TestProxyFixture fixture)
    {
        using Process proc = StartRawProxy(harnessExe, fixture.ConfigPath, jsonlEvents: 3);
        try
        {
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();
            string? ready = await proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotNull(ready);
            Assert.Contains("\"type\":\"ready\"", ready, StringComparison.Ordinal);

            Task<List<HttpResponseHead>> clientTask = SendChallengeAsync(
                fixture, protocol: 4, tokenKinds: "piv-p256", operationHex: Vector1OperationHex);

            string? reqLine = await proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotNull(reqLine);
            using JsonDocument reqDoc = JsonDocument.Parse(reqLine);
            ulong id = reqDoc.RootElement.GetProperty("id").GetUInt64();

            string wrongDigest = new('0', 64);
            await proc.StandardInput.WriteLineAsync(TrayProtocol.FormatCommand(TrayCommand.Displayed(id, wrongDigest)));
            await proc.StandardInput.FlushAsync();

            string? terminalLine = await proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotNull(terminalLine);
            Assert.Contains("\"type\":\"rejected\"", terminalLine, StringComparison.Ordinal);

            List<HttpResponseHead> responses = await clientTask.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(2, responses.Count);
            Assert.Equal(102, responses[0].StatusCode);
            Assert.Equal(403, responses[1].StatusCode);

            await proc.StandardInput.WriteLineAsync(TrayProtocol.FormatCommand(TrayCommand.Shutdown()));
            await proc.StandardInput.FlushAsync();
            await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            string stderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Contains("operation display check failed", stderr, StringComparison.Ordinal);
        }
        finally
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
    }

    private static async Task AssertProtocol4RefusedUnderJsonl2Async(string harnessExe, TestProxyFixture fixture)
    {
        using Process proc = StartRawProxy(harnessExe, fixture.ConfigPath, jsonlEvents: 2);
        try
        {
            string? ready = await proc.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotNull(ready);
            Assert.Contains("\"type\":\"ready\"", ready, StringComparison.Ordinal);

            List<HttpResponseHead> responses = await SendChallengeAsync(
                fixture, protocol: 4, tokenKinds: "piv-p256", operationHex: Vector1OperationHex)
                .WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Single(responses);
            Assert.Equal(426, responses[0].StatusCode);

            await proc.StandardInput.WriteLineAsync(TrayProtocol.FormatCommand(TrayCommand.Shutdown()));
            await proc.StandardInput.FlushAsync();
            await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
    }

    private static Process StartRawProxy(string harnessExe, string configPath, int jsonlEvents)
    {
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var psi = new ProcessStartInfo(harnessExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = utf8NoBom,
            StandardOutputEncoding = utf8NoBom,
            StandardErrorEncoding = utf8NoBom,
        };
        psi.ArgumentList.Add("serve-proxy");
        psi.ArgumentList.Add("--config");
        psi.ArgumentList.Add(configPath);
        psi.ArgumentList.Add("--approval-mode");
        psi.ArgumentList.Add("jsonl");
        psi.ArgumentList.Add("--jsonl-events");
        psi.ArgumentList.Add(jsonlEvents.ToString(CultureInfo.InvariantCulture));
        return Process.Start(psi) ?? throw new InvalidOperationException("Could not start proxy test harness.");
    }

    private static async Task<TestProxyFixture> ProvisionFixtureAsync(string proxyExe, string root)
    {
        string caDir = Path.Combine(root, "ca");
        Directory.CreateDirectory(caDir);

        (int rc, string _, string err) = await RunToolAsync(proxyExe, ["pki", "init-ca", "--out-dir", caDir]);
        Assert.True(rc == 0, err);

        string caCert = Path.Combine(caDir, "ca.pem");
        string caKey = Path.Combine(caDir, "ca.key");
        string serverCert = Path.Combine(root, "server.pem");
        string serverKey = Path.Combine(root, "server.key");
        string clientCert = Path.Combine(root, "client.pem");
        string clientKey = Path.Combine(root, "client.key");

        (rc, _, err) = await RunToolAsync(proxyExe, [
            "pki", "issue-server",
            "--ca-cert", caCert, "--ca-key", caKey,
            "--dns", "reader.example.internal",
            "--out-cert", serverCert, "--out-key", serverKey,
        ]);
        Assert.True(rc == 0, err);

        (rc, _, err) = await RunToolAsync(proxyExe, [
            "pki", "issue-client",
            "--ca-cert", caCert, "--ca-key", caKey,
            "--name", "ws-a",
            "--out-cert", clientCert, "--out-key", clientKey,
        ]);
        Assert.True(rc == 0, err);

        (rc, string fpOut, err) = await RunToolAsync(proxyExe, ["pki", "fingerprint", clientCert]);
        Assert.True(rc == 0, err);
        string fingerprint = fpOut.Trim();

        int port = AllocateLoopbackPort();
        string configPath = Path.Combine(root, "proxy.conf");
        string configText = string.Join("\n",
            "listen_host = 127.0.0.1",
            $"listen_port = {port}",
            $"expected_host_header = reader.example.internal:{port}",
            $"reader = {TestReaderName}",
            "request_timeout_ms = 5000",
            $"ca_cert = {caCert}",
            $"server_cert = {serverCert}",
            $"server_key = {serverKey}",
            $"allow_client = {fingerprint} ws-a") + "\n";
        await File.WriteAllTextAsync(configPath, configText, Encoding.ASCII);

        using X509Certificate2 rawClient = X509Certificate2.CreateFromPemFile(clientCert, clientKey);
        byte[] pfxBytes = rawClient.Export(X509ContentType.Pfx);
        X509Certificate2 clientWithKey = X509CertificateLoader.LoadPkcs12(
            pfxBytes, password: null, X509KeyStorageFlags.UserKeySet);
        X509Certificate2 caX509 = X509CertificateLoader.LoadCertificateFromFile(caCert);

        return new TestProxyFixture(port, configPath, caX509, clientWithKey);
    }

    private static async Task<List<HttpResponseHead>> SendChallengeAsync(
        TestProxyFixture fixture,
        int protocol,
        string tokenKinds,
        string? operationHex)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, fixture.Port);

        using var ssl = new SslStream(
            tcp.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: (_, cert, _, _) => ValidateAgainstTestCa(cert, fixture.CaCertificate));

        var authOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "reader.example.internal",
            EnabledSslProtocols = SslProtocols.Tls13,
            ClientCertificates = new X509CertificateCollection { fixture.ClientCertificate },
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };
        await ssl.AuthenticateAsClientAsync(authOptions);

        var headers = new StringBuilder();
        headers.Append("POST /v1/pyloros/challenge HTTP/1.1\r\n");
        headers.Append($"Host: reader.example.internal:{fixture.Port}\r\n");
        headers.Append($"X-Pyloros-Protocol: {protocol}\r\n");
        headers.Append($"X-Pyloros-Token-Kinds: {tokenKinds}\r\n");
        if (operationHex is not null)
            headers.Append($"X-Pyloros-Operation: {operationHex}\r\n");
        headers.Append("Content-Type: application/octet-stream\r\n");
        headers.Append("Content-Length: 32\r\n");
        headers.Append("Connection: close\r\n\r\n");

        byte[] headerBytes = Encoding.ASCII.GetBytes(headers.ToString());
        byte[] nonce = new byte[32];
        for (int i = 0; i < nonce.Length; i++)
            nonce[i] = (byte)i;

        await ssl.WriteAsync(headerBytes);
        await ssl.WriteAsync(nonce);
        await ssl.FlushAsync();

        using var responseBytes = new MemoryStream();
        byte[] buf = new byte[1024];
        int read;
        while ((read = await ssl.ReadAsync(buf)) > 0)
            responseBytes.Write(buf, 0, read);

        return ParseHttpResponses(responseBytes.ToArray());
    }

    private static List<HttpResponseHead> ParseHttpResponses(byte[] data)
    {
        var results = new List<HttpResponseHead>();
        ReadOnlySpan<byte> remaining = data;
        ReadOnlySpan<byte> separator = "\r\n\r\n"u8;

        while (!remaining.IsEmpty)
        {
            int headerEnd = remaining.IndexOf(separator);
            if (headerEnd < 0)
                break;

            string headerBlock = Encoding.ASCII.GetString(remaining[..headerEnd]);
            string[] lines = headerBlock.Split("\r\n", StringSplitOptions.None);
            string[] statusParts = lines[0].Split(' ', 3);
            int statusCode = int.Parse(statusParts[1], CultureInfo.InvariantCulture);

            string? protocolHeader = null;
            int contentLength = 0;
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon <= 0)
                    continue;
                string name = lines[i][..colon].Trim();
                string value = lines[i][(colon + 1)..].Trim();
                if (string.Equals(name, "X-Pyloros-Protocol", StringComparison.OrdinalIgnoreCase))
                    protocolHeader = value;
                else if (string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    contentLength = int.Parse(value, CultureInfo.InvariantCulture);
            }

            results.Add(new HttpResponseHead(statusCode, protocolHeader));
            int advance = headerEnd + separator.Length + (statusCode == 102 ? 0 : contentLength);
            remaining = advance <= remaining.Length ? remaining[advance..] : [];
        }
        return results;
    }

    private static bool ValidateAgainstTestCa(X509Certificate? cert, X509Certificate2 caCert)
    {
        if (cert is null)
            return false;
        using var serverCert = new X509Certificate2(cert);
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(caCert);
        return chain.Build(serverCert);
    }

    private static int AllocateLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static void RestrictDirectoryToCurrentUser(string path)
    {
        var dirInfo = new DirectoryInfo(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!,
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        dirInfo.SetAccessControl(security);
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunToolAsync(
        string exe, IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string arg in args)
            psi.ArgumentList.Add(arg);

        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start tool.");
        Task<string> outTask = proc.StandardOutput.ReadToEndAsync();
        Task<string> errTask = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
        return (proc.ExitCode, await outTask, await errTask);
    }

    private sealed record HttpResponseHead(int StatusCode, string? ProtocolHeader);

    private sealed record TestProxyFixture(
        int Port,
        string ConfigPath,
        X509Certificate2 CaCertificate,
        X509Certificate2 ClientCertificate) : IDisposable
    {
        public void Dispose()
        {
            ClientCertificate.Dispose();
            CaCertificate.Dispose();
        }
    }
}
