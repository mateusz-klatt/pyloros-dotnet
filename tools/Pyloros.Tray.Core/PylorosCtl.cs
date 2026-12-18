using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Pyloros.Tray.Core;

/// <summary>The pylorosctl commands used to add a client.</summary>
public interface IPylorosCtl
{
    /// <summary>Issues a client certificate and returns its SHA-256 fingerprint in hex.</summary>
    Task<string> IssueClientAsync(
        string caCertificate, string caKey, string name, string certificate, string key, CancellationToken token);

    Task<bool> CheckConfigAsync(string configPath, CancellationToken token);
}

public sealed partial class PylorosCtl(string executablePath) : IPylorosCtl
{
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(30);

    public async Task<string> IssueClientAsync(
        string caCertificate, string caKey, string name, string certificate, string key, CancellationToken token)
    {
        (int exitCode, string output) = await RunAsync(
            [
                "pki", "issue-client", "--ca-cert", caCertificate, "--ca-key", caKey,
                "--name", name, "--out-cert", certificate, "--out-key", key,
            ], token);
        Match match = AllowClientLine().Match(output);
        if (exitCode != 0 || !match.Success || match.Groups["name"].Value != name)
            throw new AddClientException("pylorosctl could not issue the client certificate. Check the CA files.");
        return match.Groups["fingerprint"].Value;
    }

    public async Task<bool> CheckConfigAsync(string configPath, CancellationToken token) =>
        (await RunAsync(["serve-proxy", "--config", configPath, "--check-config"], token)).ExitCode == 0;

    private async Task<(int ExitCode, string Output)> RunAsync(string[] arguments, CancellationToken token)
    {
        var startInfo = new ProcessStartInfo(executablePath, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        // The user's own variables also reach an elevated process. OpenSSL, for one, loads the
        // configuration file that OPENSSL_CONF names.
        startInfo.Environment.Clear();
        startInfo.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(CommandTimeout);
        using Process process = Process.Start(startInfo)
            ?? throw new AddClientException("pylorosctl could not be started.");
        try
        {
            Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            Task<string> errors = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            await errors;
            return (process.ExitCode, await output);
        }
        catch (OperationCanceledException ex)
        {
            process.Kill(entireProcessTree: true);
            throw new AddClientException("pylorosctl did not finish in time.", ex);
        }
    }

    [GeneratedRegex(@"^allow_client = (?<fingerprint>[0-9a-f]{64}) (?<name>[A-Za-z0-9._-]+)\r?$",
        RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex AllowClientLine();
}
