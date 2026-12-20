using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Pyloros.Tray.Core;

/// <summary>Where the proxy configuration and the CA are kept.</summary>
public sealed record PylorosPaths(string DataDirectory)
{
    public static PylorosPaths Default => new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Pyloros"));

    /// <summary>The installer always uses a folder directly under Program Files.</summary>
    public static bool IsInstallDirectory(string directory) =>
        string.Equals(
            Path.GetDirectoryName(directory),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            StringComparison.OrdinalIgnoreCase);

    public string Config => Path.Combine(DataDirectory, "proxy.conf");

    /// <summary>The new configuration, waiting for the tray to check it as the proxy's account.</summary>
    public string ConfigCandidate(Guid id) => Path.Combine(DataDirectory, $"proxy.conf.{id:N}.new");

    public string CaDirectory => Path.Combine(DataDirectory, "ca");
    public string CaCertificate => Path.Combine(CaDirectory, "ca.pem");
    public string CaKey => Path.Combine(CaDirectory, "ca.key");
}

/// <summary>
/// The elevated step. Issues a certificate, hands the files to the tray, and adds the client to
/// proxy.conf only after the tray has checked the new configuration and saved the files.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ClientIssuer(
    PylorosPaths paths, string installDirectory, IPylorosCtl ctl, PathTrust trust, Func<string, bool> confirm)
{
    public async Task RunAsync(string name, Stream channel, CancellationToken token)
    {
        try
        {
            await IssueAsync(name, channel, token);
        }
        catch (AddClientException ex)
        {
            await AddClientChannel.SendErrorAsync(channel, ex.Message, token);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await AddClientChannel.SendErrorAsync(
                channel, $"Windows could not read or write a Pyloros file ({ex.GetType().Name}).", token);
        }
    }

    private async Task IssueAsync(string name, Stream channel, CancellationToken token)
    {
        if (!ProxyConfigText.IsValidClientName(name))
            throw new AddClientException("The client name is not valid.");

        CheckPaths();

        byte[] original = await File.ReadAllBytesAsync(paths.Config, token);
        using var reader = new StreamReader(new MemoryStream(original));
        string config = reader.ReadToEnd();
        if (ProxyConfigText.HasClient(config, name))
            throw ProxyConfigText.DuplicateName(name);
        RequireSameCa(config);
        if (!confirm(name))
            throw new AddClientException("The administrator declined. The client was not added.");
        token.ThrowIfCancellationRequested();

        // Waiting for an administrator must not block other requests. Recheck all paths
        // after the prompt and compare the snapshot under the lock before issuing.
        CheckPaths();
        // Held until the end, so that two requests cannot overwrite each other's change.
        await using var exclusive = new FileStream(
            Path.Combine(paths.CaDirectory, "add-client.lock"),
            FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);

        RequireUnchanged(original);
        RequireSameCa(config);

        string work = Path.Combine(paths.CaDirectory, $"issue-{Guid.NewGuid():N}");
        string certificate = Path.Combine(work, "client.pem");
        string key = Path.Combine(work, "client.key");
        Guid id = Guid.NewGuid();
        string candidate = paths.ConfigCandidate(id);
        bool ownsCandidate = false;
        if (Path.Exists(work))
            throw new AddClientException("The temporary client directory already exists. Try again.");
        Directory.CreateDirectory(work);
        try
        {
            string fingerprint = await ctl.IssueClientAsync(
                paths.CaCertificate, paths.CaKey, name, certificate, key, token);

            string updated = ProxyConfigText.AddClient(config, fingerprint, name);
            await using (var stream = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsCandidate = true;
                await stream.WriteAsync(Encoding.UTF8.GetBytes(updated), token);
            }
            trust.RequireProtected(candidate);
            using (var files = new ClientFiles(id,
                await File.ReadAllBytesAsync(paths.CaCertificate, token),
                await File.ReadAllBytesAsync(certificate, token),
                await File.ReadAllBytesAsync(key, token)))
            {
                await AddClientChannel.SendFilesAsync(channel, files, token);
            }
            await AddClientChannel.ReceiveAcceptAsync(channel, token);

            // The helper lock does not cover editors. Block in-place writes through the final
            // comparison, allowing the delete access File.Replace needs to preserve permissions.
            using var guard = File.Open(paths.Config, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            RequireUnchanged(original);
            File.Replace(candidate, paths.Config, destinationBackupFileName: null);
            ownsCandidate = false;
        }
        finally
        {
            // The client may already be in proxy.conf, so a file that another program holds open
            // must not turn this into a failure. Never sweep previous requests or unrelated files.
            TryCleanUp(() => File.Delete(key));
            TryCleanUp(() => File.Delete(certificate));
            TryCleanUp(() => Directory.Delete(work));
            if (ownsCandidate)
                TryCleanUp(() => File.Delete(candidate));
        }
        await AddClientChannel.SendDoneAsync(channel, token);
    }

    private void CheckPaths()
    {
        trust.RequireProtected(installDirectory);
        trust.RequireProtected(Path.Combine(installDirectory, "pylorosctl.exe"));
        trust.RequireProtected(paths.DataDirectory);
        trust.RequireProtected(paths.Config);
        trust.RequirePrivate(paths.CaDirectory);
        trust.RequirePrivate(paths.CaKey);
        trust.RequireProtected(paths.CaCertificate);
    }

    private void RequireUnchanged(byte[] original)
    {
        trust.RequireProtected(paths.Config);
        if (!File.ReadAllBytes(paths.Config).AsSpan().SequenceEqual(original))
            throw new AddClientException("proxy.conf changed while adding the client. The changes were preserved.");
    }

    private static void TryCleanUp(Action delete)
    {
        try
        {
            delete();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Trace.TraceWarning("Could not remove a temporary file: {0}", ex.GetType().Name);
        }
    }

    private void RequireSameCa(string config)
    {
        string? proxyCa = ProxyConfigText.FindValue(config, "ca_cert");
        if (proxyCa is null || !Path.IsPathFullyQualified(proxyCa))
            throw new AddClientException("ca_cert in proxy.conf must be a full path.");
        try
        {
            using X509Certificate2 issuer = X509CertificateLoader.LoadCertificateFromFile(paths.CaCertificate);
            var accepted = new X509Certificate2Collection();
            accepted.ImportFromPemFile(proxyCa);
            if (!accepted.Any(certificate => certificate.RawDataMemory.Span.SequenceEqual(issuer.RawDataMemory.Span)))
                throw new AddClientException("The proxy does not accept certificates from the CA in the ca folder.");
        }
        catch (CryptographicException ex)
        {
            throw new AddClientException("A CA certificate could not be read.", ex);
        }
    }
}
