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

    public string Config => Path.Combine(DataDirectory, "proxy.conf");

    /// <summary>The new configuration, waiting for the tray to check it as the proxy's account.</summary>
    public string ConfigCandidate => Path.Combine(DataDirectory, "proxy.conf.new");

    public string CaDirectory => Path.Combine(DataDirectory, "ca");
    public string CaCertificate => Path.Combine(CaDirectory, "ca.pem");
    public string CaKey => Path.Combine(CaDirectory, "ca.key");
}

/// <summary>
/// The elevated step. Issues a certificate, hands the files to the tray, and adds the client to
/// proxy.conf only after the tray has checked the new configuration and saved the files.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ClientIssuer(PylorosPaths paths, string installDirectory, IPylorosCtl ctl, PathTrust trust)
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

        trust.RequireProtected(installDirectory);
        trust.RequireProtected(paths.DataDirectory);
        trust.RequireProtected(paths.Config);
        trust.RequirePrivate(paths.CaDirectory);
        trust.RequirePrivate(paths.CaKey);
        trust.RequireProtected(paths.CaCertificate);

        // Held until the end, so that two requests cannot overwrite each other's change.
        await using var exclusive = new FileStream(
            Path.Combine(paths.CaDirectory, "add-client.lock"),
            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);

        string config = await File.ReadAllTextAsync(paths.Config, token);
        if (ProxyConfigText.HasClient(config, name))
            throw new AddClientException($"proxy.conf already has a client named {name}.");
        RequireSameCa(config);

        string work = Path.Combine(paths.CaDirectory, $"issue-{Guid.NewGuid():N}");
        Directory.CreateDirectory(work);
        try
        {
            string certificate = Path.Combine(work, "client.pem");
            string key = Path.Combine(work, "client.key");
            string fingerprint = await ctl.IssueClientAsync(
                paths.CaCertificate, paths.CaKey, name, certificate, key, token);

            await File.WriteAllTextAsync(
                paths.ConfigCandidate, ProxyConfigText.AddClient(config, fingerprint, name),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), token);
            using (var files = new ClientFiles(
                await File.ReadAllBytesAsync(paths.CaCertificate, token),
                await File.ReadAllBytesAsync(certificate, token),
                await File.ReadAllBytesAsync(key, token)))
            {
                await AddClientChannel.SendFilesAsync(channel, files, token);
            }
            await AddClientChannel.ReceiveAcceptAsync(channel, token);

            // Keeps the permissions of the current file.
            File.Replace(paths.ConfigCandidate, paths.Config, destinationBackupFileName: null);
        }
        finally
        {
            Directory.Delete(work, recursive: true);
            File.Delete(paths.ConfigCandidate);
        }
        await AddClientChannel.SendDoneAsync(channel, token);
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
