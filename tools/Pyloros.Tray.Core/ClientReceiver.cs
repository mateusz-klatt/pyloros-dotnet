using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Pyloros.Tray.Core;

/// <summary>
/// The tray's side of adding a client. It runs without elevation, so it can write only where
/// the user can.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ClientReceiver(PylorosPaths paths, IPylorosCtl ctl)
{
    /// <summary>Saves the client files in a new folder under <paramref name="parent"/> and returns it.</summary>
    public async Task<string> ReceiveAsync(Stream channel, string name, string parent, CancellationToken token)
    {
        using ClientFiles files = await AddClientChannel.ReceiveFilesAsync(channel, token);
        if (!await ctl.CheckConfigAsync(paths.ConfigCandidate(files.CandidateId), token))
            throw new AddClientException("The proxy rejected the new configuration. Nothing was changed.");

        string directory = Path.Combine(parent, $"pyloros-{name}");
        CreatePrivateDirectory(directory);
        bool keep = false;
        try
        {
            await WriteNewAsync(directory, "ca.pem", files.CaCertificate, token);
            await WriteNewAsync(directory, "client.pem", files.Certificate, token);
            await WriteNewAsync(directory, "client.key", files.Key, token);
            // From here on proxy.conf may already list the client, so its only key has to stay.
            keep = true;
            await AddClientChannel.SendAcceptAsync(channel, token);
            await AddClientChannel.ReceiveDoneAsync(channel, token);
            return directory;
        }
        catch (Exception ex) when (keep && ex is AddClientException or IOException or OperationCanceledException)
        {
            string reason = ex is AddClientException ? ex.Message : "Adding the client may have failed.";
            throw new AddClientException(
                $"{reason} Check whether proxy.conf lists {name}. "
                + $"If it does, the client files are in {directory}. If not, delete that folder and try again.", ex);
        }
        finally
        {
            if (!keep)
                Directory.Delete(directory, recursive: true);
        }
    }

    private static void CreatePrivateDirectory(string directory)
    {
        if (Path.Exists(directory))
            throw new AddClientException($"{directory} already exists. Choose another folder.");
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (SecurityIdentifier sid in new[]
            { identity.User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
        {
            security.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }
        security.CreateDirectory(directory);
    }

    private static async Task WriteNewAsync(string directory, string name, byte[] content, CancellationToken token)
    {
        await using var stream = new FileStream(
            Path.Combine(directory, name), FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await stream.WriteAsync(content, token);
    }
}
