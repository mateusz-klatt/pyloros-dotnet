using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Pyloros.Tray.Core;

/// <summary>
/// Refuses files and folders that an ordinary account could have prepared or replaced, so that
/// the elevated step never acts on them.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PathTrust
{
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;

    private const int ChangeRights = GenericAll | GenericWrite
        | (int)(FileSystemRights.WriteData | FileSystemRights.AppendData
            | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);

    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);

    private readonly HashSet<SecurityIdentifier> _trusted;

    public PathTrust(params SecurityIdentifier[] additionalTrusted)
    {
        _trusted =
        [
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            TrustedInstaller,
            .. additionalTrusted,
        ];
    }

    /// <summary>Only administrators may change the path. Other accounts may read it.</summary>
    public void RequireProtected(string path) => Require(path, ChangeRights, "change");

    /// <summary>Only administrators may open the path at all.</summary>
    public void RequirePrivate(string path) => Require(path, ~0, "open");

    private void Require(string path, int forbidden, string action)
    {
        FileSystemSecurity security;
        try
        {
            FileAttributes attributes = File.GetAttributes(path);
            if (attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new AddClientException($"{path} is a link. Use a regular file or folder.");
            security = attributes.HasFlag(FileAttributes.Directory)
                ? new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new AddClientException($"{path} does not exist.", ex);
        }

        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !_trusted.Contains(owner))
            throw new AddClientException($"{path} must be owned by Administrators or SYSTEM.");

        // A file without an access list is open to everyone, and it has no rules to inspect.
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        bool restricted = descriptor.DiscretionaryAcl is not null
            && security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .All(rule => rule.AccessControlType == AccessControlType.Deny
                    || ((int)rule.FileSystemRights & forbidden) == 0
                    || IsTrusted(rule));
        if (!restricted)
        {
            string guidance = forbidden == ~0
                ? "Restrict it to Administrators and SYSTEM only so the tray and proxy cannot read the CA key (see \"Where the CA key lives\" in the tray README)."
                : "Restrict write access to Administrators and SYSTEM only (see \"Where the CA key lives\" in the tray README).";
            throw new AddClientException($"Accounts other than administrators can {action} {path}. {guidance}");
        }
    }

    // Rules that only apply to files created later count as well. CREATOR OWNER is the exception:
    // it stands for whoever creates such a file, and here that is the elevated helper itself.
    private bool IsTrusted(FileSystemAccessRule rule) =>
        _trusted.Contains((SecurityIdentifier)rule.IdentityReference)
        || (rule.IdentityReference == CreatorOwner && rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly));
}
