using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using static Pyloros.WindowsLoaderInterop;

namespace Pyloros;

[SupportedOSPlatform("windows")]
internal static class WindowsNativeLibrary
{
    private const uint Delete = 0x00010000;
    private const uint WriteDac = 0x00040000;
    private const uint WriteOwner = 0x00080000;
    private const uint WriteData = 0x00000002;
    private const uint AppendData = 0x00000004;
    private const uint DeleteChild = 0x00000040;
    private const uint ChangeIdentity = Delete | WriteDac | WriteOwner;
    private const int PathBufferSize = 32768;

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier InstallerSid =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    internal static string ResolvePath(string path)
    {
        string candidate = NormalizeLocalPath(path);
        for (int links = 0; links < 64; links++)
        {
            string root = Path.GetPathRoot(candidate)!;
            string[] parts = candidate[root.Length..].Split(Path.DirectorySeparatorChar);
            string component = root;
            bool followedLink = false;
            for (int i = 0; i < parts.Length; i++)
            {
                component = Path.Combine(component, parts[i]);
                FileSystemInfo entry = i == parts.Length - 1 ? new FileInfo(component) : new DirectoryInfo(component);
                FileSystemInfo? target = entry.ResolveLinkTarget(returnFinalTarget: false);
                if (target is null)
                    continue;

                candidate = NormalizeLocalPath(Path.Combine(target.FullName, Path.Combine(parts[(i + 1)..])));
                followedLink = true;
                break;
            }
            if (!followedLink)
                return candidate;
        }
        throw new IOException("Too many links while resolving the Pyloros library path.");
    }

    private static string NormalizeLocalPath(string path)
    {
        if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':'
            || path[2] is not ('\\' or '/') || path.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException("The Pyloros library requires an absolute local drive path.", nameof(path));
        }
        string fullPath = Path.GetFullPath(path);
        string root = Path.GetPathRoot(fullPath)!;
        VerifyDriveRoot(root);
        return fullPath;
    }

    private static unsafe void VerifyDriveRoot(string root)
    {
        DriveType type = GetDriveType(root);
        Span<char> targets = stackalloc char[1024];
        fixed (char* output = targets)
        {
            uint length = QueryDriveMapping(root[..2], output, (uint)targets.Length);
            if (length == 0)
                throw LastError("Could not verify the Pyloros drive mapping.");
            if (length > targets.Length || !IsDirectLocalDrive(type, targets[..(int)length]))
                throw new UnauthorizedAccessException("The Pyloros library requires a directly mounted local disk.");
        }
    }

    internal static bool IsDirectLocalDrive(DriveType type, ReadOnlySpan<char> targets)
    {
        if (type is not (DriveType.Fixed or DriveType.Removable or DriveType.Ram or DriveType.CDRom))
            return false;

        // QueryDosDevice returns the current mapping first, then any older mappings.
        int end = targets.IndexOf('\0');
        const string prefix = @"\Device\";
        if (end <= prefix.Length || !targets[..end].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return false;

        // A mapping into a subdirectory would hide real parents from the ACL walk.
        return targets[prefix.Length..end].IndexOfAny('\\', '/') < 0;
    }

    internal sealed class DirectoryHandles : IDisposable
    {
        private readonly List<SafeFileHandle> _handles = [];

        internal void Add(SafeFileHandle handle) => _handles.Add(handle);

        public void Dispose()
        {
            for (int i = _handles.Count - 1; i >= 0; i--)
                _handles[i].Dispose();
            _handles.Clear();
        }
    }

    internal static DirectoryHandles PinParents(string path)
    {
        string parent = Path.GetDirectoryName(path)
            ?? throw new ArgumentException("The native library path must name a file.", nameof(path));
        var chain = new Stack<string>();
        for (string? directory = parent; directory is not null; directory = Path.GetDirectoryName(directory))
            chain.Push(directory);

        var handles = new DirectoryHandles();
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier user = identity.User ?? throw new UnauthorizedAccessException("Missing current user SID.");
            while (chain.TryPop(out string? directory))
            {
                // Request directory data access so the no-delete share applies to this handle.
                SafeFileHandle handle = OpenCheckedHandle(directory, ReadControl | ReadAttributes | ListDirectory,
                    FileShare.Read | FileShare.Write, BackupSemantics | OpenReparsePoint);
                handles.Add(handle);
                VerifyLocalObject(directory, handle, isDirectory: true);
                uint forbidden = ChangeIdentity | DeleteChild;
                if (chain.Count == 0)
                    forbidden |= WriteData;
                VerifyDescriptor(handle, user, forbidden);
            }
            return handles;
        }
        catch
        {
            handles.Dispose();
            throw;
        }
    }

    internal static void VerifyFile(string path, SafeFileHandle handle)
    {
        VerifyLocalObject(path, handle, isDirectory: false);
        using var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier user = identity.User ?? throw new UnauthorizedAccessException("Missing current user SID.");
        VerifyDescriptor(handle, user, ChangeIdentity | WriteData | AppendData);
    }

    private static unsafe void VerifyLocalObject(string path, SafeFileHandle handle, bool isDirectory)
    {
        AttributeTag tag = default;
        if (GetFileInformation(handle, FileAttributeTagInfo, &tag, (uint)sizeof(AttributeTag)) == 0)
            throw LastError("Could not verify Pyloros path attributes.");
        if ((tag.Attributes & FileAttributes.ReparsePoint) != 0
            || ((tag.Attributes & FileAttributes.Directory) != 0) != isDirectory)
        {
            throw new UnauthorizedAccessException("The Pyloros path changed during validation.");
        }

        var buffer = new char[PathBufferSize];
        fixed (char* output = buffer)
        {
            uint length = GetFilePath(handle, output, PathBufferSize, 0);
            string actual = ReadLocalPath(buffer, length);
            if (!string.Equals(path, actual, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("The Pyloros handle resolved to a different path.");
        }
    }

    private static string ReadLocalPath(char[] buffer, uint length)
    {
        if (length == 0)
            throw LastError("Could not determine the path of a Pyloros handle.");
        if (length >= buffer.Length)
            throw new PathTooLongException("The path of the Pyloros handle is too long.");
        ReadOnlySpan<char> path = buffer.AsSpan(0, (int)length);
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            path = path[4..];
        return NormalizeLocalPath(path.ToString());
    }

    private static void VerifyDescriptor(SafeFileHandle handle, SecurityIdentifier user, uint forbidden)
    {
        uint error = GetSecurity(handle, FileObject, OwnerAndDacl, 0, 0, 0, 0, out nint descriptor);
        if (error != 0)
            throw new Win32Exception((int)error, "Could not read the Pyloros path security descriptor.");
        try
        {
            var bytes = new byte[checked((int)GetSecurityDescriptorLength(descriptor))];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            VerifyAccess(new RawSecurityDescriptor(bytes, 0), user, forbidden);
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    internal static void VerifyAccess(RawSecurityDescriptor descriptor, SecurityIdentifier user, uint forbidden)
    {
        if (!IsTrusted(descriptor.Owner, user) || descriptor.DiscretionaryAcl is not { } dacl)
            throw new UnauthorizedAccessException("The Pyloros path has an untrusted owner or no DACL.");

        foreach (GenericAce ace in dacl)
        {
            if (ace is not CommonAce entry || entry.IsCallback
                || entry.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))
            {
                throw new UnauthorizedAccessException("The Pyloros path has an unsupported access control entry.");
            }
            if ((entry.AceFlags & AceFlags.InheritOnly) == 0
                && entry.AceQualifier == AceQualifier.AccessAllowed
                && !IsTrusted(entry.SecurityIdentifier, user)
                && (ExpandGenericRights(unchecked((uint)entry.AccessMask)) & forbidden) != 0)
            {
                throw new UnauthorizedAccessException("An untrusted account can modify the Pyloros path.");
            }
        }
    }

    private static bool IsTrusted(SecurityIdentifier? sid, SecurityIdentifier user) =>
        sid == user || sid == SystemSid || sid == AdministratorsSid || sid == InstallerSid;

    private static uint ExpandGenericRights(uint mask)
    {
        if ((mask & 0x80000000) != 0) mask |= 0x00120089; // FILE_GENERIC_READ
        if ((mask & 0x40000000) != 0) mask |= 0x00120116; // FILE_GENERIC_WRITE
        if ((mask & 0x20000000) != 0) mask |= 0x001200A0; // FILE_GENERIC_EXECUTE
        if ((mask & 0x10000000) != 0) mask |= 0x001F01FF; // FILE_ALL_ACCESS
        return mask;
    }

    internal static nint LoadImage(string path)
    {
        if (FindLoadedModule(path) != 0)
            throw new InvalidOperationException("A native module is already loaded from the Pyloros path.");
        nint module = WindowsLoaderInterop.LoadImage(path, 0, SearchSystem32);
        return module != 0 ? module : throw LastError("Could not load the Pyloros native module.");
    }

    internal static unsafe void VerifyLoadedImage(nint module, SafeFileHandle expected)
    {
        var buffer = new char[PathBufferSize];
        string path;
        fixed (char* output = buffer)
            path = ReadLocalPath(buffer, GetModulePath(module, output, PathBufferSize));
        using SafeFileHandle actual = OpenCheckedHandle(path, ReadAttributes,
            FileShare.Read | FileShare.Delete, OpenReparsePoint);
        if (!SameFile(expected, actual))
            throw new BadImageFormatException("The loaded Pyloros module does not match the verified file.");
    }

    internal static unsafe bool SameFile(SafeFileHandle first, SafeFileHandle second)
    {
        FileIdentity a = default;
        FileIdentity b = default;
        if (GetFileInformation(first, FileIdInfo, &a, (uint)sizeof(FileIdentity)) == 0
            || GetFileInformation(second, FileIdInfo, &b, (uint)sizeof(FileIdentity)) == 0)
        {
            throw LastError("Could not read the Pyloros file identity.");
        }
        return a.Volume == b.Volume && a.Low == b.Low && a.High == b.High;
    }

    private static SafeFileHandle OpenCheckedHandle(string path, uint access, FileShare share, uint flags)
    {
        SafeFileHandle handle = OpenFile(path, access, share, 0, OpenExisting, flags, 0);
        if (handle.IsInvalid)
        {
            var error = LastError("Could not open a Pyloros path for validation.");
            handle.Dispose();
            throw error;
        }
        return handle;
    }

    private static Win32Exception LastError(string message) => new(Marshal.GetLastPInvokeError(), message);
}
