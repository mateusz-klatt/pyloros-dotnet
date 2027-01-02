using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using static Pyloros.UnixLoaderInterop;

namespace Pyloros;

/// <summary>What the system says about a file or directory. The mode includes the type, as in st_mode.</summary>
internal readonly record struct UnixEntry(
    uint Mode,
    uint Owner,
    ulong Device,
    ulong Inode,
    ulong Size,
    long ModifiedSeconds,
    uint ModifiedNanoseconds);

/// <summary>On Linux and macOS, only root and the account of this process may be able to change the library.</summary>
[UnsupportedOSPlatform("windows")]
internal static class UnixNativeLibrary
{
    internal const uint FileType = 0x8000; // S_IFREG
    internal const uint DirectoryType = 0x4000; // S_IFDIR
    private const uint TypeMask = 0xF000; // S_IFMT
    private const uint PermissionMask = 0x0FFF;
    private const uint GroupOrOthersWrite = 0x12; // 022
    private const uint Root = 0;
    private const int MaxLinks = 64;

    // Read, execute, read attributes, extended attributes and permissions, synchronize. Any other
    // right counts as a change, also one that this version does not know.
    private const ulong HarmlessRights = (1 << 1) | (1 << 3) | (1 << 7) | (1 << 9) | (1 << 11) | (1 << 20);

    internal static uint EffectiveUser => OperatingSystem.IsMacOS() ? GetMacUser() : GetLinuxUser();

    /// <summary>Follows all links. Only the real path is checked and loaded.</summary>
    internal static string ResolvePath(string libraryPath)
    {
        string real = "/";
        string rest = Path.GetFullPath(libraryPath);
        int links = 0;
        while (rest.Length > 0)
        {
            string[] parts = rest.Split('/', 2);
            rest = parts.Length == 2 ? parts[1] : "";
            if (parts[0] is "" or ".")
                continue;
            if (parts[0] == "..")
            {
                real = Path.GetDirectoryName(real) ?? "/";
                continue;
            }

            string entry = Path.Combine(real, parts[0]);
            if (new FileInfo(entry).LinkTarget is not { } target)
            {
                real = entry;
                continue;
            }
            if (++links > MaxLinks)
                throw new IOException("Too many links while resolving the Pyloros library path.");
            if (target.StartsWith('/'))
                real = "/";
            rest = $"{target}/{rest}";
        }
        return real;
    }

    /// <summary>Checks the file and every directory above it. Returns the file for <see cref="VerifyUnchanged"/>.</summary>
    internal static UnixEntry VerifyLocation(string libraryPath)
    {
        uint user = EffectiveUser;
        var directories = new Stack<string>();
        for (string? path = Path.GetDirectoryName(libraryPath); path is not null; path = Path.GetDirectoryName(path))
            directories.Push(path);

        // The root comes first: in a directory that has passed, nobody else can exchange anything.
        foreach (string directory in directories)
            VerifyEntry(directory, DirectoryType, user);
        return VerifyEntry(libraryPath, FileType, user);
    }

    /// <summary>Notices an update of the library between <see cref="VerifyLocation"/> and the end of the load.</summary>
    internal static void VerifyUnchanged(string libraryPath, UnixEntry verified)
    {
        if (ReadEntry(libraryPath) != verified)
            throw new BadImageFormatException("The Pyloros library was replaced while it was being loaded.");
    }

    private static UnixEntry VerifyEntry(string path, uint type, uint user)
    {
        UnixEntry entry = ReadEntry(path);
        string? problem = FindProblem(entry, type, user);
        if (problem is null && OperatingSystem.IsMacOS() && HasAccessListForChanges(path))
            problem = "has an access list that allows changes";
        return problem is null ? entry : throw Refusal(path, problem);
    }

    internal static string? FindProblem(UnixEntry entry, uint type, uint user)
    {
        if ((entry.Mode & TypeMask) != type)
            return type == DirectoryType ? "is not a directory" : "is not a regular file";
        if (entry.Owner != Root && entry.Owner != user)
            return "belongs to another account";
        return (entry.Mode & GroupOrOthersWrite) != 0 ? "can be changed by its group or by everybody" : null;
    }

    private static UnixEntry ReadEntry(string path)
    {
        if (OperatingSystem.IsMacOS())
        {
            var request = new MacRequest { Groups = AttributeGroups, Common = MacFields, File = MacFileFields };
            bool read = GetMacStatus(path, in request, out MacStatus mac, (nuint)Unsafe.SizeOf<MacStatus>(), MacNoFollow) == 0;
            RequireFields(path, read, mac.Fields, MacFields);
            if (mac.Type == MacFile)
                RequireFields(path, read, mac.FileFields, MacFileFields);
            uint type = mac.Type switch { MacFile => FileType, MacDirectory => DirectoryType, _ => 0 };
            ulong size = mac.Type == MacFile ? checked((ulong)mac.Size) : 0;
            return new(type | (mac.Mode & PermissionMask), mac.Owner, mac.Device, mac.Inode,
                size, mac.ModifiedSeconds, checked((uint)mac.ModifiedNanoseconds));
        }

        bool found = GetLinuxStatus(CurrentDirectory, path, LinuxNoFollow, LinuxFields, out LinuxStatus linux) == 0;
        RequireFields(path, found, linux.Fields, LinuxFields);
        return new(linux.Mode, linux.Owner, ((ulong)linux.DeviceMajor << 32) | linux.DeviceMinor, linux.Inode,
            linux.Size, linux.ModifiedSeconds, linux.ModifiedNanoseconds);
    }

    private static void RequireFields(string path, bool read, uint fields, uint required)
    {
        if (!read)
            throw ReadError(path);
        if ((fields & required) != required)
            throw Refusal(path, "does not show its owner and permissions");
    }

    [SupportedOSPlatform("macos")]
    private static bool HasAccessListForChanges(string path)
    {
        nint list = GetAccessList(path, ExtendedList);
        if (list == 0)
        {
            // Most files have no list. macOS reports that as a missing entry.
            if (Marshal.GetLastPInvokeError() == NoSuchEntry)
                return false;
            throw ReadError(path);
        }
        try
        {
            for (int which = FirstEntry; GetEntry(list, which, out nint entry) == 0; which = NextEntry)
            {
                if (GetEntryKind(entry, out int kind) != 0 || GetEntryRights(entry, out ulong rights) != 0
                    || (kind != DenyEntry && (rights & ~HarmlessRights) != 0))
                {
                    return true;
                }
            }
            return false;
        }
        finally
        {
            _ = FreeAccessList(list);
        }
    }

    private static Exception ReadError(string path)
    {
        int error = Marshal.GetLastPInvokeError();
        return error == NoSuchEntry
            ? new FileNotFoundException($"The Pyloros library was not found, because {path} does not exist.", path)
            : Refusal(path, $"cannot be checked ({Marshal.GetPInvokeErrorMessage(error)})");
    }

    private static UnauthorizedAccessException Refusal(string path, string problem) =>
        new($"The Pyloros library was not loaded, because {path} {problem}. "
            + "Put the library into a directory that only root or the account of this program can change.");
}
