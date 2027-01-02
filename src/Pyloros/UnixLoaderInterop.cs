using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Pyloros;

/// <summary>The libc functions of the loader. .NET itself can read the mode of a file, but not its owner.</summary>
[UnsupportedOSPlatform("windows")]
internal static partial class UnixLoaderInterop
{
    // Exact names. If a name has no path, macOS looks for the library in the current directory, too.
    private const string LinuxLibrary = "libc.so.6";
    private const string MacLibrary = "/usr/lib/libSystem.B.dylib";

    internal const int NoSuchEntry = 2; // ENOENT

    // <linux/stat.h>. Unlike struct stat, this layout is the same on every architecture.
    internal const int CurrentDirectory = -100; // AT_FDCWD
    internal const int LinuxNoFollow = 0x100; // AT_SYMLINK_NOFOLLOW
    internal const uint LinuxFields = 0x1 | 0x2 | 0x8 | 0x40 | 0x100 | 0x200; // STATX_TYPE, MODE, UID, MTIME, INO, SIZE

    // <sys/attr.h>. macOS returns exactly the requested fields, in the order of their bits within each group.
    internal const ushort AttributeGroups = 5; // ATTR_BIT_MAP_COUNT
    internal const uint MacNoFollow = 0x1; // FSOPT_NOFOLLOW
    // ATTR_CMN_RETURNED_ATTRS, DEVID, OBJTYPE, MODTIME, OWNERID, ACCESSMASK, FILEID
    internal const uint MacFields = 0x80000000 | 0x2 | 0x8 | 0x400 | 0x8000 | 0x20000 | 0x02000000;
    internal const uint MacFileFields = 0x200; // ATTR_FILE_DATALENGTH
    internal const uint MacFile = 1; // VREG
    internal const uint MacDirectory = 2; // VDIR

    // <sys/acl.h> of macOS
    internal const int ExtendedList = 0x100; // ACL_TYPE_EXTENDED
    internal const int FirstEntry = 0; // ACL_FIRST_ENTRY
    internal const int NextEntry = -1; // ACL_NEXT_ENTRY
    internal const int DenyEntry = 2; // ACL_EXTENDED_DENY

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    internal struct LinuxStatus
    {
        [FieldOffset(0)] internal uint Fields;
        [FieldOffset(20)] internal uint Owner;
        [FieldOffset(28)] internal ushort Mode;
        [FieldOffset(32)] internal ulong Inode;
        [FieldOffset(40)] internal ulong Size;
        [FieldOffset(112)] internal long ModifiedSeconds;
        [FieldOffset(120)] internal uint ModifiedNanoseconds;
        [FieldOffset(136)] internal uint DeviceMajor;
        [FieldOffset(140)] internal uint DeviceMinor;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MacRequest
    {
        internal ushort Groups;
        internal ushort Reserved;
        internal uint Common;
        internal uint Volume;
        internal uint Directory;
        internal uint File;
        internal uint Fork;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct MacStatus
    {
        internal uint Length;
        internal uint Fields;
        internal uint VolumeFields;
        internal uint DirectoryFields;
        internal uint FileFields;
        internal uint ForkFields;
        internal uint Device;
        internal uint Type;
        internal long ModifiedSeconds;
        internal long ModifiedNanoseconds;
        internal uint Owner;
        internal uint Mode;
        internal ulong Inode;
        internal long Size;
    }

    [LibraryImport(LinuxLibrary, EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetLinuxUser();

    [LibraryImport(MacLibrary, EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetMacUser();

    [LibraryImport(LinuxLibrary, EntryPoint = "statx", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetLinuxStatus(int directory, string path, int flags, uint fields, out LinuxStatus status);

    [LibraryImport(MacLibrary, EntryPoint = "getattrlist", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetMacStatus(string path, in MacRequest request, out MacStatus status, nuint size, uint options);

    [LibraryImport(MacLibrary, EntryPoint = "acl_get_link_np", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetAccessList(string path, int type);

    [LibraryImport(MacLibrary, EntryPoint = "acl_get_entry")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetEntry(nint list, int which, out nint entry);

    [LibraryImport(MacLibrary, EntryPoint = "acl_get_tag_type")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetEntryKind(nint entry, out int kind);

    [LibraryImport(MacLibrary, EntryPoint = "acl_get_permset_mask_np")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetEntryRights(nint entry, out ulong rights);

    [LibraryImport(MacLibrary, EntryPoint = "acl_free")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int FreeAccessList(nint list);
}
