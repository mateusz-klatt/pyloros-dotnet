using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Pyloros;

[SupportedOSPlatform("windows")]
internal static partial class WindowsLoaderInterop
{
    internal const uint ReadControl = 0x00020000;
    internal const uint ReadAttributes = 0x00000080;
    internal const uint ListDirectory = 0x00000001;
    internal const uint BackupSemantics = 0x02000000;
    internal const uint OpenReparsePoint = 0x00200000;
    internal const uint SearchSystem32 = 0x00000800;
    internal const uint OpenExisting = 3;
    internal const int FileAttributeTagInfo = 9;
    internal const int FileIdInfo = 18;
    internal const int FileObject = 1;
    internal const uint OwnerAndDacl = 5;

    [StructLayout(LayoutKind.Sequential)]
    internal struct AttributeTag
    {
        internal uint Attributes;
        internal uint Tag;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FileIdentity
    {
        internal ulong Volume;
        internal ulong Low;
        internal ulong High;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFileHandle OpenFile(string path, uint access, FileShare share,
        nint attributes, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", EntryPoint = "GetDriveTypeW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial DriveType GetDriveType(string root);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint QueryDriveMapping(string drive, ref char buffer, uint capacity);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetFileAttributeTag(SafeFileHandle file, int infoClass, out AttributeTag info, uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetFileIdentity(SafeFileHandle file, int infoClass, out FileIdentity info, uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetFilePath(SafeFileHandle file, [Out] char[] buffer, uint capacity, uint flags);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetModulePath(nint module, [Out] char[] buffer, uint capacity);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint FindLoadedModule(string path);

    [LibraryImport("kernel32.dll", EntryPoint = "LoadLibraryExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LoadImage(string path, nint file, uint flags);

    [LibraryImport("advapi32.dll", EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurity(SafeFileHandle file, int objectType, uint information,
        nint owner, nint group, nint dacl, nint sacl, out nint descriptor);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityDescriptorLength(nint descriptor);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint memory);
}
