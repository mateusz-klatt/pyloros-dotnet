using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Pyloros;

internal static partial class Native
{
    public const uint RequiredAbi = 0x0001_0000;
    internal const string Library = "pyloros";

    private static readonly object ModuleLock = new();
    private static RegisteredModule? s_module;
    private static string? s_fixturePath;
    private static Exception? s_loadFailure;

    // Keep the original open file with the exact native module for the life of the process.
    private sealed record RegisteredModule(nint Handle, string Path, byte[]? Digest, FileStream? VerifiedFile);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint AbiVersionExport();

    static Native() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, _, _) =>
        name == Library ? RequireModule() : 0);

    internal static void RequireRegistered() => _ = RequireModule();

    private static nint RequireModule()
    {
        lock (ModuleLock)
        {
            ThrowIfLoadFailed();
            if (s_module is null && s_fixturePath is not null)
                s_module = new(LoadCompatibleLibrary(s_fixturePath), s_fixturePath, null, null);
            return s_module?.Handle
                ?? throw new InvalidOperationException("Load the native library before using Pyloros.");
        }
    }

    // The test suite also needs to load its own synthetic fixture from the build tree.
    internal static void Register(string libraryPath)
    {
        lock (ModuleLock)
        {
            ThrowIfLoadFailed();
            if (s_fixturePath is not null || s_module is not null)
                throw new InvalidOperationException("A Pyloros native library has already been registered.");
            s_fixturePath = Path.GetFullPath(libraryPath);
        }
    }

    internal static void RegisterVerified(string path, byte[] expectedDigest)
    {
        lock (ModuleLock)
        {
            ThrowIfLoadFailed();
            string canonicalPath = OperatingSystem.IsWindows()
                ? WindowsNativeLibrary.ResolvePath(path) : UnixNativeLibrary.ResolvePath(path);
            if (s_module is { Digest: { } registeredDigest } current
                && CryptographicOperations.FixedTimeEquals(expectedDigest, registeredDigest)
                && IsRegisteredFile(canonicalPath, current))
            {
                return;
            }
            if (s_module is not null || s_fixturePath is not null)
                throw new InvalidOperationException("A different Pyloros native library is already registered.");

            using var parents = OperatingSystem.IsWindows() ? WindowsNativeLibrary.PinParents(canonicalPath) : null;
            UnixEntry verified = OperatingSystem.IsWindows() ? default : UnixNativeLibrary.VerifyLocation(canonicalPath);
            FileStream? image = new(canonicalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            nint handle = 0;
            try
            {
                if (OperatingSystem.IsWindows())
                    WindowsNativeLibrary.VerifyFile(canonicalPath, image.SafeFileHandle);
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), expectedDigest))
                    throw new InvalidDataException("The Pyloros native library SHA-256 does not match.");

                handle = OperatingSystem.IsWindows()
                    ? WindowsNativeLibrary.LoadImage(canonicalPath) : NativeLibrary.Load(canonicalPath);
                if (OperatingSystem.IsWindows())
                    WindowsNativeLibrary.VerifyLoadedImage(handle, image.SafeFileHandle);
                else
                    UnixNativeLibrary.VerifyUnchanged(canonicalPath, verified);
                RequireCompatibleAbi(handle);
                s_module = new(handle, canonicalPath, expectedDigest, image);
                image = null;
            }
            catch (Exception failure)
            {
                if (handle != 0)
                {
                    s_loadFailure = failure;
                    NativeLibrary.Free(handle);
                }
                throw;
            }
            finally
            {
                image?.Dispose();
            }
        }
    }

    private static bool IsRegisteredFile(string path, RegisteredModule current)
    {
        if (string.Equals(path, current.Path, StringComparison.Ordinal))
            return true;
        if (!OperatingSystem.IsWindows() || current.VerifiedFile is null)
            return false;
        using var candidate = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return WindowsNativeLibrary.SameFile(candidate, current.VerifiedFile.SafeFileHandle);
    }

    private static void ThrowIfLoadFailed()
    {
        if (s_loadFailure is not null)
            throw new InvalidOperationException("Pyloros initialization failed after loading the module.", s_loadFailure);
    }

    internal static nint LoadCompatibleLibrary(string path)
    {
        nint candidate = NativeLibrary.Load(path);
        try
        {
            RequireCompatibleAbi(candidate);
            return candidate;
        }
        catch
        {
            NativeLibrary.Free(candidate);
            throw;
        }
    }

    private static void RequireCompatibleAbi(nint handle)
    {
        if (!NativeLibrary.TryGetExport(handle, "pyloros_abi_version", out nint address))
            throw new BadImageFormatException("Missing pyloros_abi_version export.");

        uint version = Marshal.GetDelegateForFunctionPointer<AbiVersionExport>(address)();
        if ((version >> 16) != (RequiredAbi >> 16) || (version & 0xffff) < (RequiredAbi & 0xffff))
            throw new BadImageFormatException($"Incompatible Pyloros ABI 0x{version:X8}.");
    }
}
