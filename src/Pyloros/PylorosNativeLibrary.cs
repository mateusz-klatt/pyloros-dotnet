using System.Runtime.Loader;

namespace Pyloros;

/// <summary>Initializes the process with a native Pyloros library.</summary>
public static class PylorosNativeLibrary
{
    /// <summary>Loads the library at an explicit absolute path and checks its SHA-256 and ABI.</summary>
    /// <param name="libraryPath">Absolute path to the native library.</param>
    /// <param name="expectedSha256">The 32-byte digest from a trusted source.</param>
    /// <remarks>
    /// Call before opening a client. The module and verified file stay open for the process lifetime.
    /// Load this assembly in the default assembly load context.
    /// On Windows, use a path on a directly mounted local volume. Short directory names
    /// can be used when Windows resolves them to the same validated directory chain.
    /// On Linux and macOS, only root and the current account may be able to change the library and the
    /// directories above it. Otherwise the load fails with an <see cref="UnauthorizedAccessException"/>.
    /// </remarks>
    public static void Load(string libraryPath, ReadOnlySpan<byte> expectedSha256)
    {
        ArgumentException.ThrowIfNullOrEmpty(libraryPath);
        if (!Path.IsPathFullyQualified(libraryPath))
            throw new ArgumentException("An absolute native library path is required.", nameof(libraryPath));
        if (expectedSha256.Length != 32)
            throw new ArgumentException("A SHA-256 digest must contain 32 bytes.", nameof(expectedSha256));
        if (AssemblyLoadContext.GetLoadContext(typeof(PylorosNativeLibrary).Assembly) != AssemblyLoadContext.Default)
            throw new InvalidOperationException("Pyloros requires the default assembly load context.");

        Native.RegisterVerified(libraryPath, expectedSha256.ToArray());
    }
}
