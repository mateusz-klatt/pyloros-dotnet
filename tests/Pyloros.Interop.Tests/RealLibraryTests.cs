using System.Runtime.InteropServices;
using Xunit;

namespace Pyloros.Interop.Tests;

[Trait("Category", "RealLibrary")]
public sealed class RealLibraryTests
{
    private const string LibraryVariable = "PYLOROS_REAL_NATIVE_LIBRARY";

    [RealLibraryFact]
    public void ProductionLibraryLoadsWithTheRequiredAbi()
    {
        string path = Environment.GetEnvironmentVariable(LibraryVariable)!;
        Assert.True(Path.IsPathFullyQualified(path), $"Set {LibraryVariable} to an absolute file path.");
        nint library = Native.LoadCompatibleLibrary(path);
        try
        {
            Assert.False(NativeLibrary.TryGetExport(library, "pyloros_test_layout", out _),
                $"Set {LibraryVariable} to a production build of libpyloros.");
        }
        finally
        {
            NativeLibrary.Free(library);
        }
    }

    private sealed class RealLibraryFactAttribute : FactAttribute
    {
        public RealLibraryFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(LibraryVariable)))
                Skip = $"Set {LibraryVariable} to run against a production build of libpyloros.";
        }
    }
}
