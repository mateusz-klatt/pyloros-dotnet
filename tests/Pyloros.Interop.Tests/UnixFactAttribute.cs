using Xunit;

namespace Pyloros.Interop.Tests;

internal sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute() => Skip = UnixOnly.SkipReason;
}

internal sealed class UnixTheoryAttribute : TheoryAttribute
{
    public UnixTheoryAttribute() => Skip = UnixOnly.SkipReason;
}

internal sealed class MacTheoryAttribute : TheoryAttribute
{
    public MacTheoryAttribute() => Skip = OperatingSystem.IsMacOS() ? null : "This test requires macOS.";
}

/// <summary>For tests that give a file to another account.</summary>
internal sealed class NewOwnerTheoryAttribute : TheoryAttribute
{
    public NewOwnerTheoryAttribute() => Skip = UnixOnly.SkipReason
        ?? (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            ? null : "This test needs sudo without a password, so it only runs in GitHub Actions.");
}

internal static class UnixOnly
{
    internal static string? SkipReason => OperatingSystem.IsWindows() ? "This test requires Linux or macOS." : null;
}
