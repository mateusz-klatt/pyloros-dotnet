using Xunit;

namespace Pyloros.Interop.Tests;

internal sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute() => Skip = WindowsOnly.SkipReason(elevated: false);
}

internal sealed class WindowsTheoryAttribute : TheoryAttribute
{
    public WindowsTheoryAttribute() => Skip = WindowsOnly.SkipReason(elevated: false);
}

/// <summary>For tests that write to a protected directory or use an administrative share.</summary>
internal sealed class ElevatedWindowsFactAttribute : FactAttribute
{
    public ElevatedWindowsFactAttribute() => Skip = WindowsOnly.SkipReason(elevated: true);
}

/// <summary>For tests that create a local account.</summary>
internal sealed class NewAccountFactAttribute : FactAttribute
{
    public NewAccountFactAttribute() => Skip = WindowsOnly.SkipReasonForNewAccount();
}

internal sealed class NewAccountTheoryAttribute : TheoryAttribute
{
    public NewAccountTheoryAttribute() => Skip = WindowsOnly.SkipReasonForNewAccount();
}

// GitHub Actions never skips these tests on Windows: without the rights they fail, so the loss is noticed.
internal static class WindowsOnly
{
    private static bool InGitHubActions => Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";

    internal static string? SkipReason(bool elevated)
    {
        if (!OperatingSystem.IsWindows())
            return "This test requires Windows.";
        return elevated && !Environment.IsPrivilegedProcess && !InGitHubActions
            ? "This test requires an elevated administrator account." : null;
    }

    // WindowsNormalUser also checks that the machine belongs to GitHub.
    internal static string? SkipReasonForNewAccount() => SkipReason(elevated: false)
        ?? (InGitHubActions ? null : "This test creates a local account, so it only runs in GitHub Actions.");
}
