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

internal static class WindowsOnly
{
    internal static string? SkipReason(bool elevated)
    {
        if (!OperatingSystem.IsWindows())
            return "This test requires Windows.";
        return elevated && !Environment.IsPrivilegedProcess
            ? "This test requires an elevated administrator account." : null;
    }
}
