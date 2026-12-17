using Microsoft.Win32;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed class RegistryRunKeyStore : IRunKeyStore
{
    private const string RunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public string? ReadValue(string valueName)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunSubKey, writable: false);
        return key?.GetValue(valueName) as string;
    }

    public void WriteValue(string valueName, string value)
    {
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunSubKey, writable: true);
        key.SetValue(valueName, value, RegistryValueKind.String);
    }

    public void DeleteValue(string valueName)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunSubKey, writable: true);
        key?.DeleteValue(valueName, throwOnMissingValue: false);
    }
}
