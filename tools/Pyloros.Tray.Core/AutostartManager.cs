namespace Pyloros.Tray.Core;

public interface IRunKeyStore
{
    string? ReadValue(string valueName);
    void WriteValue(string valueName, string value);
    void DeleteValue(string valueName);
}

public sealed class AutostartManager
{
    public const string DefaultValueName = "PylorosTray";

    private readonly IRunKeyStore _store;
    private readonly string _valueName;
    private readonly IReadOnlyList<string> _disallowedRoots;

    public AutostartManager(
        IRunKeyStore store,
        IEnumerable<string>? disallowedRoots = null,
        string valueName = DefaultValueName)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        if (string.IsNullOrWhiteSpace(valueName))
            throw new ArgumentException("Value name must not be empty.", nameof(valueName));
        _valueName = valueName;
        _disallowedRoots = (disallowedRoots ?? DefaultDisallowedRoots())
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Select(NormalizeDirectoryPrefix)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public bool IsEnabled() => !string.IsNullOrWhiteSpace(_store.ReadValue(_valueName));

    public string Enable(string executablePath, string? configPath = null)
    {
        string normalizedExe = ValidateWindowsLocalPath(executablePath, nameof(executablePath));
        if (!normalizedExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Autostart executable must end with .exe.", nameof(executablePath));
        RejectDisallowedDirectory(normalizedExe);

        string command = $"\"{normalizedExe}\"";
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            string normalizedConfig = ValidateWindowsLocalPath(configPath, nameof(configPath));
            RejectDisallowedDirectory(normalizedConfig);
            command += $" --config \"{normalizedConfig}\"";
        }

        _store.WriteValue(_valueName, command);
        return command;
    }

    public void Disable() => _store.DeleteValue(_valueName);

    public bool Toggle(string executablePath, string? configPath = null)
    {
        if (IsEnabled())
        {
            Disable();
            return false;
        }
        Enable(executablePath, configPath);
        return true;
    }

    public static string ValidateWindowsLocalPath(string path, string paramName)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("A drive-absolute Windows path is required.", paramName);
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] is not ('\\' or '/'))
            throw new ArgumentException("A drive-absolute Windows path (e.g. C:\\Program Files\\...) is required.", paramName);
        if (path.AsSpan(2).Contains(':'))
            throw new ArgumentException("Alternate data streams and embedded colons are not allowed.", paramName);
        foreach (char ch in path)
        {
            if (ch < 0x20 || ch == 0x7F || ch == '"')
                throw new ArgumentException("Path contains disallowed control or quote characters.", paramName);
        }
        string normalized = path.Replace('/', '\\');
        if (normalized.Contains("\\..\\", StringComparison.Ordinal) || normalized.EndsWith("\\..", StringComparison.Ordinal))
            throw new ArgumentException("Path must not contain parent-directory traversal segments.", paramName);
        return normalized;
    }

    private void RejectDisallowedDirectory(string normalizedPath)
    {
        foreach (string root in _disallowedRoots)
        {
            if (normalizedPath.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    "Refusing to register Windows autostart for a binary or config in a temporary directory.");
            }
        }
    }

    private static IEnumerable<string> DefaultDisallowedRoots()
    {
        string[] candidates =
        [
            Path.GetTempPath(),
            Environment.GetEnvironmentVariable("TEMP") ?? string.Empty,
            Environment.GetEnvironmentVariable("TMP") ?? string.Empty,
        ];
        return candidates;
    }

    private static string NormalizeDirectoryPrefix(string directory)
    {
        string normalized = directory.Trim().Replace('/', '\\').TrimEnd('\\');
        return normalized + "\\";
    }
}
