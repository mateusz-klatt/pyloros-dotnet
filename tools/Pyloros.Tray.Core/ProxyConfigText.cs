using System.Text;

namespace Pyloros.Tray.Core;

/// <summary>Reads and extends the text of proxy.conf without touching the existing lines.</summary>
public static class ProxyConfigText
{
    public const int MaxSize = 16384;
    public const int MaxClientNameLength = 64;

    public static bool IsValidClientName(string? name) =>
        !string.IsNullOrEmpty(name)
        && name.Length <= MaxClientNameLength
        && char.IsAsciiLetterOrDigit(name[0])
        && char.IsAsciiLetterOrDigit(name[^1])
        && name.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.');

    public static string? FindValue(string text, string key) =>
        Entries(text).Where(entry => entry.Key == key).Select(entry => entry.Value).FirstOrDefault();

    /// <summary>
    /// Also matches names that differ only in case or in the kind of separator, because people
    /// recognize a client by its name in the approval window.
    /// </summary>
    public static bool HasClient(string text, string name) =>
        Entries(text).Any(entry => entry.Key == "allow_client"
            && entry.Value.Split([' ', '\t'], 2, StringSplitOptions.TrimEntries) is [_, var existing]
            && Comparable(existing).Equals(Comparable(name), StringComparison.OrdinalIgnoreCase));

    public static string AddClient(string text, string fingerprint, string name)
    {
        if (!IsValidClientName(name))
            throw new AddClientException("The client name is not valid.");
        if (fingerprint.Length != 64 || !fingerprint.All(char.IsAsciiHexDigitLower))
            throw new AddClientException("The certificate fingerprint is not valid.");
        if (HasClient(text, name))
            throw DuplicateName(name);

        string newline = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        string separator = text.Length == 0 || text.EndsWith('\n') ? string.Empty : newline;
        string result = $"{text}{separator}allow_client = {fingerprint} {name}{newline}";
        return Encoding.UTF8.GetByteCount(result) <= MaxSize
            ? result
            : throw new AddClientException("proxy.conf is too large to add another client.");
    }

    internal static AddClientException DuplicateName(string name) =>
        new($"proxy.conf already has a client with the name {name} or a very similar one. "
            + "Choose another name, or remove the existing allow_client line from proxy.conf first.");

    private static string Comparable(string name) => name.Replace('_', '-').Replace('.', '-');

    private static IEnumerable<(string Key, string Value)> Entries(string text) =>
        from line in text.Split('\n')
        let entry = line.Trim()
        let separator = entry.IndexOf('=')
        where separator > 0 && entry[0] != '#'
        select (entry[..separator].Trim(), entry[(separator + 1)..].Trim());
}
