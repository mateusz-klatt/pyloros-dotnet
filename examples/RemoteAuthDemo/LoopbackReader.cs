using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

internal sealed class LoopbackReader : IAsyncDisposable
{
    private readonly DirectoryInfo directory;
    private readonly Process server;

    private LoopbackReader(DirectoryInfo directory, Process server, byte[] accountKey)
    {
        this.directory = directory;
        this.server = server;
        AccountKey = accountKey;
    }

    internal string ConfigPath => Path.Combine(directory.FullName, "remote.conf");
    internal byte[] AccountKey { get; }

    internal static async Task<LoopbackReader> StartAsync(bool holdOpen, CancellationToken cancellationToken)
    {
        DirectoryInfo directory = OperatingSystem.IsWindows()
            ? CreatePrivateWindowsDirectory()
            : Directory.CreateTempSubdirectory("pyloros-demo-");
        var start = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "python" : "python3",
            UseShellExecute = false,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add("-I");
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "loopback_reader.py"));
        start.ArgumentList.Add(directory.FullName);
        if (holdOpen)
            start.ArgumentList.Add("--hold-open");
        Process? server = null;
        try
        {
            server = Process.Start(start) ?? throw new InvalidOperationException("The loopback reader could not start.");
            string? reply = await server.StandardOutput.ReadLineAsync(cancellationToken).AsTask()
                .WaitAsync(TimeSpan.FromSeconds(20), cancellationToken);
            if (reply != "READY")
                throw new IOException("The loopback reader did not become ready.");
            byte[] key = await File.ReadAllBytesAsync(Path.Combine(directory.FullName, "account.pem"), cancellationToken);
            return new LoopbackReader(directory, server, key);
        }
        catch
        {
            await StopAsync(server, directory);
            throw;
        }
    }

    internal async Task CheckExitAsync(CancellationToken cancellationToken)
    {
        await server.WaitForExitAsync(cancellationToken).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
        if (server.ExitCode != 0)
            throw new IOException("The loopback reader could not complete its request.");
    }

    public ValueTask DisposeAsync() => StopAsync(server, directory);

    private static async ValueTask StopAsync(Process? server, DirectoryInfo directory)
    {
        try
        {
            if (server is not null)
            {
                using (server)
                {
                    if (!server.HasExited)
                    {
                        try { server.Kill(entireProcessTree: true); }
                        catch (InvalidOperationException) when (server.HasExited) { }
                        await server.WaitForExitAsync();
                    }
                }
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static DirectoryInfo CreatePrivateWindowsDirectory()
    {
        using var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier owner = identity.User ?? throw new InvalidOperationException("Missing user SID.");
        var security = new DirectorySecurity();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        var directory = new DirectoryInfo(Path.Combine(Path.GetTempPath(), $"pyloros-demo-{Guid.NewGuid():N}"));
        directory.Create(security);
        return directory;
    }
}
