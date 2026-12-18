using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is [AddClientHelper.Argument, var clientName, var pipeId])
            return AddClientHelper.Run(clientName, pipeId);

        using var singleInstance = new Mutex(initiallyOwned: true, @"Local\PylorosTray", out bool createdNew);
        if (!createdNew)
            return 0;

        string? proxyExe = null;
        string? configPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--proxy-exe" && i + 1 < args.Length)
                proxyExe = args[++i];
            else if (args[i] == "--config" && i + 1 < args.Length)
                configPath = args[++i];
        }

        string trayExe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Could not determine the Pyloros.Tray executable path.");
        string defaultProxyExe = Path.Combine(Path.GetDirectoryName(trayExe)!, "pylorosctl.exe");
        string defaultConfigPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Pyloros",
            "proxy.conf");

        var launchOptions = new ProxyLaunchOptions(
            ExecutablePath: proxyExe ?? defaultProxyExe,
            ConfigPath: configPath ?? defaultConfigPath);

        bool allowAutostart = proxyExe is null
            || string.Equals(proxyExe, defaultProxyExe, StringComparison.OrdinalIgnoreCase);
        bool allowAddClient = allowAutostart
            && string.Equals(launchOptions.ConfigPath, defaultConfigPath, StringComparison.OrdinalIgnoreCase);
        ApplicationConfiguration.Initialize();
        using var context = new TrayApplicationContext(
            launchOptions, trayExe, configPath, allowAutostart, allowAddClient);
        Application.Run(context);
        return 0;
    }
}
