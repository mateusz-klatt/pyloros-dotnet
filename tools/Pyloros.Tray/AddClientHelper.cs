using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

/// <summary>
/// Runs the elevated step in a second, short-lived copy of the tray. Only the client name and a
/// random pipe name are passed to it. All paths are fixed.
/// </summary>
internal static class AddClientHelper
{
    internal const string Argument = "--add-client";
    private const int UacCancelled = 1223;
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(2);

    private static string InstallDirectory => Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
    private static string CtlPath => Path.Combine(InstallDirectory, "pylorosctl.exe");

    /// <summary>The elevated process.</summary>
    internal static int Run(string name, string pipeId)
    {
        if (!Environment.IsPrivilegedProcess
            || !ProxyConfigText.IsValidClientName(name)
            || !Guid.TryParseExact(pipeId, "N", out Guid id))
        {
            return 2;
        }

        using var timeout = new CancellationTokenSource(Limit);
        // Identification keeps the other end from acting as the administrator.
        using var pipe = new NamedPipeClientStream(
            ".", PipeName(id), PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var issuer = new ClientIssuer(PylorosPaths.Default, InstallDirectory, new PylorosCtl(CtlPath), new PathTrust());
        try
        {
            pipe.Connect(TimeSpan.FromSeconds(10));
            issuer.RunAsync(name, pipe, timeout.Token).GetAwaiter().GetResult();
            return 0;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            return 1;
        }
    }

    /// <summary>The tray's side. Returns the folder with the client files, or null if the user declined.</summary>
    internal static async Task<string?> AddAsync(string name, string parent)
    {
        new PathTrust().RequireProtected(InstallDirectory);

        var id = Guid.NewGuid();
        await using NamedPipeServerStream pipe = CreatePipe(id);
        var startInfo = new ProcessStartInfo(Environment.ProcessPath!, [Argument, name, id.ToString("N")])
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        Process helper;
        try
        {
            helper = await Task.Run(() => Process.Start(startInfo))
                ?? throw new AddClientException("The administrator step could not be started.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == UacCancelled)
        {
            return null;
        }

        using (helper)
        using (var timeout = new CancellationTokenSource(Limit))
        {
            try
            {
                Task connected = pipe.WaitForConnectionAsync(timeout.Token);
                Task exited = helper.WaitForExitAsync(timeout.Token);
                if (await Task.WhenAny(connected, exited) == exited && !pipe.IsConnected)
                    throw new AddClientException("The administrator step stopped before it could add the client.");
                await connected;
                return await new ClientReceiver(PylorosPaths.Default, new PylorosCtl(CtlPath))
                    .ReceiveAsync(pipe, name, parent, timeout.Token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                throw new AddClientException($"The client was not added ({ex.GetType().Name}).", ex);
            }
        }
    }

    private static string PipeName(Guid id) => $"PylorosTray-AddClient-{id:N}";

    private static NamedPipeServerStream CreatePipe(Guid id)
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            identity.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        // The consent prompt may be answered with another administrator's account.
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(
            PipeName(id), PipeDirection.InOut, maxNumberOfServerInstances: 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, inBufferSize: 0, outBufferSize: 0, security);
    }
}
