using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Pyloros.Tray.Core;

namespace Pyloros.Tray;

/// <summary>Starts the elevated Pyloros.Tray.AddClient.exe and receives the client files from it.</summary>
internal static class AddClientHelper
{
    private const int UacCancelled = 1223;

    /// <summary>Returns the folder with the client files, or null if the user declined the prompt.</summary>
    internal static async Task<string?> AddAsync(string name, string parent)
    {
        string installDirectory = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        if (!PylorosPaths.IsInstallDirectory(installDirectory))
            throw new AddClientException("Install the tray with its installer to add clients.");

        var id = Guid.NewGuid();
        await using NamedPipeServerStream pipe = CreatePipe(id);
        var startInfo = new ProcessStartInfo(
            Path.Combine(installDirectory, "Pyloros.Tray.AddClient.exe"), [name, id.ToString("N")])
        {
            UseShellExecute = true,
            Verb = "runas",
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
        using (var timeout = new CancellationTokenSource(AddClientChannel.TimeLimit))
        {
            try
            {
                Task connected = pipe.WaitForConnectionAsync(timeout.Token);
                Task exited = helper.WaitForExitAsync(timeout.Token);
                if (await Task.WhenAny(connected, exited) == exited && !pipe.IsConnected)
                    throw new AddClientException("The administrator step stopped before it could add the client.");
                await connected;
                var ctl = new PylorosCtl(Path.Combine(installDirectory, "pylorosctl.exe"));
                return await new ClientReceiver(PylorosPaths.Default, ctl)
                    .ReceiveAsync(pipe, name, parent, timeout.Token);
            }
            catch (OperationCanceledException ex)
            {
                throw new AddClientException("The administrator did not answer in time. The client was not added.", ex);
            }
            catch (IOException ex)
            {
                throw new AddClientException("The administrator step stopped. The client was not added.", ex);
            }
        }
    }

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
            AddClientChannel.PipeName(id), PipeDirection.InOut, maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
            inBufferSize: 0, outBufferSize: 0, security);
    }
}
