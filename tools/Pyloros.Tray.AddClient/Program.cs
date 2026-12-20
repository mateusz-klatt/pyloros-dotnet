using System.IO.Pipes;
using System.Security.Principal;
using Pyloros.Tray.AddClient;
using Pyloros.Tray.Core;

// Started by the tray through the administrator prompt with a client name and a random pipe ID.
// All paths are fixed.
const int Failed = 1;
const int Refused = 2;

string installDirectory = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
if (!Environment.IsPrivilegedProcess
    || !PylorosPaths.IsInstallDirectory(installDirectory)
    || args is not [var name, var pipeId]
    || !ProxyConfigText.IsValidClientName(name)
    || !Guid.TryParseExact(pipeId, "N", out Guid id))
{
    return Refused;
}

var issuer = new ClientIssuer(
    PylorosPaths.Default, installDirectory,
    new PylorosCtl(Path.Combine(installDirectory, "pylorosctl.exe")), new PathTrust(), Windows.Confirm);

using var timeout = new CancellationTokenSource(AddClientChannel.TimeLimit);
// Identification keeps the other end from acting as the administrator.
await using var pipe = new NamedPipeClientStream(
    ".", AddClientChannel.PipeName(id), PipeDirection.InOut, PipeOptions.Asynchronous,
    TokenImpersonationLevel.Identification);
try
{
    await pipe.ConnectAsync(TimeSpan.FromSeconds(10), timeout.Token);
    if (!Windows.IsServedBy(pipe.SafePipeHandle, Path.Combine(installDirectory, "Pyloros.Tray.exe")))
        return Refused;
    await issuer.RunAsync(name, pipe, timeout.Token);
    return 0;
}
catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
{
    return Failed;
}
