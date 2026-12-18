using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Pyloros.Tray.Core;

// Usage: Pyloros.Tray.exe <client name> <output folder> <yes|no>
// Plays the tray's part, and answers the helper's question as the administrator would.
if (args is not [var name, var parent, "yes" or "no"])
    return 2;

const int AnswerYes = 6;
const int AnswerNo = 7;
string directory = AppContext.BaseDirectory;
var id = Guid.NewGuid();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
await using var pipe = new NamedPipeServerStream(
    AddClientChannel.PipeName(id), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
using Process helper = Process.Start(
    Path.Combine(directory, "Pyloros.Tray.AddClient.exe"), [name, id.ToString("N")]);
try
{
    await pipe.WaitForConnectionAsync(timeout.Token);
    Task<string> receive = new ClientReceiver(
        PylorosPaths.Default, new PylorosCtl(Path.Combine(directory, "pylorosctl.exe")))
        .ReceiveAsync(pipe, name, parent, timeout.Token);

    nint window;
    while ((window = Native.FindWindow("#32770", "Pyloros - Add client")) == 0 && !receive.IsCompleted)
        await Task.Delay(100, timeout.Token);
    if (window != 0)
        Native.PostMessage(window, Native.Command, args[2] == "yes" ? AnswerYes : AnswerNo, 0);

    Console.WriteLine($"Added: {await receive}");
    await helper.WaitForExitAsync(timeout.Token);
    return helper.ExitCode;
}
catch (AddClientException ex)
{
    Console.WriteLine($"Not added: {ex.Message}");
    return 10;
}
finally
{
    if (!helper.HasExited && !helper.WaitForExit(TimeSpan.FromSeconds(5)))
        helper.Kill();
}

internal static partial class Native
{
    internal const uint Command = 0x111;

    [LibraryImport("user32.dll", EntryPoint = "FindWindowW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial nint FindWindow(string className, string windowName);

    [LibraryImport("user32.dll", EntryPoint = "PostMessageW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool PostMessage(nint window, uint message, nint wParam, nint lParam);
}
