using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed partial class ConstrainedProcessLauncherTests
{
    private const uint FileTypePipe = 3;
    private const uint HandleFlagInherit = 0x00000001;
    private const string Vector1Digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";

    [Fact]
    public async Task LauncherRestrictsInheritedHandlesAndTransfersHelloFrames()
    {
        // Create an explicitly INHERITABLE event handle in the parent process.
        // PROC_THREAD_ATTRIBUTE_HANDLE_LIST must keep this handle OUT of the child process (L1).
        nint leakedEvent = CreateEventW(0, manualReset: true, initialState: false, null);
        Assert.NotEqual(0, leakedEvent);
        try
        {
            Assert.True(SetHandleInformation(leakedEvent, HandleFlagInherit, HandleFlagInherit));

            string testExe = Path.Combine(AppContext.BaseDirectory, "Pyloros.Tray.Tests.exe");
            Assert.True(File.Exists(testExe));

            var launcher = new ConstrainedProcessLauncher();
            using LaunchedProxyProcess launched = launcher.Start(new ProxyLaunchOptions(
                ExecutablePath: testExe,
                ConfigPath: "unused.conf",
                ExtraArguments: ["--hello-pipe-probe", ((ulong)leakedEvent).ToString(CultureInfo.InvariantCulture)],
                EnableHelloChannel: true));

            Assert.NotNull(launched.HelloChannel);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            byte[] digest = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
            await launched.HelloChannel!.WriteFrameAsync(new HelloApproveFrame(77, digest), cts.Token);

            HelloFrame? reply = await launched.HelloChannel.ReadFrameAsync(cts.Token);
            var cancel = Assert.IsType<HelloCancelFrame>(reply);
            Assert.Equal(77ul, cancel.RequestId);
            Assert.Equal(HelloCancelReason.ClientDisconnected, cancel.Reason);

            // L3: closing the Tray side of the anonymous pipe causes immediate EOF and clean exit in child.
            launched.HelloChannel.Dispose();
            await launched.Process.WaitForExitAsync(cts.Token);
            Assert.Equal(0, launched.TryGetExitCode());
        }
        finally
        {
            CloseHandle(leakedEvent);
        }
    }

    [Fact]
    public async Task SupervisorRunsFullHelloAuthRoundTripOverConstrainedAnonymousPipes()
    {
        string testExe = Path.Combine(AppContext.BaseDirectory, "Pyloros.Tray.Tests.exe");
        Assert.True(File.Exists(testExe));

        byte[] credId = [0xAA, 0xBB, 0xCC, 0xDD];
        byte[] authData = new byte[37];
        authData[32] = 0x05;
        byte[] sig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        var provider = new FixedHelloProvider(credId, authData, sig);

        var readyTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requestedTcs = new TaskCompletionSource<ActiveApproval>(TaskCreationOptions.RunContinuationsAsynchronously);
        var approvedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var sm = new TrayStateMachine();
        using var supervisor = new ProxySupervisor(sm, new ConstrainedProcessLauncher(), provider);
        supervisor.OnSessionUnlocked();
        supervisor.StateChanged += t =>
        {
            if (t.Status == ProxyStatus.Running && t.ListenAddress == "127.0.0.1:8443")
                readyTcs.TrySetResult(true);
            if (t.ActiveApproval is { RequestId: 501, Method: ApprovalMethod.Hello } req)
                requestedTcs.TrySetResult(req);
            if (t.ActiveApproval is null && readyTcs.Task.IsCompleted && requestedTcs.Task.IsCompleted)
            {
                if (supervisor.GetRecentActivity().Any(e => e.Summary.StartsWith("Approved for ", StringComparison.Ordinal)))
                    approvedTcs.TrySetResult(true);
            }
        };

        supervisor.Start(new ProxyLaunchOptions(
            ExecutablePath: testExe,
            ConfigPath: "unused.conf",
            ExtraArguments: ["--hello-e2e-proxy"],
            EnableHelloChannel: true));

        ActiveApproval active = await requestedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(5, active.Protocol);
        Assert.Equal(ApprovalMethod.Hello, active.Method);
        Assert.Equal(ApprovalPurpose.Authenticate, active.Purpose);
        Assert.Equal(Vector1Digest, active.OperationDigest);

        // Step 1: Displayed acknowledged on JSONL — Windows Hello must NOT be called yet (U2).
        supervisor.AcknowledgeDisplayed(active, Vector1Digest);
        Assert.Equal(0, provider.Calls);

        // Step 2: User clicks Approve -> 0x01 sent over anonymous pipe -> 0x02 -> Windows Hello -> 0x03 -> JSONL approved!
        Assert.True(supervisor.ApproveHello(active, Vector1Digest));
        await approvedTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(1, provider.Calls);

        await supervisor.StopAsync();
    }

    internal static int RunProbe(string[] args)
    {
        if (args is ["--hello-pipe-probe", var leakedText, "--hello-in-handle", var inText, "--hello-out-handle", var outText])
            return RunPipeProbe(leakedText, inText, outText);
        if (args is ["--hello-e2e-proxy", "--hello-in-handle", var inText2, "--hello-out-handle", var outText2])
            return RunE2eProxy(inText2, outText2);
        return 2;
    }

    private static int RunPipeProbe(string leakedText, string inText, string outText)
    {
        nint leaked = (nint)ulong.Parse(leakedText, CultureInfo.InvariantCulture);
        nint inHandle = (nint)ulong.Parse(inText, CultureInfo.InvariantCulture);
        nint outHandle = (nint)ulong.Parse(outText, CultureInfo.InvariantCulture);

        // L1: the extra inheritable handle MUST NOT be valid in the child process.
        if (GetHandleInformation(leaked, out _))
            return 11;

        if (GetFileType(inHandle) != FileTypePipe || GetFileType(outHandle) != FileTypePipe)
            return 12;

        // Clear inherit flag immediately, as pylorosctl does on startup.
        _ = SetHandleInformation(inHandle, HandleFlagInherit, 0);
        _ = SetHandleInformation(outHandle, HandleFlagInherit, 0);

        using var input = new FileStream(new SafeFileHandle(inHandle, ownsHandle: true), FileAccess.Read, 4096, isAsync: false);
        using var output = new FileStream(new SafeFileHandle(outHandle, ownsHandle: true), FileAccess.Write, 4096, isAsync: false);
        using var channel = new HelloPipeChannel(input, output, leaveOpen: true);

        HelloFrame? first = channel.ReadFrameAsync(CancellationToken.None).GetAwaiter().GetResult();
        if (first is not HelloApproveFrame { RequestId: 77 } approve || approve.DisplayedOperationDigest.Length != 32)
            return 13;

        channel.WriteFrameAsync(new HelloCancelFrame(77, HelloCancelReason.ClientDisconnected), CancellationToken.None)
            .GetAwaiter().GetResult();

        // L3: wait until parent closes pipe -> clean EOF (null).
        HelloFrame? eof = channel.ReadFrameAsync(CancellationToken.None).GetAwaiter().GetResult();
        return eof is null ? 0 : 14;
    }

    private static int RunE2eProxy(string inText, string outText)
    {
        nint inHandle = (nint)ulong.Parse(inText, CultureInfo.InvariantCulture);
        nint outHandle = (nint)ulong.Parse(outText, CultureInfo.InvariantCulture);

        using var input = new FileStream(new SafeFileHandle(inHandle, ownsHandle: true), FileAccess.Read, 4096, isAsync: false);
        using var output = new FileStream(new SafeFileHandle(outHandle, ownsHandle: true), FileAccess.Write, 4096, isAsync: false);
        using var channel = new HelloPipeChannel(input, output, leaveOpen: true);

        Console.Out.WriteLine("""{"type":"ready","listen":"127.0.0.1:8443"}""");
        Console.Out.WriteLine($$"""{"type":"requested","id":501,"client":"holzera","code":"ABCD-EFGH","remaining_ms":30000,"protocol":5,"method":"hello","purpose":"auth","op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},"op_digest":"{{Vector1Digest}}"}""");
        Console.Out.Flush();

        string? displayedLine = Console.In.ReadLine();
        if (displayedLine != $$"""{"type":"displayed","id":501,"op_digest":"{{Vector1Digest}}"}""")
            return 21;

        HelloFrame? approve = channel.ReadFrameAsync(CancellationToken.None).GetAwaiter().GetResult();
        if (approve is not HelloApproveFrame { RequestId: 501 } app
            || !Convert.ToHexStringLower(app.DisplayedOperationDigest).Equals(Vector1Digest, StringComparison.Ordinal))
        {
            return 22;
        }

        byte[] challenge = SHA256.HashData("test-challenge"u8);
        byte[] credId = [0xAA, 0xBB, 0xCC, 0xDD];
        channel.WriteFrameAsync(
            new HelloGetAssertionFrame(501, 20_000, challenge, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            CancellationToken.None).GetAwaiter().GetResult();

        HelloFrame? res = channel.ReadFrameAsync(CancellationToken.None).GetAwaiter().GetResult();
        if (res is not HelloAssertionResultFrame { RequestId: 501, Status: HelloStatus.Ok } ok
            || ok.CredentialId is null || !ok.CredentialId.AsSpan().SequenceEqual(credId))
        {
            return 23;
        }

        Console.Out.WriteLine("""{"type":"approved","id":501,"client":"holzera"}""");
        Console.Out.Flush();

        string? shutdownLine = Console.In.ReadLine();
        return shutdownLine == """{"type":"shutdown"}""" ? 0 : 24;
    }

    private sealed class FixedHelloProvider(byte[] credId, byte[] authData, byte[] sig) : IWindowsHelloProvider
    {
        public bool IsAvailable => true;
        public int Calls { get; private set; }

        public Task<HelloMakeCredentialOutcome> MakeCredentialAsync(
            HelloMakeCredentialRequest request, nint ownerWindowHandle, CancellationToken cancellationToken) =>
            Task.FromResult(new HelloMakeCredentialOutcome(HelloStatus.Error));

        public Task<HelloGetAssertionOutcome> GetAssertionAsync(
            HelloGetAssertionRequest request, nint ownerWindowHandle, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HelloGetAssertionOutcome(HelloStatus.Ok, credId, [], authData, sig));
        }

        public bool TryDeleteCredential(ReadOnlySpan<byte> credentialId) => true;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateEventW(nint lpEventAttributes, [MarshalAs(UnmanagedType.Bool)] bool manualReset, [MarshalAs(UnmanagedType.Bool)] bool initialState, string? name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetHandleInformation(nint hObject, uint dwMask, uint dwFlags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetHandleInformation(nint hObject, out uint flags);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetFileType(nint hFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);
}
