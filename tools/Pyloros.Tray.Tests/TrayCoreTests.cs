using System.Text.Json;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class TrayCoreTests
{
    private const string Vector1Digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";
    private const string Vector2Digest = "41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0";

    [Fact]
    public void ProtocolParsesValidEventsAndRejectsMalformedInput()
    {
        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"ready","listen":"0.0.0.0:8443"}""", out ProxyEvent? ready));
        Assert.Equal(ProxyEventKind.Ready, ready!.Kind);
        Assert.Equal("0.0.0.0:8443", ready.ListenAddress);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3}""",
            out ProxyEvent? req));
        Assert.Equal(ProxyEventKind.Requested, req!.Kind);
        Assert.Equal(7UL, req.RequestId);
        Assert.Equal("holzera", req.ClientHost);
        Assert.Equal("ABCD-EFGH", req.ComparisonCode);
        Assert.Equal(15000L, req.RemainingMs);
        Assert.Equal(3, req.Protocol);
        Assert.Null(req.Operation);
        Assert.Null(req.OperationDigest);
        Assert.False(req.OperationCheckFailed);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"requested","id":8,"client":"holzera","code":"7K3M-9QXA","remaining_ms":15000,"protocol":2}""",
            out ProxyEvent? reqV2));
        Assert.Equal(2, reqV2!.Protocol);
        Assert.Null(reqV2.Operation);
        Assert.False(reqV2.OperationCheckFailed);

        Assert.True(TrayProtocol.TryParseEvent(
            $$"""{"type":"requested","id":9,"client":"ws-a","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},"op_digest":"{{Vector1Digest}}"}""",
            out ProxyEvent? reqV4));
        Assert.Equal(4, reqV4!.Protocol);
        Assert.Equal(new PamOperation("sudo", "alice", "alice", "/dev/pts/3"), reqV4.Operation);
        Assert.Equal(Vector1Digest, reqV4.OperationDigest);
        Assert.False(reqV4.OperationCheckFailed);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"approved","id":7,"client":"holzera"}""", out ProxyEvent? approved));
        Assert.Equal(ProxyEventKind.Approved, approved!.Kind);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"failed","id":7,"client":"holzera","reason":"reader_unavailable"}""", out ProxyEvent? failed));
        Assert.Equal("reader_unavailable", failed!.Reason);
        Assert.Null(failed.PcscStatus);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"failed","id":7,"client":"holzera","reason":"card removed during exchange","pcsc":"0x80100016"}""",
            out ProxyEvent? lifted));
        Assert.Equal("card removed during exchange", lifted!.Reason);
        Assert.Equal("0x80100016", lifted.PcscStatus);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"tap_again","id":7,"client":"holzera","remaining_ms":0,"reason":"card removed during exchange","pcsc":"0x80100016"}""",
            out ProxyEvent? again));
        Assert.Equal(
            new ProxyEvent(ProxyEventKind.TapAgain, 7, "holzera", Reason: "card removed during exchange", PcscStatus: "0x80100016"),
            again);

        Assert.True(TrayProtocol.TryParseEvent(
            """{"type":"busy","client":"other-host"}""", out ProxyEvent? busy));
        Assert.Equal(ProxyEventKind.Busy, busy!.Kind);

        // The proxy allows names of up to 64 characters in proxy.conf.
        string longest = new('a', 64);
        foreach (string line in new[]
        {
            """{"type":"requested","id":7,"client":"NAME","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3}""",
            """{"type":"approved","id":7,"client":"NAME"}""",
            """{"type":"failed","id":7,"client":"NAME"}""",
            """{"type":"busy","client":"NAME"}""",
        })
        {
            Assert.True(TrayProtocol.TryParseEvent(
                line.Replace("NAME", longest, StringComparison.Ordinal), out ProxyEvent? named));
            Assert.Equal(longest, named!.ClientHost);
            Assert.False(TrayProtocol.TryParseEvent(
                line.Replace("NAME", longest + "a", StringComparison.Ordinal), out _));
        }

        // Malformed / invalid inputs must be rejected safely.
        string[] invalid =
        [
            "",
            "not json",
            "[]",
            """{"type":"unknown"}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":1}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":5}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":"4"}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3,"op":{"kind":"pam","service":"sshd","account":"root"}}""",
            $$"""{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":2,"op_digest":"{{Vector2Digest}}"}""",
            """{"type":"requested","id":7,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3,"protocol":3}""",
            """{"type":"requested","id":0,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3}""",
            """{"type":"requested","id":1,"client":"holzera","code":"BAD-CODE","remaining_ms":15000,"protocol":3}""",
            """{"type":"requested","id":1,"client":"holzera","code":"IIII-OOOO","remaining_ms":15000,"protocol":3}""",
            """{"type":"requested","id":1,"client":"holzera\nfake","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3}""",
            """{"type":"requested","id":1,"client":"holzera","code":"ABCD-EFGH","remaining_ms":0,"protocol":3}""",
            """{"type":"busy","client":"\ud800"}""",
            """{"type":"tap_again","client":"holzera"}""",
            """{"type":"tap_again","id":1,"client":"holzera","reason":""}""",
            """{"type":"failed","id":1,"client":"holzera","reason":7}""",
            """{"type":"failed","id":1,"client":"holzera","reason":"card reset","pcsc":2148532246}""",
            """{"type":"failed","id":1,"client":"holzera","reason":"card reset","pcsc":"0x80100016\n"}""",
            """{"type":"failed","id":1,"client":"holzera","reason":"card reset","pcsc":"0x8010001600000000"}""",
            new string('a', TrayProtocol.MaxLineLength + 1),
        ];
        foreach (string bad in invalid)
            Assert.False(TrayProtocol.TryParseEvent(bad, out _));

        // Exact wire field order is required by proxy_cli handle_jsonl_command: type, id, then op_digest.
        Assert.Equal("""{"type":"displayed","id":42}""", TrayProtocol.FormatCommand(TrayCommand.Displayed(42)));
        Assert.Equal(
            $$"""{"type":"displayed","id":42,"op_digest":"{{Vector1Digest}}"}""",
            TrayProtocol.FormatCommand(TrayCommand.Displayed(42, Vector1Digest)));
        Assert.Throws<ArgumentOutOfRangeException>(() => TrayProtocol.FormatCommand(TrayCommand.Displayed(0)));
        Assert.Throws<ArgumentException>(() => TrayProtocol.FormatCommand(TrayCommand.Displayed(42, Vector1Digest.ToUpperInvariant())));
        Assert.Throws<ArgumentException>(() => TrayProtocol.FormatCommand(TrayCommand.Displayed(42, "abcd")));
        Assert.Equal("""{"type":"reject","id":42}""", TrayProtocol.FormatCommand(TrayCommand.Reject(42)));
        Assert.Equal("""{"type":"shutdown"}""", TrayProtocol.FormatCommand(TrayCommand.Shutdown()));
        Assert.Throws<ArgumentOutOfRangeException>(() => TrayProtocol.FormatCommand(TrayCommand.Reject(0)));
        Assert.Throws<ArgumentException>(() => TrayProtocol.FormatCommand(new TrayCommand(TrayCommandKind.Reject, 42, Vector1Digest)));
        Assert.Throws<ArgumentException>(() => TrayProtocol.FormatCommand(new TrayCommand(TrayCommandKind.Shutdown, 0, Vector1Digest)));
    }

    [Fact]
    public void StateMachineAutoRejectsOnSessionLockAndNeverLogsCodes()
    {
        DateTimeOffset now = new(2026, 12, 17, 11, 0, 0, TimeSpan.Zero);
        var sm = new TrayStateMachine(() => now);

        Assert.Equal(ProxyStatus.Starting, sm.MarkStarting().Status);
        var ready = sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        Assert.Equal(ProxyStatus.Running, ready.Status);
        Assert.Equal("127.0.0.1:8443", ready.ListenAddress);
        Assert.True(ready.SessionLocked);
        Assert.Equal(TrayCommand.Reject(9), sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 9, ClientHost: "holzera",
            ComparisonCode: "2345-6789", RemainingMs: 15000, Protocol: 3)).OutgoingCommand);
        Assert.False(sm.OnSessionUnlocked().SessionLocked);

        // Active request while unlocked -> displayed, no outgoing reject.
        var req = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 10, ClientHost: "holzera",
            ComparisonCode: "2345-6789", RemainingMs: 15000, Protocol: 3));
        Assert.Null(req.OutgoingCommand);
        Assert.NotNull(req.ActiveApproval);
        Assert.Equal("2345-6789", req.ActiveApproval!.ComparisonCode);

        // Locking session must immediately reject active request and clear code.
        var locked = sm.OnSessionLocked();
        Assert.True(locked.SessionLocked);
        Assert.Null(locked.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(10), locked.OutgoingCommand);

        // Incoming request while locked must immediately auto-reject and never display.
        var blocked = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 11, ClientHost: "holzera",
            ComparisonCode: "9876-5432", RemainingMs: 15000, Protocol: 3));
        Assert.Null(blocked.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(11), blocked.OutgoingCommand);

        // Unlocking resumes normal approval display and user Reject works.
        Assert.False(sm.OnSessionUnlocked().SessionLocked);
        var req2 = sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 12, ClientHost: "holzera",
            ComparisonCode: "ABCD-EFGH", RemainingMs: 12000, Protocol: 3));
        Assert.NotNull(req2.ActiveApproval);
        Assert.Null(sm.RejectRequest(11).OutgoingCommand);
        var userReject = sm.RejectRequest(12);
        Assert.Null(userReject.ActiveApproval);
        Assert.Equal(TrayCommand.Reject(12), userReject.OutgoingCommand);

        // Activity history must never contain comparison codes.
        IReadOnlyList<ActivityEntry> history = sm.GetRecentActivity();
        Assert.NotEmpty(history);
        Assert.DoesNotContain(history, e => e.Summary.Contains("2345-6789", StringComparison.Ordinal));
        Assert.DoesNotContain(history, e => e.Summary.Contains("9876-5432", StringComparison.Ordinal));
        Assert.DoesNotContain(history, e => e.Summary.Contains("ABCD-EFGH", StringComparison.Ordinal));
    }

    [Fact]
    public void AnotherTapKeepsTheRequestAndItsDialog()
    {
        var sm = new TrayStateMachine();
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        var again = new ProxyEvent(
            ProxyEventKind.TapAgain, RequestId: 5, ClientHost: "holzera",
            Reason: "card removed during exchange", PcscStatus: "0x80100016");
        var requested = new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 5, ClientHost: "holzera",
            ComparisonCode: "ABCD-EFGH", RemainingMs: 15000, Protocol: 3);

        // Nothing waits yet, so there is no request to tap for.
        Assert.False(sm.HandleEvent(again).WaitsForAnotherTap);
        ActiveApproval approval = sm.HandleEvent(requested).ActiveApproval!;
        Assert.False(sm.HandleEvent(again with { RequestId = 6 }).WaitsForAnotherTap);

        StateTransition waiting = sm.HandleEvent(again);
        Assert.True(waiting.WaitsForAnotherTap);
        Assert.Same(approval, waiting.ActiveApproval);
        Assert.Null(waiting.OutgoingCommand);
        Assert.Equal(
            "Waiting for another tap for holzera (card removed during exchange, PC/SC 0x80100016).",
            sm.GetRecentActivity()[^1].Summary);

        // The dialog can still reject the request. Then nothing waits any more.
        StateTransition rejected = sm.RejectRequest(5);
        Assert.Equal(TrayCommand.Reject(5), rejected.OutgoingCommand);
        Assert.False(rejected.WaitsForAnotherTap);

        // The next request starts without the hint. A restarted proxy can use the same number again.
        StateTransition next = sm.HandleEvent(requested);
        Assert.NotNull(next.ActiveApproval);
        Assert.False(next.WaitsForAnotherTap);
    }

    // The proxy frees its slot before it writes the final event, so the next request can overtake it.
    [Theory]
    [InlineData(ProxyEventKind.Approved)]
    [InlineData(ProxyEventKind.Rejected)]
    [InlineData(ProxyEventKind.Expired)]
    [InlineData(ProxyEventKind.Failed)]
    public void NextRequestReplacesTheFinishedOne(ProxyEventKind final)
    {
        var sm = new TrayStateMachine();
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        var requested = new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 1, ClientHost: "workstation-1",
            ComparisonCode: "ABCD-EFGH", RemainingMs: 15000, Protocol: 3);
        sm.HandleEvent(requested);
        Assert.Equal(TrayCommand.Displayed(1), sm.AcknowledgeDisplayed(1, null, out _));
        Assert.True(sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.TapAgain, RequestId: 1, ClientHost: "workstation-1")).WaitsForAnotherTap);

        StateTransition next = sm.HandleEvent(requested with { RequestId = 2, ClientHost = "workstation-2" });
        Assert.Null(next.OutgoingCommand);
        Assert.Equal("workstation-2", next.ActiveApproval?.ClientHost);
        Assert.False(next.WaitsForAnotherTap);

        // The late event is recorded, but it does not touch the new request.
        StateTransition late = sm.HandleEvent(new ProxyEvent(final, RequestId: 1, ClientHost: "workstation-1"));
        Assert.Same(next.ActiveApproval, late.ActiveApproval);
        Assert.Equal(
            ["Approval requested by workstation-2.", $"{final} for workstation-1."],
            sm.GetRecentActivity().TakeLast(2).Select(entry => entry.Summary));
        Assert.Null(sm.AcknowledgeDisplayed(1, null, out _));
        Assert.Equal(TrayCommand.Displayed(2), sm.AcknowledgeDisplayed(2, null, out _));

        // A request that is refused at once ends the previous one too.
        StateTransition refused = sm.HandleEvent(requested with { RequestId = 3, OperationCheckFailed = true });
        Assert.Equal(TrayCommand.Reject(3), refused.OutgoingCommand);
        Assert.Null(refused.ActiveApproval);
    }

    [Fact]
    public void CoveredRequestIsRejectedWithoutLockingTheSession()
    {
        var sm = new TrayStateMachine();
        sm.MarkStarting();
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        var requested = new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 5, ClientHost: "holzera",
            ComparisonCode: "ABCD-EFGH", RemainingMs: 15000, Protocol: 3);
        ActiveApproval approval = sm.HandleEvent(requested).ActiveApproval!;

        Assert.Null(sm.RejectHiddenRequest(4).OutgoingCommand);
        Assert.Same(approval, sm.ActiveApproval);

        StateTransition rejected = sm.RejectHiddenRequest(5);
        Assert.Equal(TrayCommand.Reject(5), rejected.OutgoingCommand);
        Assert.Null(rejected.ActiveApproval);
        Assert.Equal("Request from holzera rejected: a Windows security screen covered it.", rejected.UserNotice);
        Assert.Equal(rejected.UserNotice, sm.GetRecentActivity()[^1].Summary);

        // No unlock event follows a UAC prompt, so the next request must work without one.
        Assert.False(rejected.SessionLocked);
        Assert.NotNull(sm.HandleEvent(requested with { RequestId = 6 }).ActiveApproval);
    }

    [Fact]
    public void RecentActivityFormatsNewestFirstWithTimesAndExcludesSecrets()
    {
        Assert.Empty(TrayStateMachine.FormatRecentActivity([]));

        TimeZoneInfo plusTwo = TimeZoneInfo.CreateCustomTimeZone("TestPlus2", TimeSpan.FromHours(2), "Test+2", "Test+2");
        DateTimeOffset now = new(2026, 12, 18, 21, 59, 50, TimeSpan.Zero); // 23:59:50 local on Dec 18
        var sm = new TrayStateMachine(() => now);
        sm.OnSessionUnlocked();
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Ready, ListenAddress: "127.0.0.1:8443"));
        sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 1, ClientHost: "workstation-1",
            ComparisonCode: "2345-6789", RemainingMs: 15000, Protocol: 3));
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Approved, RequestId: 1, ClientHost: "workstation-1"));

        now = new DateTimeOffset(2026, 12, 18, 22, 5, 10, TimeSpan.Zero); // 00:05:10 local on Dec 19
        sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Requested, RequestId: 2, ClientHost: "workstation-2",
            ComparisonCode: "ABCD-EFGH", RemainingMs: 15000, Protocol: 4,
            Operation: new PamOperation("sudo", "alice", "alice", "/dev/pts/3"),
            OperationDigest: Vector1Digest));
        sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Failed, RequestId: 2, ClientHost: "workstation-2", Reason: "card exchange error"));
        sm.HandleEvent(new ProxyEvent(
            ProxyEventKind.Failed, RequestId: 3, ClientHost: "workstation-2",
            Reason: "card removed during exchange", PcscStatus: "0x80100016"));
        sm.HandleEvent(new ProxyEvent(ProxyEventKind.Busy, ClientHost: "workstation-3"));

        IReadOnlyList<string> lines = TrayStateMachine.FormatRecentActivity(
            sm.GetRecentActivity(), plusTwo, referenceTimeUtc: now);

        Assert.Equal("00:05:10  Busy: refused concurrent request from workstation-3.", lines[0]);
        Assert.Equal(
            "00:05:10  Failed for workstation-2 (card removed during exchange, PC/SC 0x80100016).", lines[1]);
        Assert.Equal("00:05:10  Failed for workstation-2 (card exchange error).", lines[2]);
        Assert.Equal("00:05:10  Approval requested by workstation-2.", lines[3]);
        Assert.Equal("2026-12-18 23:59:50  Approved for workstation-1.", lines[4]);
        Assert.DoesNotContain(lines, line => line.Contains("2345-6789", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("ABCD-EFGH", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("sudo", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("alice", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("/dev/pts/3", StringComparison.Ordinal));

        // History stays bounded at MaxHistoryEntries.
        for (ulong i = 3; i <= 30; i++)
        {
            now = now.AddSeconds(1);
            sm.HandleEvent(new ProxyEvent(ProxyEventKind.Expired, RequestId: i, ClientHost: $"host-{i}"));
        }
        IReadOnlyList<string> bounded = TrayStateMachine.FormatRecentActivity(
            sm.GetRecentActivity(), plusTwo, referenceTimeUtc: now);
        Assert.Equal(TrayStateMachine.MaxHistoryEntries, bounded.Count);
        Assert.Contains("Expired for host-30.", bounded[0], StringComparison.Ordinal);
    }

    [Fact]
    public void AutostartValidatesPathsAndTogglesPerUserRunKey()
    {
        var store = new InMemoryRunKeyStore();
        var manager = new AutostartManager(store, disallowedRoots: [@"C:\Users\alice\AppData\Local\Temp"]);

        Assert.False(manager.IsEnabled());
        string written = manager.Enable(
            @"C:\Program Files\Pyloros\Pyloros.Tray.exe",
            @"C:\ProgramData\Pyloros\proxy.conf");
        Assert.Equal(
            "\"C:\\Program Files\\Pyloros\\Pyloros.Tray.exe\" --config \"C:\\ProgramData\\Pyloros\\proxy.conf\"",
            written);
        Assert.True(manager.IsEnabled());
        Assert.False(manager.Toggle(@"C:\Program Files\Pyloros\Pyloros.Tray.exe"));
        Assert.False(manager.IsEnabled());
        Assert.True(manager.Toggle(@"C:\Program Files\Pyloros\Pyloros.Tray.exe"));
        Assert.Equal("\"C:\\Program Files\\Pyloros\\Pyloros.Tray.exe\"", store.ReadValue(AutostartManager.DefaultValueName));

        // Refuse temp directories, UNC, device paths, ADS, traversal, quotes, and non-.exe binaries.
        Assert.Throws<UnauthorizedAccessException>(() =>
            manager.Enable(@"C:\Users\alice\AppData\Local\Temp\Pyloros.Tray.exe"));
        Assert.Throws<UnauthorizedAccessException>(() =>
            manager.Enable(@"C:\Program Files\Pyloros\Pyloros.Tray.exe", @"C:\Users\alice\AppData\Local\Temp\proxy.conf"));
        Assert.Throws<ArgumentException>(() => manager.Enable(@"\\server\share\Pyloros.Tray.exe"));
        Assert.Throws<ArgumentException>(() => manager.Enable(@"\\?\C:\Program Files\Pyloros\Pyloros.Tray.exe"));
        Assert.Throws<ArgumentException>(() => manager.Enable(@"C:\Program Files\Pyloros\Pyloros.Tray.exe:ads"));
        Assert.Throws<ArgumentException>(() => manager.Enable(@"C:\Program Files\..\Pyloros.Tray.exe"));
        Assert.Throws<ArgumentException>(() => manager.Enable(@"C:\Program Files\Pyloros\script.bat"));
    }

    [Fact]
    public async Task SupervisorExchangesJsonlEventsAndCleanlyStopsChildProcess()
    {
        var sm = new TrayStateMachine();
        using var supervisor = new ProxySupervisor(sm);

        var readyTcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var promptV4Tcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var badDigestNoticeTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var promptV3Tcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completedV3Tcs = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);

        supervisor.StateChanged += transition =>
        {
            if (transition.Status == ProxyStatus.Running && transition.ActiveApproval is null && !readyTcs.Task.IsCompleted)
                readyTcs.TrySetResult(transition);
            if (transition.ActiveApproval is { RequestId: 99 })
                promptV4Tcs.TrySetResult(transition);
            if (transition.UserNotice is { } notice)
                badDigestNoticeTcs.TrySetResult(notice);
            if (transition.ActiveApproval is { RequestId: 101 })
                promptV3Tcs.TrySetResult(transition);
            if (promptV3Tcs.Task.IsCompleted && transition.ActiveApproval is null && transition.Status == ProxyStatus.Running)
                completedV3Tcs.TrySetResult(transition);
        };

        // The program of these tests plays the proxy. It gets the arguments that the real one gets.
        supervisor.OnSessionUnlocked();
        supervisor.Start(new ProxyLaunchOptions(
            ExecutablePath: Path.ChangeExtension(
                typeof(TrayCoreTests).Assembly.Location, OperatingSystem.IsWindows() ? ".exe" : null),
            ConfigPath: "fake-proxy.conf"));

        StateTransition ready = await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("127.0.0.1:8443", ready.ListenAddress);

        // 1. Valid protocol 4 request -> acknowledged with exact type,id,op_digest command.
        StateTransition promptV4 = await promptV4Tcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("holzera", promptV4.ActiveApproval!.ClientHost);
        Assert.Equal("ABCD-EFGH", promptV4.ActiveApproval.ComparisonCode);
        Assert.Equal(4, promptV4.ActiveApproval.Protocol);
        Assert.Equal(new PamOperation("sudo", "alice", "alice", "/dev/pts/3"), promptV4.ActiveApproval.Operation);
        Assert.Equal(Vector1Digest, promptV4.ActiveApproval.OperationDigest);

        Assert.True(OperationBinding.TryComputeDigestHex(promptV4.ActiveApproval.Operation, out string? computedDigest));
        supervisor.AcknowledgeDisplayed(promptV4.ActiveApproval, computedDigest);

        // 2. Fake proxy then sends a protocol 4 request with mismatched digest -> auto-rejected without dialog.
        string notice = await badDigestNoticeTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("Request from holzera rejected: the operation could not be checked.", notice);

        // 3. Fake proxy then sends a protocol 3 request -> acknowledged with plain type,id command.
        StateTransition promptV3 = await promptV3Tcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(3, promptV3.ActiveApproval!.Protocol);
        Assert.Null(promptV3.ActiveApproval.Operation);
        Assert.Null(promptV3.ActiveApproval.OperationDigest);
        Assert.False(completedV3Tcs.Task.IsCompleted);

        supervisor.AcknowledgeDisplayed(promptV3.ActiveApproval);
        StateTransition completedV3 = await completedV3Tcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Null(completedV3.ActiveApproval);
        Assert.Contains(supervisor.GetRecentActivity(), entry => entry.Summary.StartsWith("Approved ", StringComparison.Ordinal));

        await supervisor.StopAsync(TimeSpan.FromSeconds(5));
        Assert.False(supervisor.IsRunning);
        Assert.Equal(ProxyStatus.Stopped, sm.Status);
    }

    [Theory]
    [InlineData("--invalid-proxy", "invalid proxy event stream")]
    [InlineData("--unpaired-surrogate-proxy", "invalid proxy event stream")]
    [InlineData("--failing-proxy", "proxy event stream closed")]
    [InlineData("--unknown-option", "pylorosctl.exe does not support this tray; install both from the same release")]
    public async Task SupervisorTellsWhyTheProxyStopped(string mode, string expectedError)
    {
        using var supervisor = new ProxySupervisor(new TrayStateMachine());
        var stopped = new TaskCompletionSource<StateTransition>(TaskCreationOptions.RunContinuationsAsynchronously);
        supervisor.StateChanged += transition =>
        {
            if (transition.Status == ProxyStatus.Error)
                stopped.TrySetResult(transition);
        };
        string dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        supervisor.Start(new ProxyLaunchOptions(
            ExecutablePath: dotnet,
            ConfigPath: "ignored-in-fake-proxy",
            ExtraArguments: [typeof(TrayCoreTests).Assembly.Location, mode]));

        StateTransition error = await stopped.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(expectedError, error.LastError);
        Assert.Null(error.ActiveApproval);
        Assert.False(supervisor.IsRunning);
    }

    private sealed class InMemoryRunKeyStore : IRunKeyStore
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);
        public string? ReadValue(string valueName) => _values.TryGetValue(valueName, out string? v) ? v : null;
        public void WriteValue(string valueName, string value) => _values[valueName] = value;
        public void DeleteValue(string valueName) => _values.Remove(valueName);
    }
}

internal static class FakeProxyEntry
{
    private const string Vector1Digest = "348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7";
    private const string WrongDigest = "0000000000000000000000000000000000000000000000000000000000000000";

    internal static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] is "--hello-pipe-probe" or "--hello-e2e-proxy")
            return ConstrainedProcessLauncherTests.RunProbe(args);
        if (args is ["--invalid-proxy"])
        {
            Console.Out.Write(new string('a', TrayProtocol.MaxLineLength + 2));
            Console.Out.Flush();
            Console.In.ReadLine();
            return 0;
        }
        if (args is ["--unpaired-surrogate-proxy"])
        {
            Console.Out.WriteLine("""{"type":"busy","client":"\ud800"}""");
            Console.Out.Flush();
            Console.In.ReadLine();
            return 0;
        }
        if (args is ["--failing-proxy"])
            return 1;
        if (args is not ["serve-proxy", "--config", "fake-proxy.conf", "--approval-mode", "jsonl", "--jsonl-events", "3"])
            return 2;

        Console.Out.WriteLine("""{"type":"ready","listen":"127.0.0.1:8443"}""");
        Console.Out.WriteLine($$"""{"type":"requested","id":99,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},"op_digest":"{{Vector1Digest}}"}""");
        Console.Out.Flush();

        string? line;
        while ((line = Console.In.ReadLine()) is not null)
        {
            if (line == $$"""{"type":"displayed","id":99,"op_digest":"{{Vector1Digest}}"}""")
            {
                Console.Out.WriteLine("""{"type":"approved","id":99,"client":"holzera"}""");
                Console.Out.WriteLine($$"""{"type":"requested","id":100,"client":"holzera","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sudo","account":"alice"},"op_digest":"{{WrongDigest}}"}""");
                Console.Out.Flush();
                continue;
            }
            if (line == """{"type":"reject","id":100}""")
            {
                Console.Out.WriteLine("""{"type":"rejected","id":100,"client":"holzera"}""");
                Console.Out.WriteLine("""{"type":"requested","id":101,"client":"holzera","code":"2345-6789","remaining_ms":15000,"protocol":3}""");
                Console.Out.Flush();
                continue;
            }
            if (line == """{"type":"displayed","id":101}""")
            {
                Console.Out.WriteLine("""{"type":"approved","id":101,"client":"holzera"}""");
                Console.Out.Flush();
                continue;
            }
            if (line == """{"type":"shutdown"}""")
                return 0;

            using JsonDocument doc = JsonDocument.Parse(line);
            string? type = doc.RootElement.GetProperty("type").GetString();
            if (type == "reject")
            {
                ulong id = doc.RootElement.GetProperty("id").GetUInt64();
                Console.Out.WriteLine($$"""{"type":"rejected","id":{{id}},"client":"holzera"}""");
                Console.Out.Flush();
            }
        }
        return 0;
    }
}
