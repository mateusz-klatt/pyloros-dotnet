# Pyloros for .NET

Ask a person for a tap on an NFC reader from your .NET program, and get a checked
answer. Your program shows a comparison code. The person makes sure that the reader
shows the same code, and taps a PIV or EMV token. The library then checks the
signature of the token with the public key that you keep for the account.

The package is a binding for `libpyloros`, the C library of
[Pyloros](https://github.com/mateusz-klatt/pyloros). It needs .NET 10 and works with
Native AOT.

## What you need

- **The native library.** It is not in this package. Download the archive for your
  system from the [Pyloros release](https://github.com/mateusz-klatt/pyloros/releases)
  with the same version as this package, or from a newer one whose release notes name this
  package. Check it with the signed `checksums.txt` of the release.
- **A reader.** `pylorosctl serve-proxy` runs on the computer with the NFC reader. Your
  host needs a `remote.conf` and a client certificate. The
  [Pyloros README](https://github.com/mateusz-klatt/pyloros#readme) shows both.
- **The public key of each account** as PEM. `pylorosctl piv export-key` reads it from a
  PIV token.

| System | Archive | Library in it |
| --- | --- | --- |
| Linux with glibc 2.38 or newer, x64 or ARM64 | `libpyloros_<version>_linux_amd64` or `_arm64` | `libpyloros.so` |
| macOS 15 or newer, x64 or ARM64 | `libpyloros_<version>_darwin_amd64` or `_arm64` | `libpyloros.dylib` |
| Windows, x64 | `libpyloros_<version>_windows_amd64` | `pyloros.dll` |

The automatic tests run on all five systems. They use the real library on Linux x64, and a
small stand-in for it on the others.

## Quick start

```sh
dotnet add package Pyloros
```

```csharp
using Pyloros;

// The SHA-256 of the library file, not of the archive.
byte[] digest = Convert.FromHexString("<64 hexadecimal digits>");
PylorosNativeLibrary.Load("/opt/example/libpyloros.so", digest);

using var client = PylorosClient.FromConfig("/etc/example/remote.conf");
byte[] publicKey = File.ReadAllBytes("/etc/example/alice.pem");
var request = new AuthenticationRequest("alice", [new AccountKey(Profile.PivP256, publicKey)]);

AuthenticationResult result = await client.AuthenticateAsync(request, (prompt, cancellationToken) =>
{
    Console.WriteLine($"Tap your token only if the reader shows {prompt.ComparisonCode}.");
    return ValueTask.CompletedTask;
});

Console.WriteLine(result.IsVerified ? "Verified" : $"Not verified: {result.Status}");
```

- **Keep the digest in your program** or in its signed configuration. Take it once from
  the library in the archive that you checked. A program that calculates it from the
  installed file at every start checks nothing.
- **Put the library where nobody else can change it.** `Load` refuses a file or directory
  that another account owns or can write to, such as `/tmp`, and `/Applications` on macOS.
- **Show the code before the callback returns.** A signature that arrives earlier does
  not count, and the status is `EarlyResponse`.
- **Every status except `Verified` means no.** `Rejected`, `Timeout` and `Busy` are
  normal answers from the reader. `Unreachable` and `TlsError` point to the network or
  the certificates.
- **A wrong call or configuration throws**, for example `PylorosException`. If it comes
  from `FromConfig`, `pylorosctl doctor --remote-config /etc/example/remote.conf` names
  the reason.
- **EMV tokens need more:** a password check, a lockout that counts failed taps, and
  `Profile.MastercardCda` or `Profile.VisaFdda` in `allowedProfiles`. The reasons are in
  [SECURITY.md](https://github.com/mateusz-klatt/pyloros/blob/master/SECURITY.md).

The [demo](https://github.com/mateusz-klatt/pyloros-dotnet/tree/master/examples/RemoteAuthDemo)
is a complete console program. With `--demo` it needs no reader.

## More

- [How the native library is loaded](https://github.com/mateusz-klatt/pyloros-dotnet/blob/master/docs/native-loader.md):
  the checks, and where to put the library
- [Pyloros.Tray](https://github.com/mateusz-klatt/pyloros-dotnet/tree/master/tools/Pyloros.Tray):
  approve requests on a Windows computer with a reader
- [Tests and coverage](https://github.com/mateusz-klatt/pyloros-dotnet/blob/master/docs/development.md)
- [Releases](https://github.com/mateusz-klatt/pyloros-dotnet/blob/master/docs/releasing.md)

The license is Apache-2.0.
