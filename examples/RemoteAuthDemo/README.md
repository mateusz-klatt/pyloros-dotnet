# Pyloros remote authentication demo

The console shows the reader host and comparison code before acknowledging the
prompt. It reports verification, refusal, cancellation, and timeout separately.

## Loopback with the real library

Use .NET 10, Python 3 with TLS 1.3, OpenSSL, and libpyloros from the
[v1.5.2 release](https://github.com/mateusz-klatt/pyloros/releases/tag/v1.5.2).
Put Python and OpenSSL on `PATH`. Check the downloaded archive against the
signed `checksums.txt`, extract the library to a
[directory that nobody else can change](../../docs/native-loader.md#where-to-put-the-library),
and use the SHA-256 of the extracted file.

```sh
dotnet run --project examples/RemoteAuthDemo -c Release -- --demo <libpyloros> <sha256>
```

The helper starts a one-connection reader on `127.0.0.1` and generates a temporary
configuration, TLS credentials, and a synthetic PIV key. The console uses the
public SDK to authenticate and labels the outcome as a simulation. The same
prompt acknowledgement policy applies in both modes. The example removes its
temporary files on exit.

The command works from PowerShell or a POSIX shell. Use `pyloros.dll` on Windows,
`libpyloros.dylib` on macOS, and `libpyloros.so` on Linux.

On Windows, Git for Windows bundles OpenSSL. Run `openssl version` in Git Bash
or add the directory containing `openssl.exe` to the current PowerShell
session's `PATH`. [Git for Windows](https://github.com/git-for-windows/git/security)

Add `--demo-scenario timeout` or `--demo-scenario cancel` after the digest to
exercise timeout or cancellation against a reader that holds the connection
open after sending the prompt. The cancel scenario automatically requests
cancellation after the prompt is displayed.

## Connect to a configured reader

Start a version of the proxy that supports protocol v3 on the reader host.
Use your deployment's existing configuration and supply the public PIV key from
the account registry. The library hash comes from the same trusted manifest.

```sh
pylorosctl serve-proxy --config <proxy.conf>
dotnet run --project examples/RemoteAuthDemo -c Release -- <libpyloros> <sha256> <remote.conf> <public-key.pem>
```

The configured-reader mode requires an acknowledgement and declines proofs that
arrive before it. It uses the timeout from `remote.conf`. Press Ctrl+C to cancel.

| Exit code | Result |
| --- | --- |
| 0 | Verified |
| 1 | Application, transport, TLS, protocol, or native call error |
| 2 | Rejected, proof mismatch, host or profile denied, or early response |
| 3 | Cancellation |
| 4 | Timeout |
| 10 | Native library verification failed |

## Fixture and Native AOT

The CI smoke uses the library built from the SDK's `native/` fixture and its
locally calculated digest.

```sh
dotnet run --project examples/RemoteAuthDemo -c Release -- --fixture <fixture-library> <sha256>
dotnet publish examples/RemoteAuthDemo -c Release -r win-x64 -p:PublishAot=true
```

Run the published executable with the same arguments. For Linux and macOS
publish with the matching runtime identifier.
