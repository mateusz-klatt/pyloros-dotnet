# Pyloros .NET

Use version 1.3.1 with libpyloros 1.3.0. CI tests the binding with a C fixture on
Linux and macOS (x64 and ARM64) and Windows x64, and with the real library on
Linux x64. The NuGet package has no native library: download it from the
[Pyloros release](https://github.com/mateusz-klatt/pyloros/releases).

The test suite exercises the .NET 10 interop code with a C fixture and xUnit. The
fixture implements the frozen `pyloros.h` from `90c0c4c`. Its SHA-256 is
`3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e`.

On Linux or macOS, with .NET 10 and CMake installed:

```sh
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native --config Release
export PYLOROS_TEST_NATIVE_DIR="$PWD/build/native"
mkdir -p TestResults
results_dir=$(mktemp -d "$PWD/TestResults/run.XXXXXX")
dotnet test tests/Pyloros.Interop.Tests/Pyloros.Interop.Tests.csproj \
  -c Release --filter 'Category=Mock' --logger trx --results-directory "$results_dir" \
  --settings tests/Pyloros.Interop.Tests/coverage.runsettings \
  --collect "XPlat Code Coverage"
```

On Windows, configure the fixture with `cmake -S native -B build/native -A x64`,
build it with `cmake --build build/native --config Release`, and set
`PYLOROS_TEST_NATIVE_DIR` to the absolute path of `build/native/Release`.

The Windows x64 CI job also publishes and runs a Native AOT executable against
the fixture. To repeat that check in PowerShell with the C++ build tools installed,
run these commands after building the fixture.

```powershell
dotnet publish tests/aot-smoke/Pyloros.AotSmoke.csproj -c Release -r win-x64 -o build/aot-smoke
if ($LASTEXITCODE -ne 0) { throw "Native AOT publish failed" }
./build/aot-smoke/Pyloros.AotSmoke.exe "$env:PYLOROS_TEST_NATIVE_DIR/pyloros.dll"
if ($LASTEXITCODE -ne 0) { throw "Native AOT smoke test failed" }
```

The executable checks the ABI, prompt acknowledgement, early responses and
handle lifetimes. It uses synthetic data and is excluded from NuGet packages.

The `Mock` tests cover struct sizes and offsets, ABI rejection, and the native
call sequence with 64-bit identifiers and `SafeHandle` disposal. A verified
result requires an acknowledgement that this binding saw succeed after the
application displayed the prompt. The binding treats an earlier response as
`EarlyResponse` by default. An explicit opt-in permits that response after a
successful acknowledgement.

The workflow retains TRX, OpenCover, and Cobertura files for the five
target RIDs for three days. A separate `sonar` check rebuilds and tests the same
commit on Linux x64 for `master` pushes and same-repository pull requests in
`mateusz-klatt/pyloros-dotnet`. It submits OpenCover data, waits for the quality
gate, and checks for unresolved findings and hotspots awaiting review. The
interop jobs also run on fork pull requests. The `sonar` check fails before
checkout on forks or if its analysis token is missing. A maintainer can review
the contributed revision and submit it from a repository branch to run Sonar.
Configure the SonarCloud project for CI-based analysis before enabling the
workflow.

OpenCover results from a single platform help diagnose gaps in platform-specific
code. The coverage job combines Linux x64 and Windows x64 reports from
the same workflow run. A point covered on either system counts once. The
reports must describe the same managed module and the same sequence and
branch points. The job checks the combined report against the baseline of
93/95 sequence points and 8/10 branches. Sonar verifies and imports that
same report. To reproduce the check from the repository root on Linux,
download the two interop artifacts for the checked-out revision and run
the following commands with a fresh results directory.

```sh
python3 scripts/merge_coverage.py linux/*/coverage.opencover.xml \
  windows/*/coverage.opencover.xml combined/merged/coverage.opencover.xml
python3 scripts/check_coverage.py combined
```

The `RealLibrary` test checks loading and ABI compatibility against a production
build of libpyloros. Set `PYLOROS_REAL_NATIVE_LIBRARY` to the absolute path of
that binary and select the test with `--filter 'Category=RealLibrary'`. The test
skips when the variable is unset.

Before publishing the SDK, verify library digests and trusted installation
directories as part of the production loader contract. Install the actual NuGet
package in a clean consumer on each target RID and run both JIT and Native AOT.
Raise the coverage floor as the binding replaces this fixture consumer.

## Releasing

Opt-in NuGet packaging (`dotnet pack src/Pyloros/Pyloros.csproj -c Release -p:IsPackable=true`)
is verified on every Linux CI run via `scripts/verify_nuget_package.py`, and
manual NuGet.org releases use `.github/workflows/release.yml`
(`environment: nuget-org`, default `dry_run=true`). See
[docs/releasing.md](docs/releasing.md) for the one-time NuGet.org setup and
release checklist.
