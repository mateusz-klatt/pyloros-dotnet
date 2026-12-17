# Pyloros .NET preview

This preview exercises the .NET 10 interop code with a C fixture and xUnit. The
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
python3 scripts/check_coverage.py "$results_dir"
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

The workflow retains TRX, OpenCover, and Cobertura files for the four
target RIDs for three days. A separate `sonar` check rebuilds and tests the same
commit on Linux x64 for `master` pushes and same-repository pull requests in
`mateusz-klatt/pyloros-dotnet`. It submits OpenCover data, waits for the quality
gate, and checks for unresolved findings and hotspots awaiting review. The
interop jobs also run on fork pull requests. The `sonar` check fails before
checkout on forks or if its analysis token is missing. A maintainer can review
the contributed revision and submit it from a repository branch to run Sonar.
Configure the SonarCloud project for CI-based analysis before enabling the
workflow.

The Linux x64 job also checks that coverage of the managed fixture consumer
does not fall below the initial measured baseline of 93/95 lines and 8/10
branches. The matrix job and the Sonar job each use their own results directory
and enforce the same baseline on the reports they produce.

The `RealLibrary` test checks loading and ABI compatibility against a production
build of libpyloros. Set `PYLOROS_REAL_NATIVE_LIBRARY` to the absolute path of
that binary and select the test with `--filter 'Category=RealLibrary'`. The test
skips when the variable is unset.

Before publishing the SDK, verify library digests and trusted installation
directories as part of the production loader contract. Install the actual NuGet
package in a clean consumer on each target RID and run both JIT and Native AOT.
Raise the coverage floor as the binding replaces this fixture consumer.
