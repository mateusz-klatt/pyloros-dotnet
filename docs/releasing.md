# One release for the package and the tray

The NuGet package and the Windows tray normally have the same version and share one GitHub
release, `v<version>`. Each workflow adds its files to the same draft, and the
first one creates it. To release a version:

1. Run **Release Windows tray** on `master` and note the commit of the run.
2. Run **Release NuGet** with that commit as `ref`.
3. Publish the draft when it has all five files: the installer, its `.sha256`, the
   `.nupkg`, the `.snupkg` and `checksums-nuget.txt`.

Both workflows must use the same commit. The other order works only while `master`
is still at the commit of the NuGet release, because the tray workflow always
builds the head of `master`. Do not publish the draft between the two runs: the
second workflow refuses a published version.

An edit of the draft can remove its tag name. Before you publish it, check that the
tag is `v<version>` and that the target is the released commit.

## A release of the tray only

A version can change nothing in the package, for example if only `pylorosctl.exe` gets a
newer OpenSSL. Then release the tray alone:

1. Look at everything that has changed in the tray since its last release. The workflow
   always builds the head of `master`.
2. Choose the published package that this release is for, such as 1.5.1 for version 1.5.2.
   Test exactly that package from NuGet.org with the real library of the new Pyloros
   release. Without this test, do not say that they work together.
3. Run **Release Windows tray**. All of its checks are the same as in a common release.
4. Publish the draft when it has two files, the installer and its `.sha256`.
5. The README inside the published package cannot be changed and still leads to the older
   Pyloros release. When the new release is published and checked, edit the release notes of
   the older one on GitHub: the first line sends people to the new files.

Write in the release notes:

- which version of the package works with this release,
- that .NET programs bring their own library, so their authors have to replace it, together
  with the SHA-256 that the program expects. To go back, they restore both.
- that they copy the new library over the old one on Windows and do not move it, see
  [the rules for Windows](native-loader.md#on-windows).

The package can never have this version. **Release NuGet** refuses a number that has a tag
or a published release, so the next package gets a higher one.

# Releasing `Pyloros` to NuGet.org

NuGet packaging is opt-in (`-p:IsPackable=true` on `src/Pyloros/Pyloros.csproj`)
and releases are driven manually via `.github/workflows/release.yml`
(`workflow_dispatch`). Default `dotnet test` / `dotnet build` workflows do not
pack or push packages.

## One-time owner setup

1. **Reserve the `Pyloros` package ID prefix on NuGet.org**
   - Sign in to [NuGet.org](https://www.nuget.org) and reserve the `Pyloros`
     package ID prefix for your account/organization.
   - Add a [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing)
     policy for the package owner `mateusz-klatt`. No API key is stored anywhere:
     - Repository owner `mateusz-klatt`, repository `pyloros-dotnet`
     - Workflow file `release.yml`, environment `nuget-org`
     - Scope **Push new packages and package versions** only, package pattern `Pyloros`
     - After the first release, change the scope to **Push only new package versions**.

2. **Configure the protected GitHub Environment `nuget-org`**
   - In GitHub repository settings -> **Environments**, create `nuget-org`.
   - Require manual reviewer approval (repository owner) and restrict deployment
     refs to protected release branches/tags (`master` / `v*`).
   - No API key secret is needed. The job exchanges its GitHub identity for a
     NuGet.org key that is valid for one hour.
   - `Pyloros.Managed.dll` is always signed with Authenticode before the push.
     That uses the Certum secrets of the `release` environment; see
     [Releasing the Windows tray](#releasing-the-windows-tray).
   - Optional (only if using `sign_package=true` for NuGet author signing):
     - `NUGET_SIGN_CERT_PFX_B64` — base64-encoded PKCS#12 (`.pfx`) code-signing certificate
     - `NUGET_SIGN_CERT_PASSWORD` — password protecting the `.pfx` certificate

## Release checklist

1. **Run a dry-run package verification first**
   - Dispatch **Release NuGet** (`.github/workflows/release.yml`) with
     `ref=<target SHA or tag>`, `package_version=<SemVer>`, and `dry_run=true`
     (default).
   - Confirm full xUnit tests pass, `Pyloros.<version>.nupkg` and
     `Pyloros.<version>.snupkg` pass `scripts/verify_nuget_package.py`
     (`Apache-2.0`, `README.md`, `LICENSE`, `NOTICE`, zero leaked demo/tray/test
     binaries), and inspect the uploaded dry-run artifact + `checksums.txt`.

2. **Dispatch live NuGet.org push**
   - Confirm `.NET CI` (5-RID interop + Native AOT + combined coverage + Sonar
     `0/0`) is green on the exact release commit. The workflow enforces this
     automatically via `scripts/check_release_ci.py` when `dry_run=false`.
   - Dispatch **Release NuGet** with `ref=<exact release commit SHA or tag>`,
     `package_version=<SemVer>`, `dry_run=false`, and `sign_package=true|false`.
     The commit must be on `master`.
   - Approve the `release` environment to sign `Pyloros.Managed.dll`. Do not
     approve it while a Pyloros, pyloros-java or tray release is signing: they use
     the same Certum account.
   - Approve the `nuget-org` GitHub Environment gate.
   - The workflow verifies SHA-256 digests and package contents again before
     pushing `Pyloros.<version>.nupkg` (and automatically uploading the matching
     `.snupkg` symbol package) and records GitHub build provenance attestations.
   - The last step downloads the package from NuGet.org and compares its contents
     with the package we built. NuGet.org adds its own signature, so only
     `.signature.p7s` may differ. The step waits up to one hour for the new
     version. If it runs out of time, use **Re-run failed jobs** within one day,
     while the signed assembly is still stored, and approve `nuget-org` again. The
     push skips the existing version and the check runs again. Do not use
     **Re-run all jobs**: it signs a new build, which the check then refuses.
   - The step does not check signatures. With `sign_package=true`, also run
     `dotnet nuget verify --all` on the downloaded package.
   - If the step reports a different build, that version number was already used.
     Do not announce the release. Find out where the published package came from.

3. **Publish the GitHub release**
   - The last job adds the `.nupkg`, the `.snupkg` and `checksums-nuget.txt` to the
     draft release `v<version>`. Publish the draft when it also has the tray
     installer. GitHub creates the tag on the released commit at that moment.
   - Check that the tag does not exist before you publish the draft, because GitHub
     would use an existing one. Then check that it points to the released commit.
   - Before signing, the workflow refuses a version that has a tag or a published
     release, and a draft that is for another commit or already has packages.
   - If only the last job fails, use **Re-run failed jobs**. It sends nothing to
     NuGet.org and uploads only the missing files. If it reports a different file,
     delete that file from the draft first.

# Releasing the Windows tray

`.github/workflows/tray-release.yml` (`workflow_dispatch`, `master` only) builds
the signed tray installer.

## One-time owner setup

Add the Certum credentials as secrets of the protected `release` environment:
`CERTUM_EMAIL` and `CERTUM_OTP`, the same names as in the `pyloros` repository.
Without them, the workflow stops before it signs anything.

## Release steps

1. Publish the Pyloros release that provides `pylorosctl.exe`. The workflow
   cannot use a draft. It needs Pyloros 1.6.0 or newer: the tray starts
   `serve-proxy` with `--jsonl-events 4` and inherited anonymous pipe handles
   (`--hello-in-handle` and `--hello-out-handle`), which older releases do not
   support.
2. Run **Release Windows tray** with the tray `version` and the `core_version`.
   The workflow verifies that `.NET CI` passed on the exact `master` commit
   (`scripts/check_release_ci.py`) and checks the provenance and signature of
   `pylorosctl.exe`.
   Do not run it at the same time as a Pyloros, pyloros-java or NuGet release:
   all of them log in to the same Certum account.
3. Approve the `release` environment twice: for the tray files with the
   uninstaller, and then for the finished installer.
4. The workflow installs the package on a clean runner, checks the signature of
   every installed program file, and uninstalls it.
5. The last job adds the installer and its `.sha256` to the draft release
   `v<version>`. Publish the draft only after the NuGet release has added its
   files; see [One release for the package and the tray](#one-release-for-the-package-and-the-tray).
   The exception is [a release of the tray only](#a-release-of-the-tray-only).
