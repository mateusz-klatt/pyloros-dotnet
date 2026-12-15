# Before the first release with native libraries

* Production loader contract on every RID: SHA-256 of the library, trusted owner and
  directory chain on POSIX, and the Windows rules below. Today
  `Native.Register(path)` loads any path given, after only the ABI check.
* Install the real NuGet package in a clean consumer on each RID and run JIT and
  Native AOT. Run against the real libpyloros, not only the fixture.

# Managed client before the public API

* Send polls and display acknowledgements through `AttemptHandle` only. Keep the
  raw native calls inside that implementation so every client uses the ACK policy.
* Validate each successful snapshot before exposing it. `Verified` must identify
  an in-range account key and a single known profile that matches the key and the
  request's allowed profiles. Reject unknown flag bits and nonzero reserved fields
  as `ContractError`.
* Require the no-key sentinel, zero profile, and zero flags for other states.
  Treat an unknown state as `ContractError` and enforce a managed hard deadline
  measured with a monotonic clock, as in the Java client.
* Check the reported prompt lengths against the inline buffers before reading.
  Keep the account, keys, and their referenced buffers pinned through `AttemptStart`.

# Windows loader (pyloros.dll)

Threat: another local account, or a sandbox with write access to the directory,
replaces or plants a DLL between the check and the load, or next to our DLL.

1. Paths. The application passes an explicit full path.
   - Refuse UNC paths and the `\\?\`, `\\.\` and `\??\` prefixes, as core #121 does.
   - Resolve the real path first: follow junctions and symlinks with
     `FileSystemInfo.ResolveLinkTarget(returnFinalTarget: true)` for every component.
     Check and load exactly that path. A junction to a trusted directory passes; one to
     an untrusted directory is refused.
   - Apply the UNC and prefix refusal again after resolution: a symlink can point to a
     network share.
   - Never extract to `%TEMP%` by default: it can carry non-inherited Modify ACEs for
     foreign SIDs (seen on a fleet host). If extraction is ever added, create the
     directory with a protected DACL (TokenUser, SYSTEM, Administrators; OI+CI), not
     inherited from its parent, and check it with the rules below.
2. One handle, held across the load.
   - Open with `new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)`.
     While it is open, nobody can write, rename or delete the file. NTFS also refuses to
     rename a directory above an open file. The image loader opens with share
     READ|DELETE, so it coexists with this handle.
   - Compute the SHA-256 from this stream.
   - A successful open without write sharing also proves there is no live writable
     mapping (checked on Windows 11; read-only and copy-on-write views do not block it).
   - Load the library (step 7) while the stream is open. Keep the stream open for the
     life of the module. Once it is closed, the mapped DLL can be renamed (the image
     loader shares DELETE), which unbinds the path from the checked file.
3. Trusted accounts, by SID only, never by name: the current user, SYSTEM
   (S-1-5-18), Administrators (S-1-5-32-544) and TrustedInstaller
   (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464). TrustedInstaller owns
   `C:\` and `C:\Program Files`. With TrustedInstaller trusted, `Program Files` passes
   these rules (checked on Windows 11); without it, it would be refused.
4. Rules on the raw descriptor.
   - Read the descriptor from the open handle as a `RawSecurityDescriptor`, so that
     unknown ACE types and a NULL DACL are visible.
   - A NULL DACL, an unknown ACE type or any read error means refusal. There is no
     fallback to a weaker check.
   - Map GENERIC_* rights to file rights first. INHERIT_ONLY entries do not apply to
     the object itself.
5. File and directories.
   - File: the owner must be a trusted account. No other SID may hold WriteData,
     AppendData, Delete, ChangePermissions or TakeOwnership: core #120
     `forbidden_other_public_mask`. Others may read, since the DLL is not secret.
   - Directory and parent chain, up to the volume root: the owner must be a trusted
     account, because an owner can change the ACL without a WRITE_DAC entry.
   - On the library directory, foreign SIDs must not hold CreateFiles (ADD_FILE) or
     DeleteSubdirectoriesAndFiles (DELETE_CHILD): either would let them plant a
     dependency next to our DLL.
   - On every directory in the chain, they must not hold Delete, DELETE_CHILD,
     ChangePermissions or TakeOwnership.
6. Identity after load.
   - Get the module's path with `GetModuleFileNameW` on the HMODULE from the load.
   - Compare volume serial + FileId (`GetFileInformationByHandleEx(FileIdInfo)`) of our
     open handle with those of the loaded module's file.
   - A full-path load gives our own module even when a lookalike `pyloros.dll` is
     already in the process (verified on Windows). Every `LibraryImport` call must still
     resolve to our module, not to the one found by name. Do this with
     `NativeLibrary.SetDllImportResolver`, which returns our HMODULE, as `Native.Register`
     does today.
   - Retry rule, as in Java:
     - a failure before the load (digest, ACL, path) can be retried with correct files;
     - an inconsistency found after the load (identity, ABI) refuses permanently for
       the process. Free nothing that was not ours, cache the failure, and do not
       retry with another path.
   - No part of the API is usable after a failed initialisation.
7. Load flags and dependencies.
   - Load through `LoadLibraryExW(real path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)`
     (P/Invoke), never a bare name. LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR is not needed when
     `pyloros.dll` imports only system DLLs. That is a package requirement: the release
     packaging check verifies the import table of the shipped `pyloros.dll` and stops
     the release on failure. So far only `pylorosctl.exe` from rc.1 was checked, and
     core #119 CI runs `SYSTEM_DLLS_ONLY` conditionally, so it proves nothing for the
     final package.
   - `pyloros.dll` imports only system DLLs (OpenSSL and the CRT linked statically, as
     in pylorosctl). The packaging check verifies the import table.
8. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file, the directory and a
     parent;
   - a GENERIC_ALL-only ACE, an INHERIT_ONLY ACE, a NULL DACL and a foreign owner;
   - an install under `Program Files` (TrustedInstaller) that must pass, created by an
     elevated installer: CREATOR OWNER then maps to Administrators, as in a real install;
   - a junction to a trusted directory (passes) and to an untrusted one (refused);
   - UNC and `\\?\` paths, given directly and reached through a symlink, refused;
   - a live `MemoryMappedFile` with ReadWrite access that makes the `FileShare.Read`
     open fail;
   - a failure before load followed by a successful retry, and an inconsistency after
     load that refuses permanently;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded first: every call must still land in ours.

   The same rules hold for JIT and Native AOT.
