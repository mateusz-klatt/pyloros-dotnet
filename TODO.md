# Before the first release with native libraries

* Production loader contract on every RID: SHA-256 of the library, trusted owner and
  directory chain on POSIX, and the Windows rules below. Today
  `Native.Register(path)` loads any path given, after only the ABI check.
* Install the real NuGet package in a clean consumer on each RID and run JIT and
  Native AOT. Run against the real libpyloros, not only the fixture.

# Windows loader (pyloros.dll)

Threat: another local account, or a sandbox with write access to the directory,
replaces or plants a DLL between the check and the load, or next to our DLL.

1. Paths. The application passes an explicit full path.
   - Refuse UNC paths and the `\\?\`, `\\.\` and `\??\` prefixes, as core #121 does.
   - Resolve the real path first: follow junctions and symlinks with
     `FileSystemInfo.ResolveLinkTarget(returnFinalTarget: true)` for every component.
     Check and load exactly that path.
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
   - Load the library (step 7) while the stream is open. Keep the stream open for the
     life of the module. Once it is closed, the mapped DLL can be renamed (the image
     loader shares DELETE), which unbinds the path from the checked file.
3. Trusted accounts, by SID only, never by name: the current user, SYSTEM
   (S-1-5-18), Administrators (S-1-5-32-544) and TrustedInstaller
   (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464). TrustedInstaller owns
   `C:\` and `C:\Program Files`. **To check on Windows:** an install under
   `Program Files` passes.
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
   - A mismatch, or any Win32 error, means refusal for the process: free nothing that
     was not ours, cache the failure, and do not retry with another path.
7. Load flags and dependencies.
   - Load through `LoadLibraryExW(real path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)`
     (P/Invoke), never a bare name. LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR is not needed,
     because `pyloros.dll` imports only system DLLs (verified on Windows).
   - `pyloros.dll` imports only system DLLs (OpenSSL and the CRT linked statically, as
     in pylorosctl). The packaging check verifies the import table.
8. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file, the directory and a
     parent;
   - a GENERIC_ALL-only ACE, an INHERIT_ONLY ACE, a NULL DACL and a foreign owner;
   - an install under `Program Files` (TrustedInstaller) that must pass;
   - a junction in the path, and UNC and `\\?\` paths, which must be refused;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded first: every call must still land in ours.

   The same rules hold for JIT and Native AOT.
