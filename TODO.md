# Before the first release with native libraries

* Production loader contract on every RID: SHA-256 of the library, trusted owner and
  directory chain on POSIX, and the Windows rules below. Today
  `Native.Register(path)` loads any path given, after only the ABI check.
* Install the real NuGet package in a clean consumer on each RID and run JIT and
  Native AOT. Run against the real libpyloros, not only the fixture.

# Windows loader (pyloros.dll)

Threat: another local account, or a sandbox with write access to the directory,
replaces or plants a DLL between the check and `NativeLibrary.Load`, or next to our DLL.

1. Paths. The application passes an explicit full path. Never extract to `%TEMP%` by
   default: it can carry non-inherited Modify ACEs for foreign SIDs (seen on a fleet
   host). If extraction is ever added, create the directory with a protected DACL
   (TokenUser, SYSTEM, Administrators; OI+CI), not inherited from its parent, and check
   it with the rules below like any other directory.
2. One handle, held across the load.
   - Open with `new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)`.
     While it is open, nobody can write, rename or delete the file. NTFS also refuses to
     rename a directory above an open file. The image loader opens with share
     READ|DELETE, so it coexists with this handle.
   - Compute the SHA-256 from this stream.
   - Load the library (step 7) while the stream is open. Close it only after the
     identity check in step 6.
3. File ACL. Read it on the same handle with
   `FileSystemAclExtensions.GetAccessControl(FileStream)`. The owner must be the current
   user, SYSTEM or Administrators. No other SID may hold WriteData, AppendData, Delete,
   ChangePermissions or TakeOwnership. Others may read, since the DLL is not secret.
   Keep the same masks as core #116.
4. Directory ACL. The same rules apply to the library directory. In addition, no
   foreign SID may hold CreateFiles (ADD_FILE) or DeleteSubdirectoriesAndFiles
   (DELETE_CHILD), because that would let it plant a dependency next to our DLL. Check
   the parent chain up to the volume root for DELETE_CHILD and
   ChangePermissions/TakeOwnership held by foreign SIDs.
5. Fail closed. An unreadable ACL or an unknown ACE type means refusal. There is no
   fallback to a weaker check.
6. Identity after load.
   - Get the module's path with `GetModuleFileNameW` on the HMODULE returned by
     the load.
   - Compare volume serial + FileId (`GetFileInformationByHandleEx(FileIdInfo)`) of our
     open handle with those of the loaded module's file.
   - If a different `pyloros.dll` was already in the process, the load returns that
     one, and this check catches it.
   - A mismatch, or any Win32 error, means refusal for the process: free nothing that
     was not ours, cache the failure, and do not retry with another path.
7. Load flags and dependencies. Load through `LoadLibraryExW(full path,
   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` (P/Invoke), not a
   bare name. `pyloros.dll` imports only system DLLs (OpenSSL and the CRT linked
   statically, as in pylorosctl). The packaging check verifies the import table.
8. Tests on a Windows runner, not on assumptions:
   - a foreign-SID ACE with each forbidden right, on the file and on the directory;
   - a write and a rename attempted while the handle is open, both of which must fail;
   - an unreadable ACL;
   - a lookalike `pyloros.dll` loaded before ours, which the identity check must catch.
   The same rules hold for JIT and Native AOT.
