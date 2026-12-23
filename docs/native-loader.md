# How the native library is loaded

`PylorosNativeLibrary.Load(path, sha256)` is the only public way to load `libpyloros`.
It checks the file before any of its code runs. This page is for people who review these
checks or choose where to install the library. The code is in
`PylorosNativeLibrary.cs`, `Native.Module.cs` and `WindowsNativeLibrary.cs`.

**The danger:** another account on the same computer, or a sandbox that can write to the
directory, replaces the library or puts another one next to it. The checks do not help
against an administrator, or against a program that already runs under your account.

## On every system

1. The path is absolute, the digest has 32 bytes, and `Pyloros.Managed.dll` is loaded in
   the default load context.
2. The SHA-256 of the file is the expected one.
3. The library has the export `pyloros_abi_version`, and its version fits.
4. All calls go to exactly this library, even if the process has another one with the
   same name.

After a wrong path or digest, the program can call `Load` again. If something is wrong
after the library was loaded, for example its version, no later call can use Pyloros in
this process.

After a success, a second `Load` with the same path and digest does nothing. One with
another file or another digest fails, and on Linux and macOS also one that names the same
file by another path. The library that is already loaded stays usable.

## On Windows

Before the load:

- **Path.** It starts with a drive letter. Network paths and prefixes such as `\\?\` are
  refused. Links and junctions are followed one by one, and each target has to pass the
  same rules. The drive must be a local disk, not a network drive or a folder from
  `subst`.
- **No changes in between.** The file and all directories above it stay open during the
  load. In that time nobody can write to the file, or rename or delete any of them. The
  file stays open until the process ends.
- **Permissions.** The owner of the file and of every directory above it must be a
  trusted account. Other accounts may read, but not do the following:

  | On | Other accounts may not |
  | --- | --- |
  | the file | write, append, delete, change the permissions or the owner |
  | its directory | create files, delete files in it, delete it, change the permissions or the owner |
  | every directory above | delete anything in it, delete it, change the permissions or the owner |

  Trusted accounts are the current user, `SYSTEM`, `Administrators` and
  `TrustedInstaller`, which owns `C:\` and `C:\Program Files`. A missing permission list,
  an entry of an unknown kind and any error while reading also mean no.

The load itself looks for other libraries in `System32` only. The release of `pyloros.dll`
stops if it needs any library that is not part of Windows. Afterwards the loaded module
must be the file that was checked, compared by its file ID.

A directory under `%LOCALAPPDATA%` passes with its normal permissions, and so does one
under `C:\Program Files` (checked by hand on Windows 11). `%TEMP%` can have entries for
other accounts, so do not unpack the library there. A program that unpacks it by itself
should give the directory its own permission list and not inherit one.

`Load` also fails if the process has already loaded a library from this path in another
way.

## On Linux and macOS

**Owners and permissions are not checked.** The library is opened for the digest and then
loaded by its path, so somebody who can write there could exchange it in between. Install
it in a directory where only `root` or the account of your program can write, and check
the directories above it as well.

What is not checked or tested yet is in
[issue 48](https://github.com/mateusz-klatt/pyloros-dotnet/issues/48).
