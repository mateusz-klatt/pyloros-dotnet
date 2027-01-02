# How the native library is loaded

`PylorosNativeLibrary.Load(path, sha256)` is the only public way to load `libpyloros`.
It checks the file before any of its code runs. This page is for people who review these
checks or choose where to install the library. The code is in
`PylorosNativeLibrary.cs`, `Native.Module.cs`, `WindowsNativeLibrary.cs` and
`UnixNativeLibrary.cs`.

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

After a success, a second `Load` with the same path and digest does nothing. It does not
read the file again, so an update at this path counts only after a restart. The same file by
another path works too: on Windows always, on Linux and macOS through a link, but not as a
hard link or with other upper and lower case letters. Any other file or digest fails, and
the library that is already loaded stays usable.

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
under `C:\Program Files`. `%TEMP%` can have entries for other accounts, so do not unpack
the library there. A program that unpacks it by itself should give the directory its own
permission list and not inherit one.

To replace the library, stop the program and copy the new file over the old one. Do not
move it: a file that is moved on the same drive keeps the permissions of its old
directory, and `Load` can refuse it.

`Load` also fails if the process has already loaded a library from this path in another
way.

## On Linux and macOS

Before the load:

- **Path.** First `.` and `..` are removed from the path as you gave it, so `link/../file`
  is the file next to the link. Then all links are followed. Only the real file is checked
  and loaded.
- **Owner and permissions.** The file and every directory above it, up to `/`, belong to
  `root` or to the account of the program, and neither a group nor others may write to
  them. A directory like `/tmp` is refused, although others cannot delete your files there.
- **Access lists on macOS** (`chmod +a`). An entry that allows anything but reading is
  refused, no matter for whom: `chmod -N <path>` removes the list. Entries that deny
  something pass, because macOS puts one on every home directory. On Linux the mode is
  enough: its group part shows the most that an access list (`setfacl`) allows to others.

If one of these fails, or something cannot be read, `Load` throws an
`UnauthorizedAccessException` that names the path and the reason. A missing file is a
`FileNotFoundException`. Nothing was loaded in both cases, so the program can try again.

After the load, the path must still lead to the same file with the same mode,
owner, device, inode, size and modification time. If an update replaces or
overwrites it in place in that moment, no later call can use Pyloros in this
process.

On Linux the check uses `statx`, which glibc has since version 2.28. With an older one, `Load`
throws an `EntryPointNotFoundException`. The released libraries need glibc 2.38 anyway.

Version 1.5.1 and older did not check owners, permissions, access lists, or size
and modification time after loading. A program that worked with them may have
to move its library.

### Where to put the library

| The program runs | Directory on Linux | Directory on macOS |
| --- | --- | --- |
| for one user | one with mode 700 below `~/.local/share` | one with mode 700 below `~/Library/Application Support` |
| as a service or for all users | one of `root` with mode 755, for example `/opt/example` | one of `root` with mode 755 below `/Library/Application Support` |

- **Not `/Applications` on macOS.** The group `admin` can write there, so every program of
  an administrator could exchange the library without a password. A program in
  `/Applications` needs its library in one of the places above.
- **Directories of Homebrew**, and `/usr/local` on some Linux systems, can be open to a
  group. `ls -lde <directory>` shows the permissions on macOS. On Linux, `namei -l <path>`
  shows them for the library and every directory above it.
- **On many Linux systems** the group of an account may write to every directory that the
  account creates (`umask 002`). `mkdir -m 700 <directory>` creates one that passes, if the
  directories above it pass as well.
- **Copy the library into the new place.** If you only correct the permissions of the old
  file, a program that has it open can still change it.

### What remains

- The checks protect the library only. Somebody who can change the program itself does not
  need the library.
- macOS can ignore the owners on a volume (`noowners`, usual for external disks). All files
  on it then seem to belong to the current account. Keep the library on another volume.
- If the program was started with `DYLD_LIBRARY_PATH`, macOS first looks in those
  directories for a library with the same file name, and loads it without any check. macOS
  ignores the variable for some protected programs. Start yours without it.
- On a network volume the server can have rules of its own, which no check can see.
- If other code in the process has loaded a library from this very path before, the system
  returns that one, even if the file was replaced since then.
