/* Windows only. DllMain runs while Windows is still loading the library. There this copy of
 * the fixture tries to change its own file and to rename the two directories above it. */
#include <windows.h>
#include <stdint.h>
#include <wchar.h>

/* Windows error codes, 0 if the change worked: write, rename, rename the directory,
 * rename the directory above it, delete. */
__declspec(dllexport) int32_t pyloros_test_errors_during_load[5];

static int32_t try_write(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return (int32_t)GetLastError();
    }
    CloseHandle(file);
    return 0;
}

static int32_t try_rename(const WCHAR *path)
{
    WCHAR moved[MAX_PATH];
    if (wcscpy_s(moved, MAX_PATH, path) != 0 || wcscat_s(moved, MAX_PATH, L"-moved") != 0) {
        return -1;
    }
    if (!MoveFileExW(path, moved, 0)) {
        return (int32_t)GetLastError();
    }
    return MoveFileExW(moved, path, 0) ? 0 : -1;
}

static BOOL remove_last_part(WCHAR *path)
{
    WCHAR *separator = wcsrchr(path, L'\\');
    if (separator == NULL) {
        return FALSE;
    }
    *separator = L'\0';
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason != DLL_PROCESS_ATTACH) {
        return TRUE;
    }

    WCHAR library[MAX_PATH];
    WCHAR directory[MAX_PATH];
    DWORD length = GetModuleFileNameW(module, library, MAX_PATH);
    if (length == 0 || length >= MAX_PATH || wcscpy_s(directory, MAX_PATH, library) != 0) {
        return FALSE;
    }
    pyloros_test_errors_during_load[0] = try_write(library);
    pyloros_test_errors_during_load[1] = try_rename(library);
    if (!remove_last_part(directory)) {
        return FALSE;
    }
    pyloros_test_errors_during_load[2] = try_rename(directory);
    if (!remove_last_part(directory)) {
        return FALSE;
    }
    pyloros_test_errors_during_load[3] = try_rename(directory);
    pyloros_test_errors_during_load[4] = DeleteFileW(library) ? 0 : (int32_t)GetLastError();
    return TRUE;
}
