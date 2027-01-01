/* Linux and macOS only. The constructor runs while the system is still loading the library. This copy
 * of the fixture then moves the file "<library>.update" into its own place, if there is one. An
 * installer that updates the library at the wrong moment does the same. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

static const char own_address = 0;

__attribute__((constructor)) static void replace_own_file(void)
{
    Dl_info library;
    char update[4096];
    if (dladdr(&own_address, &library) == 0) {
        return;
    }
    int length = snprintf(update, sizeof update, "%s.update", library.dli_fname);
    if (length > 0 && (size_t)length < sizeof update) {
        (void)rename(update, library.dli_fname);
    }
}
