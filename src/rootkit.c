/*
 * rootkit.c -- the two directory-query filters used by MrxNet.sys and by the
 * user-mode loader ~WTR4141.tmp.
 *
 * Dossier p. 24:
 *   - a file with a .LNK extension and size 4,171 bytes;
 *   - a file named ~WTR[four decimal digits].TMP, between the source's 4Kb
 *     and 8Mb, whose digits sum to a multiple of 10. The model interprets
 *     those units as 4 KiB and 8 MiB.
 *
 * Both hiding mechanisms use the same rules; only their placement differs
 * (kernel IRP filter versus user-mode API hooks).
 */
#include "stuxnet.h"

#include <string.h>

static char ascii_lower(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

static bool ends_with_ci(const char *text, size_t text_len,
                         const char *suffix, size_t suffix_len)
{
    if (text_len < suffix_len) {
        return false;
    }
    for (size_t i = 0; i < suffix_len; ++i) {
        if (ascii_lower(text[text_len - suffix_len + i]) !=
            ascii_lower(suffix[i])) {
            return false;
        }
    }
    return true;
}

static bool starts_with_ci(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (ascii_lower(*text) != ascii_lower(*prefix)) {
            return false;
        }
        ++text;
        ++prefix;
    }
    return true;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *backslash = strrchr(path, '\\');
    const char *last = path;

    if (slash != NULL && slash + 1 > last) {
        last = slash + 1;
    }
    if (backslash != NULL && backslash + 1 > last) {
        last = backslash + 1;
    }
    return last;
}

bool stux_rootkit_hides_file(const char *name, uint64_t size)
{
    const char *base;
    size_t len;

    if (name == NULL) {
        return false;
    }
    base = base_name(name);
    len = strlen(base);

    /* Rule 1: any .LNK file with the exact 4,171-byte payload size. */
    if (ends_with_ci(base, len, ".lnk", 4u)) {
        return size == STUX_LNK_HIDDEN_SIZE;
    }

    /* Rule 2: ~WTRdddd.TMP with sum(digits) % 10 == 0. */
    if (len == 12u &&
        starts_with_ci(base, "~wtr") &&
        ends_with_ci(base, len, ".tmp", 4u)) {
        unsigned sum = 0;
        for (size_t i = 4u; i < 8u; ++i) {
            if (base[i] < '0' || base[i] > '9') {
                return false;
            }
            sum += (unsigned)(base[i] - '0');
        }
        if ((sum % 10u) != 0u) {
            return false;
        }
        return size >= STUX_TMP_HIDDEN_MIN_SIZE &&
               size <= STUX_TMP_HIDDEN_MAX_SIZE;
    }

    return false;
}
