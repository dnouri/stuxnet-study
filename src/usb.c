/*
 * usb.c -- the removable-drive copy of Stuxnet (dossier pp. 28-30).
 *
 * The original wrote these files and relied on a .LNK parsing bug to start
 * ~WTR4141.tmp when a user browsed the drive.  This module only models the
 * manifest and the reported "is this drive suitable?" tests.
 */
#include "stuxnet.h"

const stux_usb_file_desc stux_usb_files[] = {
    { "~WTR4132.tmp",
      "~500 KiB",
      "Main Stuxnet DLL packed into the loader template (from resource 210)" },
    { "~WTR4141.tmp",
      "25,720 bytes",
      "Loader; hides the files and extracts/calls ~WTR4132.tmp" },
    { "Copy of Shortcut to.lnk",
      "4,171 bytes",
      "LNK exploit for one or more Windows versions" },
    { "Copy of Copy of Shortcut to.lnk",
      "4,171 bytes",
      "Second LNK variant" },
    { "Copy of Copy of Copy of Shortcut to.lnk",
      "4,171 bytes",
      "Third LNK variant" },
    { "Copy of Copy of Copy of Copy of Shortcut to.lnk",
      "4,171 bytes",
      "Fourth LNK variant" }
};

const size_t stux_usb_file_count =
    sizeof(stux_usb_files) / sizeof(stux_usb_files[0]);

bool stux_usb_should_infect(uint64_t now, uint64_t infection_start,
                            const stux_config *cfg, const stux_volume *volume)
{
    uint64_t age;

    if (cfg == NULL || volume == NULL) {
        return false;
    }
    if (cfg->usb_uninfect != 0u) {
        return false; /* this invocation is the removal pass */
    }
    if (volume->recently_infected) {
        return false; /* "the drive was not just infected" */
    }
    if (cfg->usb_setup_deadline != 0u && now >= cfg->usb_setup_deadline) {
        return false; /* before 24 June 2012 */
    }
    if (infection_start != 0u) {
        if (now < infection_start) {
            return false;
        }
        age = now - infection_start;
        if (age >= (uint64_t)STUX_USB_MAX_INFECTION_AGE_DAYS *
                       STUX_FILETIME_TICKS_PER_DAY) {
            return false; /* infection must be less than 21 days old */
        }
    }
    if (volume->free_bytes < (uint64_t)cfg->usb_min_free_bytes) {
        return false; /* at least 5 MiB free by default */
    }
    if (volume->file_count < cfg->usb_min_files) {
        return false; /* at least three files by default */
    }

    /*
     * Config flags +0x6c and +0x70, and the +0x78 timestamp, refine the
     * timestamp test in the original.  Their exact combinations are not
     * spelled out in the dossier, so the model leaves that refinement to
     * the caller and implements the conditions printed in the prose.
     */
    return true;
}
