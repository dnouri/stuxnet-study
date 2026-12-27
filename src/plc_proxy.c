/*
 * plc_proxy.c -- a logical model of the malicious s7otbxdx.dll.
 *
 * The real DLL is a 109-export replacement that forwards 93 calls to the
 * original (renamed s7otbxsx.dll) and intercepts 16.  This file models the
 * operator-visible effects of the important read/write/enumeration hooks:
 *
 *   - reading DP_RECV yields the saved original in FC1869;
 *   - reading one of Stuxnet's own blocks returns an error;
 *   - reading OB1 or OB35 yields a version cleaned on the fly;
 *   - writing OB1/OB35 re-infects the request before it reaches the PLC;
 *   - the first write to DP_RECV is redirected to FC1869, later ones fail;
 *   - enumeration omits Stuxnet's blocks.
 *
 * It is not an ABI-compatible DLL and does not implement the real Step 7
 * signatures.  The block names and observed rules are from the dossier
 * (pp. 37-49) and Symantec's 2010 "Exploring Stuxnet's PLC Infection
 * Process" note.
 */
#include "stuxnet.h"

#include <string.h>

#define AB_FC(value)                                                         \
    { .kind = STUX_BLK_FC, .number = (value##u), .name = "FC" #value,       \
      .present = true, .stuxnet = true, .hidden = true }
#define AB_DB(value)                                                         \
    { .kind = STUX_BLK_DB, .number = (value##u), .name = "DB" #value,       \
      .present = true, .stuxnet = true, .hidden = true }

static const stux_plc_block ab_additions[] = {
    AB_FC(1865), AB_FC(1866), AB_FC(1867), AB_FC(1868),
    { .kind = STUX_BLK_FC, .number = 1869u, .name = "FC1869",
      .present = true, .stuxnet = true, .hidden = true,
      .clean_dp_recv_alias = true },
    AB_FC(1870), AB_FC(1871), AB_FC(1872), AB_FC(1873), AB_FC(1874),
    AB_FC(1876), AB_FC(1877), AB_FC(1878), AB_FC(1879), AB_FC(1880),
    AB_DB(888), AB_DB(889), AB_DB(890), AB_DB(891)
};

#undef AB_FC
#undef AB_DB

static void copy_name(char dst[24], const char *src)
{
    size_t i = 0;

    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (i + 1u < 24u && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static stux_plc_block *add_block(stux_plc *plc, stux_block_kind kind,
                                 unsigned number, const char *name)
{
    stux_plc_block *block;

    if (plc == NULL || plc->count >= STUX_PLC_MAX_BLOCKS) {
        return NULL;
    }
    block = &plc->blocks[plc->count++];
    memset(block, 0, sizeof(*block));
    block->kind = kind;
    block->number = number;
    block->present = true;
    copy_name(block->name, name);
    return block;
}

static stux_plc_block *find_block(stux_plc *plc, const char *name)
{
    if (plc == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < plc->count; ++i) {
        if (plc->blocks[i].present &&
            strcmp(plc->blocks[i].name, name) == 0) {
            return &plc->blocks[i];
        }
    }
    return NULL;
}

static const stux_plc_block *find_block_const(const stux_plc *plc,
                                               const char *name)
{
    if (plc == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < plc->count; ++i) {
        if (plc->blocks[i].present &&
            strcmp(plc->blocks[i].name, name) == 0) {
            return &plc->blocks[i];
        }
    }
    return NULL;
}

void stux_plc_init(stux_plc *plc)
{
    stux_plc_block *dp_recv;

    if (plc == NULL) {
        return;
    }
    memset(plc, 0, sizeof(*plc));
    (void)add_block(plc, STUX_BLK_OB, 1u, "OB1");
    (void)add_block(plc, STUX_BLK_OB, 35u, "OB35");
    dp_recv = add_block(plc, STUX_BLK_FC, 0u, "DP_RECV");
    if (dp_recv != NULL) {
        dp_recv->is_dp_recv = true;
    }
}

bool stux_plc_infect_ab(stux_plc *plc, stux_profile profile)
{
    stux_plc_block *dp_recv;
    stux_plc_block *ob1;
    stux_plc_block *ob35;

    if (plc == NULL || plc->count > STUX_PLC_MAX_BLOCKS ||
        (profile != STUX_PROFILE_A && profile != STUX_PROFILE_B)) {
        return false;
    }
    if (plc->rootkit_active) {
        return true;
    }
    dp_recv = find_block(plc, "DP_RECV");
    ob1 = find_block(plc, "OB1");
    ob35 = find_block(plc, "OB35");
    if (dp_recv == NULL || ob1 == NULL || ob35 == NULL) {
        return false;
    }

    if (sizeof(ab_additions) / sizeof(ab_additions[0]) >
        STUX_PLC_MAX_BLOCKS - plc->count) {
        return false;
    }

    memcpy(plc->blocks + plc->count, ab_additions, sizeof(ab_additions));
    plc->count += sizeof(ab_additions) / sizeof(ab_additions[0]);
    dp_recv->stuxnet = true;
    dp_recv->hidden = false;
    ob1->infected_ob = true;
    ob35->infected_ob = true;
    plc->rootkit_active = true;
    return true;
}

stux_read_result stux_s7blk_read(const stux_plc *plc, const char *name,
                                 const stux_plc_block **backing_block)
{
    const stux_plc_block *block;

    if (backing_block != NULL) {
        *backing_block = NULL;
    }
    block = find_block_const(plc, name);
    if (block == NULL) {
        return STUX_READ_NOT_FOUND;
    }

    if (plc->rootkit_active && block->is_dp_recv) {
        for (size_t i = 0; i < plc->count; ++i) {
            if (plc->blocks[i].present &&
                plc->blocks[i].clean_dp_recv_alias) {
                if (backing_block != NULL) {
                    *backing_block = &plc->blocks[i];
                }
                return STUX_READ_OK_ORIGINAL_DP_RECV;
            }
        }
    }
    if (block->stuxnet && block->hidden) {
        return STUX_READ_ERROR_HIDDEN;
    }
    if (backing_block != NULL) {
        *backing_block = block;
    }
    if (plc->rootkit_active && block->infected_ob) {
        return STUX_READ_OK_CLEANED_ON_THE_FLY;
    }
    return STUX_READ_OK;
}

stux_write_result stux_s7blk_write(stux_plc *plc, const char *name)
{
    stux_plc_block *block;

    block = find_block(plc, name);
    if (block == NULL) {
        return STUX_WRITE_NOT_FOUND;
    }
    if (!plc->rootkit_active) {
        return STUX_WRITE_OK;
    }

    if (block->stuxnet && block->hidden) {
        return STUX_WRITE_HIDDEN_INTERCEPTED;
    }
    if (block->kind == STUX_BLK_OB && block->infected_ob) {
        /* The hook prepends the current Stuxnet stub to the new block. */
        block->infected_ob = true;
        return STUX_WRITE_OK_REINFECTED_OB;
    }
    if (block->is_dp_recv) {
        if (!plc->dp_recv_write_seen) {
            plc->dp_recv_write_seen = true;
            return STUX_WRITE_OK_REDIRECTED_TO_FC1869;
        }
        return STUX_WRITE_ERROR_DP_RECV_ALREADY_WRITTEN;
    }
    return STUX_WRITE_OK;
}

size_t stux_s7blk_enumerate(const stux_plc *plc, const char *names[],
                            size_t capacity)
{
    size_t written = 0;

    if (plc == NULL || names == NULL) {
        return 0;
    }
    for (size_t i = 0; i < plc->count && written < capacity; ++i) {
        const stux_plc_block *block = &plc->blocks[i];
        if (!block->present || block->hidden) {
            continue;
        }
        names[written++] = block->name;
    }
    return written;
}
