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

#include <stdio.h>
#include <string.h>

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

static bool add_fc_range(stux_plc *plc, unsigned first, unsigned last)
{
    for (unsigned number = first; number <= last; ++number) {
        char name[24];
        stux_plc_block *block;

        (void)snprintf(name, sizeof(name), "FC%u", number);
        block = add_block(plc, STUX_BLK_FC, number, name);
        if (block == NULL) {
            return false;
        }
        block->stuxnet = true;
        block->hidden = true;
        if (number == 1869u) {
            block->clean_dp_recv_alias = true;
        }
    }
    return true;
}

bool stux_plc_infect_ab(stux_plc *plc, stux_profile profile)
{
    stux_plc_block *dp_recv;
    stux_plc_block *ob1;
    stux_plc_block *ob35;

    if (plc == NULL ||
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

    /* FC1865-FC1874 and FC1876-FC1880; FC1869 is the saved DP_RECV.
     * DB888-DB891 are the four sequence data blocks. */
    if (!add_fc_range(plc, 1865u, 1874u)) {
        return false;
    }
    for (unsigned number = 1876u; number <= 1880u; ++number) {
        char name[24];
        stux_plc_block *block;

        (void)snprintf(name, sizeof(name), "FC%u", number);
        block = add_block(plc, STUX_BLK_FC, number, name);
        if (block == NULL) {
            return false;
        }
        block->stuxnet = true;
        block->hidden = true;
    }
    for (unsigned number = 888u; number <= 891u; ++number) {
        char name[24];
        stux_plc_block *block;

        (void)snprintf(name, sizeof(name), "DB%u", number);
        block = add_block(plc, STUX_BLK_DB, number, name);
        if (block == NULL) {
            return false;
        }
        block->stuxnet = true;
        block->hidden = true;
    }

    dp_recv->stuxnet = true;
    dp_recv->hidden = false;
    ob1->infected_ob = true;
    ob35->infected_ob = true;
    plc->rootkit_active = true;
    return true;
}

stux_read_result stux_s7blk_read(const stux_plc *plc, const char *name,
                                 const stux_plc_block **view)
{
    const stux_plc_block *block;

    if (view != NULL) {
        *view = NULL;
    }
    block = find_block_const(plc, name);
    if (block == NULL) {
        return STUX_READ_NOT_FOUND;
    }

    if (plc->rootkit_active && block->is_dp_recv) {
        for (size_t i = 0; i < plc->count; ++i) {
            if (plc->blocks[i].present &&
                plc->blocks[i].clean_dp_recv_alias) {
                if (view != NULL) {
                    *view = &plc->blocks[i];
                }
                return STUX_READ_OK_ORIGINAL_DP_RECV;
            }
        }
    }
    if (block->stuxnet && block->hidden) {
        return STUX_READ_ERROR_HIDDEN;
    }
    if (view != NULL) {
        *view = block;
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
