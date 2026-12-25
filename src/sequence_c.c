/*
 * sequence_c.c -- the unfinished S7-417 strategy.
 *
 * The dossier calls sequence C "disabled or only partially completed" and
 * later "unfinished": a missing function in the DLL throws an exception, so
 * DB8061 is never generated and OB1 is never modified to call the injected
 * blocks.  What remains is valuable because its shape hints at a second
 * process target: six groups of 164 peripherals, 15 clusters, and 110
 * selected peripherals.
 */
#include "stuxnet.h"

#include <string.h>

const stux_sequence_c_cluster
stux_sequence_c_clusters[STUX_SEQ_C_CLUSTERS] = {
    {  0u,   0u,  2u,  2u },
    {  1u,   2u,  2u,  2u },
    {  2u,   4u,  4u,  2u },
    {  3u,   8u,  6u,  4u },
    {  4u,  14u,  8u,  6u },
    {  5u,  22u, 10u,  8u },
    {  6u,  32u, 12u, 10u },
    {  7u,  44u, 16u, 13u },
    {  8u,  60u, 20u, 14u },
    {  9u,  80u, 24u,  0u },
    { 10u, 104u, 20u, 14u },
    { 11u, 124u, 16u, 13u },
    { 12u, 140u, 12u, 10u },
    { 13u, 152u,  8u,  8u },
    { 14u, 160u,  4u,  4u }
};

bool stux_sequence_c_ready(const stux_sequence_c_activity *activity)
{
    uint64_t sum = 0;
    uint32_t largest = 0;

    if (activity == NULL) {
        return false;
    }
    for (unsigned i = 0; i < STUX_SEQ_C_GROUPS; ++i) {
        const uint32_t sec = activity->active_seconds[i];
        if (sec < STUX_SEQ_C_WAIT_MIN_DAYS * STUX_SECONDS_PER_DAY) {
            return false;
        }
        sum += sec;
        if (sec > largest) {
            largest = sec;
        }
    }

    /* Strict "greater than" thresholds from the dossier's State 0. */
    return sum > (uint64_t)STUX_SEQ_C_WAIT_SUM_DAYS * STUX_SECONDS_PER_DAY ||
           largest > STUX_SEQ_C_WAIT_SINGLE_DAYS * STUX_SECONDS_PER_DAY;
}

unsigned stux_sequence_c_select(unsigned cluster, unsigned start,
                                bool selected[STUX_SEQ_C_PERIPHERALS])
{
    const stux_sequence_c_cluster *desc;
    unsigned offset;
    unsigned marked = 0;

    if (selected == NULL || cluster >= STUX_SEQ_C_CLUSTERS) {
        return 0;
    }
    desc = &stux_sequence_c_clusters[cluster];
    offset = start % desc->peripheral_count;

    for (unsigned k = 0; k < desc->affected_count; ++k) {
        const unsigned within =
            (offset + k) % desc->peripheral_count;
        const unsigned index = desc->first_peripheral + within;
        if (index < STUX_SEQ_C_PERIPHERALS && !selected[index]) {
            selected[index] = true;
            ++marked;
        }
    }
    return marked;
}

void stux_sequence_c_failed_install(stux_sequence_c_install *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->db8061_created = false;
    out->ob1_modified = false;
    out->sdb0_record_inserted = true;
    out->sdb0_timestamp_incremented = true;
    out->sdb4_timestamp_updated = true;
    out->ob80_present_or_created = true;
    /* Only if SDB7 is later written while a coincidental DB8061 exists. */
    out->accidental_db8061_edit = false;
    out->reason =
        "missing DLL function throws; DB8061 is never created and OB1 is not modified";
}
