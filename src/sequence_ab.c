/*
 * sequence_ab.c -- target fingerprinting and the long-running S7-315 attack.
 *
 * Reported constants and timings come from the dossier's "Modifying PLCs"
 * and "Behavior of a PLC infected by sequence A/B" sections. The fidelity
 * ledger separates them from reconstructed choices. The machine advances one
 * simulated minute at a time and reports descriptive burst metadata.
 *
 * Reconstructed details are called out in comments:
 *   - the SDB record walk (the dossier prints only the search values),
 *   - the exact per-record "simple criteria" for counting an event,
 *   - treating state 4 (the short second burst) as instantaneous,
 *   - resetting the event counter to 0 after a cycle, which is what makes
 *     the dossier's "about 26.6 days" subsequent cycle arithmetically work.
 */
#include "stuxnet.h"

#include <string.h>

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int16_t signed16(uint16_t raw)
{
    if (raw <= 0x7fffu) {
        return (int16_t)raw;
    }
    return (int16_t)(-(int32_t)(0x10000u - raw));
}

bool stux_ab_in_normal_band(double hz)
{
    return hz >= STUX_AB_FREQ_MIN_NORMAL && hz <= STUX_AB_FREQ_MAX_NORMAL;
}

void stux_plc_fingerprint_sdb(const stux_bytes_view *sdbs, size_t count,
                              stux_plc_fingerprint *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->profile = STUX_PROFILE_NONE;
    if (sdbs == NULL) {
        return;
    }

    for (size_t b = 0; b < count; ++b) {
        const uint8_t *data = sdbs[b].data;
        const size_t len = sdbs[b].length;

        if (data == NULL || len < 2u) {
            continue;
        }
        if (len >= STUX_SDB_PROFIBUS_OFFSET + 4u &&
            get_le32(data + STUX_SDB_PROFIBUS_OFFSET) ==
                STUX_SDB_PROFIBUS_VALUE) {
            out->cp342_5_present = true;
            ++out->cp342_5_blocks;
        }
        /* The dossier does not publish the SDB record walk; count aligned
         * little-endian words.  This is a teaching model, not a claim about
         * the original loop's alignment. */
        for (size_t i = 0; i + 2u <= len; i += 2u) {
            const uint16_t word = get_le16(data + i);
            if (word == STUX_VACON_ID) {
                ++out->vacon_hits;
            } else if (word == STUX_FARARO_PAYA_ID) {
                ++out->fararo_paya_hits;
            }
        }
    }

    out->profibus_hits = out->vacon_hits + out->fararo_paya_hits;
    if (!out->cp342_5_present ||
        out->profibus_hits < STUX_PROFIBUS_DEVICE_MIN) {
        out->profile = STUX_PROFILE_NONE;
    } else if (out->vacon_hits > out->fararo_paya_hits) {
        out->profile = STUX_PROFILE_A; /* more Vacon drives */
    } else if (out->fararo_paya_hits > out->vacon_hits) {
        out->profile = STUX_PROFILE_B; /* more Fararo Paya drives */
    } else {
        out->profile = STUX_PROFILE_NONE; /* tie is not specified by the source */
    }
}

bool stux_dp_parse_record(const uint8_t *record, size_t length,
                          bool decihertz, stux_dp_record *out)
{
    if (record == NULL || out == NULL ||
        length < STUX_DP_RECORD_MIN_BYTES) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->id = get_le16(record + STUX_DP_OFF_ID);
    out->index = get_le16(record + STUX_DP_OFF_INDEX);
    out->value = get_le32(record + STUX_DP_OFF_VALUE);
    out->status_word = get_le16(record + STUX_DP_OFF_STATUS);
    out->actual = signed16(get_le16(record + STUX_DP_OFF_ACTUAL));
    out->pd1_raw = get_le16(record + STUX_DP_OFF_PD1);
    out->pd1_hz = decihertz ? (double)out->pd1_raw / 10.0
                            : (double)out->pd1_raw;
    out->fieldbus_control =
        (out->status_word & STUX_DP_FIELDBUS_CONTROL_BIT) != 0u;
    out->reverse = out->actual < 0;
    out->in_normal_band = stux_ab_in_normal_band(out->pd1_hz);
    return true;
}

static bool frame_uses_decihertz(const uint8_t *frame, unsigned record_size)
{
    for (unsigned i = 0; i < STUX_DP_RECORDS_PER_FRAME; ++i) {
        const uint8_t *record = frame + (size_t)i * record_size;
        if (get_le16(record + STUX_DP_OFF_PD1) >
            (uint16_t)STUX_AB_FREQ_MAX_NORMAL) {
            return true;
        }
    }
    return false;
}

bool stux_dp_parse_frame(const uint8_t *frame, size_t length,
                         unsigned record_size, stux_dp_frame *out)
{
    if (frame == NULL || out == NULL ||
        (record_size != STUX_DP_RECORD_MIN_BYTES &&
         record_size != STUX_DP_RECORD_MAX_BYTES)) {
        return false;
    }
    if (length < (size_t)record_size * STUX_DP_RECORDS_PER_FRAME) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->record_size = record_size;
    out->decihertz = frame_uses_decihertz(frame, record_size);
    for (unsigned i = 0; i < STUX_DP_RECORDS_PER_FRAME; ++i) {
        stux_dp_record *rec = &out->records[i];
        (void)stux_dp_parse_record(frame + (size_t)i * record_size,
                                   record_size, out->decihertz, rec);
        ++out->records_seen;
        if (rec->fieldbus_control) {
            ++out->fieldbus_on_count;
        }
        if (rec->reverse) {
            ++out->reverse_count;
        }
        if (rec->fieldbus_control && rec->in_normal_band) {
            ++out->normal_frequency_count;
        }
    }
    return true;
}

const char *stux_profile_name(stux_profile profile)
{
    switch (profile) {
    case STUX_PROFILE_A: return "A";
    case STUX_PROFILE_B: return "B";
    case STUX_PROFILE_NONE:
    default:             return "none";
    }
}

const char *stux_ab_state_name(stux_ab_state state)
{
    switch (state) {
    case STUX_AB_STATE_0: return "0 (wait, 5 h timer)";
    case STUX_AB_STATE_1: return "1 (count normal-operation events)";
    case STUX_AB_STATE_2: return "2 (wait 2 h)";
    case STUX_AB_STATE_3: return "3 (send burst a; suspend original OB1/OB35)";
    case STUX_AB_STATE_4: return "4 (send burst b)";
    case STUX_AB_STATE_5: return "5 (reset cycle)";
    default:              return "?";
    }
}

unsigned stux_ab_frame_count(stux_profile profile, unsigned sequence,
                             bool tail)
{
    if (sequence != 1u && sequence != 2u) {
        return 0;
    }
    if (profile == STUX_PROFILE_A) {
        if (sequence == 1u) {
            return tail ? 2u : 145u;
        }
        return tail ? 36u : 127u;
    }
    if (profile == STUX_PROFILE_B) {
        if (sequence == 1u) {
            return tail ? 23u : 34u;
        }
        return tail ? 27u : 32u;
    }
    return 0;
}

unsigned stux_ab_target_hz(stux_profile profile, unsigned sequence, bool tail)
{
    if (profile != STUX_PROFILE_A) {
        return 0; /* The explicit frequency narrative is only for sequence A. */
    }
    if (sequence == 1u) {
        /* A's 1b end state is not stated, so 0 means "not stated". */
        return tail ? 0u : STUX_AB_FREQ_ATTACK_HIGH;
    }
    if (sequence == 2u) {
        return tail ? STUX_AB_FREQ_NOMINAL : STUX_AB_FREQ_ATTACK_LOW;
    }
    return 0;
}

static bool publish_burst(stux_ab_burst *out, stux_profile profile,
                          unsigned sequence, bool tail)
{
    if (out != NULL) {
        out->sequence = sequence;
        out->tail = tail;
        out->frames = stux_ab_frame_count(profile, sequence, tail);
        out->target_hz = stux_ab_target_hz(profile, sequence, tail);
    }
    return true;
}

static void enter_state(stux_ab_machine *m, stux_ab_state state)
{
    m->state = state;
    m->state_minutes = 0;
    m->original_ob_suspended =
        (state == STUX_AB_STATE_3 || state == STUX_AB_STATE_4);
}

static void finish_cycle(stux_ab_machine *m)
{
    const bool had_error = m->error_latched;

    m->events = 0; /* See header comment: inferred from the 26.6-day cycle. */
    ++m->cycles_completed;
    m->sequence = (m->sequence == 1u) ? 2u : 1u;
    m->error_latched = false;
    enter_state(m, had_error ? STUX_AB_STATE_0 : STUX_AB_STATE_1);
}

void stux_ab_init(stux_ab_machine *machine, stux_profile profile)
{
    if (machine == NULL) {
        return;
    }
    memset(machine, 0, sizeof(*machine));
    machine->profile = profile;
    machine->state = STUX_AB_STATE_1;
    machine->events = STUX_AB_EVENT_START;
    machine->sequence = 1u;
    machine->original_ob_suspended = false;
}

bool stux_ab_minute(stux_ab_machine *machine,
                    unsigned valid_events_this_minute, stux_ab_burst *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (machine == NULL ||
        (machine->profile != STUX_PROFILE_A &&
         machine->profile != STUX_PROFILE_B)) {
        return false;
    }
    ++machine->total_minutes;

    switch (machine->state) {
    case STUX_AB_STATE_0:
        ++machine->state_minutes;
        if (machine->state_minutes >= STUX_AB_STATE0_MINUTES) {
            enter_state(machine, STUX_AB_STATE_1);
        }
        break;

    case STUX_AB_STATE_1: {
        unsigned add = valid_events_this_minute;
        if (add > STUX_AB_EVENT_CAP_PER_MINUTE) {
            add = STUX_AB_EVENT_CAP_PER_MINUTE;
        }
        machine->events += add;
        ++machine->state_minutes;
        if (machine->events >= STUX_AB_EVENT_THRESHOLD) {
            enter_state(machine, STUX_AB_STATE_2);
        }
        break;
    }

    case STUX_AB_STATE_2:
        ++machine->state_minutes;
        if (machine->state_minutes >= STUX_AB_STATE2_MINUTES) {
            enter_state(machine, STUX_AB_STATE_3);
            return publish_burst(out, machine->profile,
                                 machine->sequence, false);
        }
        break;

    case STUX_AB_STATE_3: {
        unsigned limit = (machine->sequence == 1u)
                             ? STUX_AB_STATE3_SEQ1_MINUTES
                             : STUX_AB_STATE3_SEQ2_MINUTES;
        ++machine->state_minutes;
        if (machine->state_minutes >= limit) {
            const unsigned sequence = machine->sequence;
            /* State 4 sends the short tail burst.  The dossier reports no
             * dwell time for it, so this model resolves 4 -> 5 immediately,
             * and state 5 resets and returns to state 1 (or 0 on error). */
            enter_state(machine, STUX_AB_STATE_4);
            enter_state(machine, STUX_AB_STATE_5);
            finish_cycle(machine);
            return publish_burst(out, machine->profile, sequence, true);
        }
        break;
    }

    case STUX_AB_STATE_4:
    case STUX_AB_STATE_5:
        /* Defensive path if a caller stopped on state 4 or 5. */
        finish_cycle(machine);
        break;

    default:
        break;
    }
    return false;
}

bool stux_ab_sync_now(stux_ab_machine *machine, stux_ab_burst *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (machine == NULL ||
        (machine->profile != STUX_PROFILE_A &&
         machine->profile != STUX_PROFILE_B)) {
        return false;
    }
    if (machine->state != STUX_AB_STATE_0 &&
        machine->state != STUX_AB_STATE_1) {
        return false;
    }
    /* Another S7-315 on the bus reached sabotage; DB890 short-circuits
     * states 0 and 1 and starts the burst immediately. */
    enter_state(machine, STUX_AB_STATE_3);
    return publish_burst(out, machine->profile, machine->sequence, false);
}

void stux_ab_latch_error(stux_ab_machine *machine)
{
    if (machine != NULL) {
        machine->error_latched = true;
    }
}
