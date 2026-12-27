/*
 * config.c -- the study copy of Stuxnet's configuration block.
 *
 * Appendix A of the Symantec dossier publishes a sparse offset table rather
 * than a complete C struct.  Some fields are four bytes, some eight, and many
 * gaps are unaccounted for.  We therefore keep a readable struct and place
 * only the documented fields at their reported offsets inside a byte buffer.
 * Bytes not described by the dossier stay zero and are labelled as such.
 */
#include "stuxnet.h"

#include <string.h>

/* Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
 * civil-calendar algorithm). */
static int64_t days_from_civil(int64_t year, unsigned month, unsigned day)
{
    int64_t y = year;
    unsigned m = month;
    unsigned d = day;
    int mm;

    y -= (m <= 2u);
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    mm = (int)m - (m > 2u ? 3 : -9);
    const unsigned doy = (unsigned)((153 * mm + 2) / 5) + d - 1u;
    const uint64_t doe =
        (uint64_t)yoe * 365u + yoe / 4u - yoe / 100u + doy;

    return era * 146097 + (int64_t)doe - 719468;
}

static unsigned days_in_month(unsigned year, unsigned month)
{
    static const unsigned lengths[12] = {
        31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u
    };
    const bool leap = (year % 4u == 0u &&
                       (year % 100u != 0u || year % 400u == 0u));

    if (month == 2u && leap) {
        return 29u;
    }
    return lengths[month - 1u];
}

uint64_t stux_filetime_from_ymd(unsigned year, unsigned month, unsigned day,
                                unsigned hour, unsigned minute, unsigned second)
{
    const unsigned max_year =
        1601u + (unsigned)((UINT64_MAX / STUX_FILETIME_TICKS_PER_DAY) / 365u);

    if (year < 1601u || year > max_year ||
        month < 1u || month > 12u || day < 1u ||
        day > days_in_month(year, month) ||
        hour > 23u || minute > 59u || second > 59u) {
        return 0;
    }

    const int64_t days = days_from_civil((int64_t)year, month, day);
    const int64_t seconds = days * INT64_C(86400) +
                            (int64_t)hour * 3600 + (int64_t)minute * 60 +
                            (int64_t)second;
    /* The FILETIME epoch is 1601-01-01; Unix's is 1970-01-01. */
    const int64_t filetime_seconds = seconds + INT64_C(11644473600);

    if (filetime_seconds < 0 ||
        (uint64_t)filetime_seconds >
            UINT64_MAX / STUX_FILETIME_TICKS_PER_SEC) {
        return 0;
    }
    return (uint64_t)filetime_seconds * STUX_FILETIME_TICKS_PER_SEC;
}

void stux_config_defaults(stux_config *cfg)
{
    const uint64_t deadline = stux_filetime_from_ymd(
        STUX_USB_STOP_YEAR, STUX_USB_STOP_MONTH, STUX_USB_STOP_DAY,
        0u, 0u, 0u);

    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));

    cfg->sequence_id         = 0;
    cfg->field_14            = 0;
    cfg->usb_flag_6c         = 0;
    cfg->usb_flag_70         = 0;
    cfg->usb_infect_before   = 0;
    cfg->usb_min_files       = STUX_USB_MIN_FILES;
    cfg->usb_min_free_bytes  = STUX_USB_MIN_FREE_BYTES;
    cfg->usb_setup_deadline  = deadline;
    cfg->report_source       = 0;
    cfg->infection_start     = 0;
    cfg->usb_uninfect        = 0;

    memcpy(cfg->good_domain_1, "windowsupdate.com",
           sizeof("windowsupdate.com"));
    memcpy(cfg->good_domain_2, "msn.com", sizeof("msn.com"));
    memcpy(cfg->c2_host_1, "www.mypremierfutbol.com",
           sizeof("www.mypremierfutbol.com"));
    memcpy(cfg->c2_url_1, "/index.php", sizeof("/index.php"));
    memcpy(cfg->c2_host_2, "www.todaysfutbol.com",
           sizeof("www.todaysfutbol.com"));
    memcpy(cfg->c2_url_2, "/index.php", sizeof("/index.php"));
    cfg->s7p_path[0] = '\0';
}

static void put_u32(uint8_t *block, size_t offset, uint32_t value)
{
    block[offset + 0] = (uint8_t)(value & 0xffu);
    block[offset + 1] = (uint8_t)((value >> 8) & 0xffu);
    block[offset + 2] = (uint8_t)((value >> 16) & 0xffu);
    block[offset + 3] = (uint8_t)((value >> 24) & 0xffu);
}

static void put_u64(uint8_t *block, size_t offset, uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i) {
        block[offset + i] = (uint8_t)((value >> (8u * i)) & 0xffu);
    }
}

static uint32_t get_u32(const uint8_t *block, size_t offset)
{
    return (uint32_t)block[offset + 0] |
           ((uint32_t)block[offset + 1] << 8) |
           ((uint32_t)block[offset + 2] << 16) |
           ((uint32_t)block[offset + 3] << 24);
}

static uint64_t get_u64(const uint8_t *block, size_t offset)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8u; ++i) {
        value |= (uint64_t)block[offset + i] << (8u * i);
    }
    return value;
}

static void put_fixed_string(uint8_t *block, size_t offset,
                             const char *text, size_t field_length)
{
    size_t n = 0;

    if (text != NULL) {
        while (n + 1u < field_length && text[n] != '\0') {
            block[offset + n] = (uint8_t)text[n];
            ++n;
        }
    }
    block[offset + n] = 0;
}

static void get_fixed_string(char *dst, size_t dst_length,
                             const uint8_t *block, size_t offset,
                             size_t block_length)
{
    size_t available = 0;
    size_t n = 0;

    if (dst_length == 0u || offset >= block_length) {
        return;
    }
    available = block_length - offset;
    if (available < dst_length &&
        memchr(block + offset, '\0', available) == NULL) {
        return;
    }
    if (available > dst_length - 1u) {
        available = dst_length - 1u;
    }
    while (n < available && block[offset + n] != 0u) {
        dst[n] = (char)block[offset + n];
        ++n;
    }
    dst[n] = '\0';
}

size_t stux_config_write(const stux_config *cfg, uint8_t *block,
                         size_t capacity)
{
    const size_t minimum = STUX_CFG_OFF_S7P_PATH + STUX_CFG_STR_LEN;

    if (cfg == NULL || block == NULL || capacity < minimum) {
        return 0;
    }

    memset(block, 0, capacity);
    put_u32(block, STUX_CFG_OFF_SEQUENCE_ID, cfg->sequence_id);
    block[STUX_CFG_OFF_FIELD_14] = cfg->field_14;
    put_u32(block, STUX_CFG_OFF_USB_FLAG_6C, cfg->usb_flag_6c);
    put_u32(block, STUX_CFG_OFF_USB_FLAG_70, cfg->usb_flag_70);
    put_u64(block, STUX_CFG_OFF_USB_BEFORE, cfg->usb_infect_before);
    put_u32(block, STUX_CFG_OFF_USB_MIN_FILES, cfg->usb_min_files);
    put_u32(block, STUX_CFG_OFF_USB_MIN_FREE, cfg->usb_min_free_bytes);
    put_u64(block, STUX_CFG_OFF_USB_DEADLINE, cfg->usb_setup_deadline);
    put_u32(block, STUX_CFG_OFF_REPORT_SOURCE, cfg->report_source);
    put_u64(block, STUX_CFG_OFF_INFECTION_START, cfg->infection_start);
    put_u32(block, STUX_CFG_OFF_USB_UNINFECT, cfg->usb_uninfect);

    put_fixed_string(block, STUX_CFG_OFF_GOOD_DOMAIN_1,
                     cfg->good_domain_1, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_GOOD_DOMAIN_2,
                     cfg->good_domain_2, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_C2_HOST_1,
                     cfg->c2_host_1, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_C2_URL_1,
                     cfg->c2_url_1, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_C2_HOST_2,
                     cfg->c2_host_2, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_C2_URL_2,
                     cfg->c2_url_2, STUX_CFG_STR_LEN);
    put_fixed_string(block, STUX_CFG_OFF_S7P_PATH,
                     cfg->s7p_path, STUX_CFG_STR_LEN);

    return capacity;
}

bool stux_config_read(stux_config *cfg, const uint8_t *block, size_t length)
{
    stux_config defaults;

    if (cfg == NULL || block == NULL || length < STUX_CFG_OFF_FIELD_14 + 1u) {
        return false;
    }

    /* Missing fields (a short, early config block) keep documented defaults. */
    stux_config_defaults(&defaults);
    *cfg = defaults;

    if (length >= STUX_CFG_OFF_SEQUENCE_ID + 4u) {
        cfg->sequence_id = get_u32(block, STUX_CFG_OFF_SEQUENCE_ID);
    }
    cfg->field_14 = block[STUX_CFG_OFF_FIELD_14];
    if (length >= STUX_CFG_OFF_USB_FLAG_6C + 4u) {
        cfg->usb_flag_6c = get_u32(block, STUX_CFG_OFF_USB_FLAG_6C);
    }
    if (length >= STUX_CFG_OFF_USB_FLAG_70 + 4u) {
        cfg->usb_flag_70 = get_u32(block, STUX_CFG_OFF_USB_FLAG_70);
    }
    if (length >= STUX_CFG_OFF_USB_BEFORE + 8u) {
        cfg->usb_infect_before = get_u64(block, STUX_CFG_OFF_USB_BEFORE);
    }
    if (length >= STUX_CFG_OFF_USB_MIN_FILES + 4u) {
        cfg->usb_min_files = get_u32(block, STUX_CFG_OFF_USB_MIN_FILES);
    }
    if (length >= STUX_CFG_OFF_USB_MIN_FREE + 4u) {
        cfg->usb_min_free_bytes = get_u32(block, STUX_CFG_OFF_USB_MIN_FREE);
    }
    if (length >= STUX_CFG_OFF_USB_DEADLINE + 8u) {
        cfg->usb_setup_deadline = get_u64(block, STUX_CFG_OFF_USB_DEADLINE);
    }
    if (length >= STUX_CFG_OFF_REPORT_SOURCE + 4u) {
        cfg->report_source = get_u32(block, STUX_CFG_OFF_REPORT_SOURCE);
    }
    if (length >= STUX_CFG_OFF_INFECTION_START + 8u) {
        cfg->infection_start = get_u64(block, STUX_CFG_OFF_INFECTION_START);
    }
    if (length >= STUX_CFG_OFF_USB_UNINFECT + 4u) {
        cfg->usb_uninfect = get_u32(block, STUX_CFG_OFF_USB_UNINFECT);
    }

    get_fixed_string(cfg->good_domain_1, sizeof(cfg->good_domain_1),
                     block, STUX_CFG_OFF_GOOD_DOMAIN_1, length);
    get_fixed_string(cfg->good_domain_2, sizeof(cfg->good_domain_2),
                     block, STUX_CFG_OFF_GOOD_DOMAIN_2, length);
    get_fixed_string(cfg->c2_host_1, sizeof(cfg->c2_host_1),
                     block, STUX_CFG_OFF_C2_HOST_1, length);
    get_fixed_string(cfg->c2_url_1, sizeof(cfg->c2_url_1),
                     block, STUX_CFG_OFF_C2_URL_1, length);
    get_fixed_string(cfg->c2_host_2, sizeof(cfg->c2_host_2),
                     block, STUX_CFG_OFF_C2_HOST_2, length);
    get_fixed_string(cfg->c2_url_2, sizeof(cfg->c2_url_2),
                     block, STUX_CFG_OFF_C2_URL_2, length);
    get_fixed_string(cfg->s7p_path, sizeof(cfg->s7p_path),
                     block, STUX_CFG_OFF_S7P_PATH, length);

    return true;
}
