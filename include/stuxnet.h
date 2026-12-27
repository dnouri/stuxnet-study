/*
 * stuxnet.h -- public interface for the Stuxnet study copy.
 *
 * This is a portable C11 model of the mechanisms reported in the public
 * reverse-engineering record, chiefly Symantec's W32.Stuxnet Dossier v1.4
 * (February 2011).  It is deliberately not a Windows worm: nothing here
 * exploits a socket, writes a file, or touches a driver.  The code is meant
 * to be read beside the dossier; the comments distinguish reported facts
 * from modelling choices.
 *
 * All time stamps are Windows FILETIME values (100 ns ticks since
 * 1601-01-01 UTC) unless a function says otherwise.
 */
#ifndef STUXNET_STUDY_H
#define STUXNET_STUDY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Shared constants from the public record                                    */
/* ------------------------------------------------------------------------- */

#define STUX_STUDY_NAME              "stuxnet-study"
#define STUX_DOSSIER_CITATION        "Symantec W32.Stuxnet Dossier v1.4 (February 2011)"

#define STUX_FILETIME_TICKS_PER_SEC  UINT64_C(10000000)
#define STUX_FILETIME_TICKS_PER_DAY  (UINT64_C(86400) * STUX_FILETIME_TICKS_PER_SEC)
#define STUX_SECONDS_PER_DAY         UINT32_C(86400)

/* Reported S7-315/2 fingerprint: a CP 342-5 marker and Profibus device IDs. */
#define STUX_SDB_PROFIBUS_OFFSET     0x50u
#define STUX_SDB_PROFIBUS_VALUE      UINT32_C(0x0100CB2C)
#define STUX_PROFIBUS_DEVICE_MIN     33u
#define STUX_VACON_ID                0x9500u  /* Vacon NX */
#define STUX_FARARO_PAYA_ID          0x7050u  /* Fararo Paya KFC750V3 */
#define STUX_S7_315_NAME             "6ES7-315-2"
#define STUX_S7_417_NAME             "6ES7-417"

/* Sequence A/B constants reported in "Behavior of a PLC infected by A/B". */
#define STUX_AB_EVENT_START          UINT64_C(1187136)
#define STUX_AB_EVENT_THRESHOLD      UINT64_C(2299104)
#define STUX_AB_EVENT_CAP_PER_MINUTE 60u
#define STUX_AB_FREQ_MIN_NORMAL      807.0
#define STUX_AB_FREQ_MAX_NORMAL      1210.0
#define STUX_AB_FREQ_ATTACK_HIGH     1410u
#define STUX_AB_FREQ_ATTACK_LOW      2u
#define STUX_AB_FREQ_NOMINAL         1064u
#define STUX_AB_STATE0_MINUTES       300u   /* 5 hours */
#define STUX_AB_STATE2_MINUTES       120u   /* 2 hours */
#define STUX_AB_STATE3_SEQ1_MINUTES  15u
#define STUX_AB_STATE3_SEQ2_MINUTES  50u
#define STUX_AB_BURST_RETRIES        2u
#define STUX_AB_MAGIC                UINT32_C(0xDEADF007)

/* DP_RECV / Profibus record layout in the dossier's table (p. 43). */
#define STUX_DP_RECORDS_PER_FRAME    31u
#define STUX_DP_RECORD_MIN_BYTES     28u
#define STUX_DP_RECORD_MAX_BYTES     32u
#define STUX_DP_OFF_ID               0u
#define STUX_DP_OFF_INDEX            2u
#define STUX_DP_OFF_VALUE            4u
#define STUX_DP_OFF_STATUS           8u
#define STUX_DP_OFF_ACTUAL           10u
#define STUX_DP_OFF_PD1              12u
#define STUX_DP_FIELDBUS_CONTROL_BIT 0x0400u /* reconstructed bit-10 mask */

/* Sequence C constants (dossier pp. 45-47). */
#define STUX_SEQ_C_GROUPS            6u
#define STUX_SEQ_C_PERIPHERALS       164u
#define STUX_SEQ_C_CLUSTERS          15u
#define STUX_SEQ_C_AFFECTED_TOTAL    110u
#define STUX_SEQ_C_RECORDING_SECONDS 21u
#define STUX_SEQ_C_STATE3_BREAK_SEC  120u  /* two-minute break */
#define STUX_SEQ_C_STATE5_TO_6_SEC   173u  /* 2 min 53 s */
#define STUX_SEQ_C_STATE6_SEC        418u  /* 6 min 58 s */
#define STUX_SEQ_C_CYCLE_ERROR_SEC   7u    /* more than 7 s between OB1 calls */
#define STUX_SEQ_C_WAIT_SUM_DAYS     297u
#define STUX_SEQ_C_WAIT_SINGLE_DAYS  35u
#define STUX_SEQ_C_WAIT_MIN_DAYS     3u

/* The fake s7otbxdx.dll forwards 93 exports and intercepts 16. */
#define STUX_S7_ORIGINAL_EXPORTS     109u
#define STUX_S7_INTERCEPTED_EXPORTS  16u
#define STUX_S7_FORWARDED_EXPORTS    93u

/* Loader / on-disk artefacts reported in the dossier. */
#define STUX_LNK_HIDDEN_SIZE         4171u
#define STUX_TMP_HIDDEN_MIN_SIZE     4096u      /* 4 KiB */
#define STUX_TMP_HIDDEN_MAX_SIZE     (8u * 1024u * 1024u)
#define STUX_USB_MIN_FREE_BYTES      (5u * 1024u * 1024u)
#define STUX_USB_MIN_FILES           3u
#define STUX_USB_MAX_INFECTION_AGE_DAYS 21u
#define STUX_USB_STOP_YEAR           2012u
#define STUX_USB_STOP_MONTH          6u
#define STUX_USB_STOP_DAY            24u

/* ------------------------------------------------------------------------- */
/* Configuration block (Appendix A)                                           */
/* ------------------------------------------------------------------------- */

#define STUX_CONFIG_STUDY_LEN        0x700u /* generous study buffer; see docs */

#define STUX_CFG_OFF_SEQUENCE_ID     0x10u
#define STUX_CFG_OFF_FIELD_14        0x14u
#define STUX_CFG_OFF_USB_FLAG_6C     0x6Cu
#define STUX_CFG_OFF_USB_FLAG_70     0x70u
#define STUX_CFG_OFF_USB_BEFORE      0x78u
#define STUX_CFG_OFF_USB_MIN_FILES   0x80u
#define STUX_CFG_OFF_USB_MIN_FREE    0x84u
#define STUX_CFG_OFF_USB_DEADLINE    0x8Cu
#define STUX_CFG_OFF_REPORT_SOURCE   0x9Cu
#define STUX_CFG_OFF_INFECTION_START 0xA4u
#define STUX_CFG_OFF_USB_UNINFECT    0xC8u
#define STUX_CFG_OFF_GOOD_DOMAIN_1   0xCCu
#define STUX_CFG_OFF_GOOD_DOMAIN_2   0x14Cu
#define STUX_CFG_OFF_C2_HOST_1       0x1CCu
#define STUX_CFG_OFF_C2_URL_1        0x24Cu
#define STUX_CFG_OFF_C2_HOST_2       0x2CCu
#define STUX_CFG_OFF_C2_URL_2        0x34Cu
#define STUX_CFG_OFF_S7P_PATH        0x418u
#define STUX_CFG_STR_LEN             0x80u

typedef struct stux_config {
    uint32_t sequence_id;              /* +0x10 */
    uint8_t  field_14;                 /* +0x14; used in report part 1 */
    uint32_t usb_flag_6c;              /* +0x6c */
    uint32_t usb_flag_70;              /* +0x70 */
    uint64_t usb_infect_before;        /* +0x78, FILETIME; unset by default */
    uint32_t usb_min_files;            /* +0x80, default 3 */
    uint32_t usb_min_free_bytes;       /* +0x84, default 5 MiB */
    uint64_t usb_setup_deadline;       /* +0x8c, default 2012-06-24 */
    uint32_t report_source;            /* +0x9c, copied into report part 2 */
    uint64_t infection_start;          /* +0xa4, FILETIME */
    uint32_t usb_uninfect;             /* +0xc8, nonzero => uninfect */
    char     good_domain_1[STUX_CFG_STR_LEN]; /* +0xcc */
    char     good_domain_2[STUX_CFG_STR_LEN]; /* +0x14c */
    char     c2_host_1[STUX_CFG_STR_LEN];     /* +0x1cc */
    char     c2_url_1[STUX_CFG_STR_LEN];      /* +0x24c */
    char     c2_host_2[STUX_CFG_STR_LEN];     /* +0x2cc */
    char     c2_url_2[STUX_CFG_STR_LEN];      /* +0x34c */
    char     s7p_path[STUX_CFG_STR_LEN];      /* +0x418 */
} stux_config;

/* Zero means an invalid or unrepresentable date, or the FILETIME epoch. */
uint64_t stux_filetime_from_ymd(unsigned year, unsigned month, unsigned day,
                                unsigned hour, unsigned minute, unsigned second);
void     stux_config_defaults(stux_config *cfg);
size_t   stux_config_write(const stux_config *cfg, uint8_t *block, size_t capacity);
/* Missing fields keep defaults. Unterminated partial strings keep defaults.
 * Full fixed fields are truncated to 127 bytes plus a terminator. */
bool     stux_config_read(stux_config *cfg, const uint8_t *block, size_t length);

/* ------------------------------------------------------------------------- */
/* Command-and-control encoding (dossier pp. 21-23)                           */
/* ------------------------------------------------------------------------- */

#define STUX_C2_PACKET_HEADER_LEN    0x1Eu
#define STUX_C2_FLAG_SIEMENS_PRESENT 0x08u /* reconstructed fourth-bit mask */
#define STUX_C2_STUDY_PACKET_MAX     2048u
#define STUX_C2_STUDY_QUERY_MAX      4608u

extern const uint8_t stux_c2_request_key[31];
extern const uint8_t stux_c2_response_key[31];

/* The little-endian bytes of the result have the supplied octet order. */
uint32_t stux_ipv4_from_octets(uint8_t first, uint8_t second,
                               uint8_t third, uint8_t fourth);

typedef struct stux_host_report {
    uint8_t  os_major;
    uint8_t  os_minor;
    uint8_t  os_sp_major;
    uint16_t suite_mask;
    uint8_t  flags;             /* caller bits; 0x08 is OR-ed when Siemens found */
    bool     siemens_present;   /* Step 7 or WinCC registry value present */
    const char *computer_name;
    const char *domain_name;
    uint32_t ipv4[3];           /* interface addresses as 32-bit values */
} stux_host_report;

typedef struct stux_c2_response {
    uint32_t module_size;
    uint8_t  command;           /* 0 or 1 */
    const uint8_t *module;      /* points into the caller's plaintext buffer */
} stux_c2_response;

void   stux_xor_repeating(uint8_t *data, size_t length,
                          const uint8_t *key, size_t key_length);

/* Logical part 1 + part 2 payload, XOR-ed with 0xFF as described on p. 21. */
size_t stux_c2_build_payload(const stux_config *cfg, const stux_host_report *host,
                             uint8_t *out, size_t capacity);

/* Fixed 0x1e-byte packet header plus payload; only the payload is XOR-ed with
 * the 31-byte request key in this model (see docs/fidelity.md). */
size_t stux_c2_build_packet(const stux_config *cfg, const stux_host_report *host,
                            uint8_t *out, size_t capacity);

/* ASCII hex, uppercase, NUL-terminated.  Returns characters written excluding
 * the terminator, or 0 on insufficient space. */
size_t stux_c2_hex_encode(const uint8_t *data, size_t length,
                          char *out, size_t capacity);

/* Builds "http://host/url?data=<hex of packet>" without doing any I/O.
 * Fixed config strings must be terminated. When out has capacity, failure
 * leaves it empty. */
size_t stux_c2_build_query(const stux_config *cfg, unsigned server_index,
                           const stux_host_report *host,
                           char *out, size_t capacity);

/* Decrypts a server response into caller scratch space and returns a view.
 * Failure zeroes response. Short input leaves plain untouched. Other failures
 * may leave decoded scratch bytes in plain. */
bool   stux_c2_decode_response(const uint8_t *encoded, size_t encoded_length,
                               uint8_t *plain, size_t plain_capacity,
                               stux_c2_response *response);

/* Inverse helper for study and tests: [size LE32][command][module], then
 * XOR-ed with the response key. */
size_t stux_c2_build_response(uint8_t command, const uint8_t *module,
                              size_t module_length, uint8_t *encoded,
                              size_t capacity);

/* ------------------------------------------------------------------------- */
/* Catalog: exports, resources, load points, intercepted s7otbxdx exports     */
/* ------------------------------------------------------------------------- */

typedef struct stux_export_desc {
    unsigned id;
    const char *purpose;
} stux_export_desc;

typedef struct stux_resource_desc {
    unsigned id;
    const char *filename_or_use;
    const char *role;
    size_t size_march_2010;
} stux_resource_desc;

typedef struct stux_load_target {
    const char *process;
    const char *module;
    const char *note;
} stux_load_target;

extern const stux_export_desc   stux_exports[];
extern const size_t             stux_export_count;
extern const stux_resource_desc stux_resources[];
extern const size_t             stux_resource_count;
extern const stux_load_target   stux_load_targets[];
extern const size_t             stux_load_target_count;
extern const char *const        stux_s7_intercepted_exports[STUX_S7_INTERCEPTED_EXPORTS];

/* ------------------------------------------------------------------------- */
/* Windows rootkit filename filter and removable-drive model (pp. 24, 28-30)  */
/* ------------------------------------------------------------------------- */

typedef struct stux_usb_file_desc {
    const char *name;
    const char *nominal_size;
    const char *role;
} stux_usb_file_desc;

extern const stux_usb_file_desc stux_usb_files[];
extern const size_t             stux_usb_file_count;

/* True when MrxNet.sys / ~WTR4141.tmp would hide this directory entry. */
bool stux_rootkit_hides_file(const char *name, uint64_t size);

typedef struct stux_volume {
    uint64_t free_bytes;
    unsigned file_count;
    bool     recently_infected; /* caller's "just infected" condition */
} stux_volume;

/* Zero infection_start and usb_setup_deadline values disable their checks. */
bool stux_usb_should_infect(uint64_t now, const stux_config *cfg,
                            const stux_volume *volume);

/* ------------------------------------------------------------------------- */
/* PLC fingerprinting and sequence A/B                                        */
/* ------------------------------------------------------------------------- */

typedef enum stux_profile {
    STUX_PROFILE_NONE = 0,
    STUX_PROFILE_A,
    STUX_PROFILE_B
} stux_profile;

typedef enum stux_drive_vendor {
    STUX_DRIVE_UNKNOWN = 0,
    STUX_DRIVE_VACON,
    STUX_DRIVE_FARARO_PAYA
} stux_drive_vendor;

typedef struct stux_bytes_view {
    const uint8_t *data;
    size_t length;
} stux_bytes_view;

typedef struct stux_plc_fingerprint {
    bool     cp342_5_present;
    unsigned cp342_5_blocks;
    unsigned vacon_hits;
    unsigned fararo_paya_hits;
    unsigned profibus_hits;
    stux_profile profile;
} stux_plc_fingerprint;

void stux_plc_fingerprint_sdb(const stux_bytes_view *sdbs, size_t count,
                              stux_plc_fingerprint *out);

typedef struct stux_dp_record {
    uint16_t id;
    uint16_t index;
    uint32_t value;
    uint16_t status_word;
    int16_t  actual;
    uint16_t pd1_raw;
    double   pd1_hz;
    bool     fieldbus_control;
    bool     reverse;
    bool     in_normal_band;
} stux_dp_record;

typedef struct stux_dp_frame {
    unsigned record_size;
    unsigned records_seen;
    unsigned fieldbus_on_count;
    unsigned reverse_count;
    unsigned normal_frequency_count;
    bool     decihertz;
    stux_dp_record records[STUX_DP_RECORDS_PER_FRAME];
} stux_dp_frame;

/* The caller supplies the unit decision for a standalone record. Frame
 * parsing detects decihertz once and applies it to every record. */
bool stux_dp_parse_record(const uint8_t *record, size_t length,
                          bool decihertz, stux_dp_record *out);
bool stux_dp_parse_frame(const uint8_t *frame, size_t length,
                         unsigned record_size, stux_dp_frame *out);
bool stux_ab_in_normal_band(double hz);

typedef enum stux_ab_state {
    STUX_AB_STATE_0 = 0,
    STUX_AB_STATE_1 = 1,
    STUX_AB_STATE_2 = 2,
    STUX_AB_STATE_3 = 3,
    STUX_AB_STATE_4 = 4,
    STUX_AB_STATE_5 = 5
} stux_ab_state;

typedef struct stux_ab_burst {
    unsigned sequence;   /* 1 or 2 */
    bool     tail;       /* false = part a (state 3), true = part b (state 4) */
    unsigned frames;
    unsigned target_hz;  /* 0 = not stated for this profile and part */
} stux_ab_burst;

typedef struct stux_ab_machine {
    stux_profile profile;
    stux_ab_state state;
    uint64_t events;
    uint64_t total_minutes;
    uint64_t state_minutes;
    unsigned sequence;          /* next/current attack sequence: 1 or 2 */
    unsigned cycles_completed;
    bool error_latched;
    bool original_ob_suspended; /* true in states 3 and 4 */
} stux_ab_machine;

/* A and B are the active profiles.  NONE keeps the machine idle. */
void stux_ab_init(stux_ab_machine *machine, stux_profile profile);
/* True means this call emitted a burst. A NULL out discards it. Otherwise
 * out is zeroed when no burst is emitted. */
bool stux_ab_minute(stux_ab_machine *machine,
                    unsigned valid_events_this_minute, stux_ab_burst *out);
/* Synchronisation only starts from states 0 or 1. False leaves the machine
 * unchanged and zeroes a non-NULL out. */
bool stux_ab_sync_now(stux_ab_machine *machine, stux_ab_burst *out);
void stux_ab_latch_error(stux_ab_machine *machine);
unsigned stux_ab_frame_count(stux_profile profile, unsigned sequence, bool tail);
unsigned stux_ab_target_hz(stux_profile profile, unsigned sequence, bool tail);
const char *stux_profile_name(stux_profile profile);
const char *stux_ab_state_name(stux_ab_state state);

/* ------------------------------------------------------------------------- */
/* Sequence C for S7-417 (dossier pp. 45-47)                                  */
/* ------------------------------------------------------------------------- */

typedef struct stux_sequence_c_cluster {
    unsigned cluster;
    unsigned first_peripheral;
    unsigned peripheral_count;
    unsigned affected_count;
} stux_sequence_c_cluster;

extern const stux_sequence_c_cluster stux_sequence_c_clusters[STUX_SEQ_C_CLUSTERS];

typedef struct stux_sequence_c_activity {
    uint32_t active_seconds[STUX_SEQ_C_GROUPS];
} stux_sequence_c_activity;

bool stux_sequence_c_ready(const stux_sequence_c_activity *activity);

/* Selects affected_count serial peripherals cyclically, starting at start
 * within the cluster.  Returns the number marked.  start may be any offset;
 * the original pseudo-random generator is not published. */
unsigned stux_sequence_c_select(unsigned cluster, unsigned start,
                                bool selected[STUX_SEQ_C_PERIPHERALS]);

typedef struct stux_sequence_c_install {
    bool db8061_created;
    bool ob1_modified;
    bool sdb0_record_inserted;
    bool sdb0_timestamp_incremented;
    bool sdb4_timestamp_updated;
    bool ob80_present_or_created;
    bool accidental_db8061_edit;
    const char *reason;
} stux_sequence_c_install;

void stux_sequence_c_failed_install(stux_sequence_c_install *out);

/* ------------------------------------------------------------------------- */
/* Fake s7otbxdx.dll: block visibility and write interception                 */
/* ------------------------------------------------------------------------- */

typedef enum stux_block_kind {
    STUX_BLK_OB = 0,
    STUX_BLK_FC,
    STUX_BLK_DB,
    STUX_BLK_SDB
} stux_block_kind;

typedef struct stux_plc_block {
    stux_block_kind kind;
    unsigned number;
    char name[24];
    bool present;
    bool hidden;            /* omitted from findfirst/findnext */
    bool stuxnet;           /* belongs to the injected sequence */
    bool infected_ob;       /* OB1/OB35 carry a prepended Stuxnet stub */
    bool clean_dp_recv_alias; /* FC1869: saved original DP_RECV */
    bool is_dp_recv;        /* the live, replaced DP_RECV block */
} stux_plc_block;

#define STUX_PLC_MAX_BLOCKS 96u

typedef struct stux_plc {
    stux_plc_block blocks[STUX_PLC_MAX_BLOCKS];
    size_t count;
    bool rootkit_active;
    bool dp_recv_write_seen;
} stux_plc;

typedef enum stux_read_result {
    STUX_READ_OK = 0,
    STUX_READ_OK_CLEANED_ON_THE_FLY,
    STUX_READ_OK_ORIGINAL_DP_RECV,
    STUX_READ_ERROR_HIDDEN,
    STUX_READ_NOT_FOUND
} stux_read_result;

typedef enum stux_write_result {
    STUX_WRITE_OK = 0,
    STUX_WRITE_OK_REINFECTED_OB,
    STUX_WRITE_OK_REDIRECTED_TO_FC1869,
    STUX_WRITE_ERROR_DP_RECV_ALREADY_WRITTEN,
    STUX_WRITE_NOT_FOUND,
    STUX_WRITE_FULL,
    STUX_WRITE_HIDDEN_INTERCEPTED /* exact external status is unknown */
} stux_write_result;

void stux_plc_init(stux_plc *plc);
bool stux_plc_infect_ab(stux_plc *plc, stux_profile profile);

/* backing_block identifies the stored record, not a cleaned byte copy. */
stux_read_result  stux_s7blk_read(const stux_plc *plc, const char *name,
                                  const stux_plc_block **backing_block);
stux_write_result stux_s7blk_write(stux_plc *plc, const char *name);
size_t            stux_s7blk_enumerate(const stux_plc *plc,
                                       const char *names[], size_t capacity);

#ifdef __cplusplus
}
#endif

#endif /* STUXNET_STUDY_H */
