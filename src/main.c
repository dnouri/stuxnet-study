/*
 * main.c -- a small, I/O-free simulator front end for the study copy.
 *
 * Every command only computes and prints to stdout (with error diagnostics on
 * stderr).  There is no network access, no registry access, no file creation,
 * and no exploit code.
 */
#include "stuxnet.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_help(void)
{
    puts("stuxnet-study -- a readable, portable model of Stuxnet's logic");
    puts("");
    puts("Usage: stuxnet-study <command> [options]");
    puts("");
    puts("  exports                 list the main DLL's reported exports");
    puts("  resources               list the reported embedded resources");
    puts("  usb                     show the USB manifest and hiding rules");
    puts("  sequence-ab [A|B] [days]");
    puts("                          simulate the S7-315 state machine");
    puts("                          (default profile A, 50 days, 60 events/min)");
    puts("  sequence-c              show the unfinished S7-417 sequence");
    puts("  c2                      encode a sample report and response");
    puts("  help                    this text");
    puts("");
    puts("The model is a teaching reconstruction from public analyses, chiefly");
    puts("Symantec's W32.Stuxnet Dossier v1.4.  It is not executable malware.");
}

static int cmd_exports(void)
{
    puts("Main DLL exports reported in the dossier (pp. 12, 50-51):");
    for (size_t i = 0; i < stux_export_count; ++i) {
        printf("  export %-2u  %s\n",
               stux_exports[i].id, stux_exports[i].purpose);
    }
    return 0;
}

static int cmd_resources(void)
{
    puts("Embedded resources (March 2010 variant; dossier Table 8):");
    printf("  %-4s  %-30s  %9s  %s\n", "id", "file / use", "bytes", "role");
    for (size_t i = 0; i < stux_resource_count; ++i) {
        const stux_resource_desc *r = &stux_resources[i];
        printf("  %-4u  %-30s  %9zu  %s\n",
               r->id, r->filename_or_use, r->size_march_2010, r->role);
    }
    puts("");
    puts("Note: the dossier disagrees about whether resource 201 is MrxCls or");
    puts("MrxNet.  This study uses 201 = MrxCls.sys and 242 = MrxNet.sys,");
    puts("following Table 12; see docs/fidelity.md.");
    return 0;
}

static int cmd_usb(void)
{
    static const struct {
        const char *name;
        uint64_t size;
    } sample[] = {
        { "~WTR4132.tmp", 500000u },
        { "~WTR4141.tmp", 25720u },
        { "Copy of Shortcut to.lnk", 4171u },
        { "plant-notes.txt", 2048u },
        { "~WTR4133.tmp", 25720u }
    };
    stux_config cfg;
    stux_volume volume;
    uint64_t now;
    uint64_t start;

    puts("Files Stuxnet copies to a suitable removable drive:");
    for (size_t i = 0; i < stux_usb_file_count; ++i) {
        const stux_usb_file_desc *f = &stux_usb_files[i];
        printf("  %-46s %-12s %s\n", f->name, f->nominal_size, f->role);
    }
    puts("");
    puts("Directory listing with the MrxNet/~WTR4141 filter applied:");
    for (size_t i = 0; i < sizeof(sample) / sizeof(sample[0]); ++i) {
        const bool hidden = stux_rootkit_hides_file(sample[i].name,
                                                    sample[i].size);
        printf("  [%-6s] %-46s (%" PRIu64 " bytes)\n",
               hidden ? "hidden" : "shown", sample[i].name, sample[i].size);
    }
    puts("");
    puts("Filter rule: .lnk of 4,171 bytes, or ~WTRdddd.TMP in [4 KiB, 8 MiB]");
    puts("with sum(digits) divisible by 10.  ~WTR4133 fails the digit sum.");

    stux_config_defaults(&cfg);
    now = stux_filetime_from_ymd(2010u, 9u, 1u, 12u, 0u, 0u);
    start = stux_filetime_from_ymd(2010u, 8u, 25u, 12u, 0u, 0u);
    cfg.infection_start = start;
    volume.free_bytes = 50u * 1024u * 1024u;
    volume.file_count = 12u;
    volume.recently_infected = false;
    printf("\nEligibility example (2010-09-01, 7 days after infection): %s\n",
           stux_usb_should_infect(now, &cfg, &volume)
               ? "copy to drive"
               : "skip");
    volume.recently_infected = true;
    printf("Same drive marked 'just infected':                          %s\n",
           stux_usb_should_infect(now, &cfg, &volume)
               ? "copy to drive"
               : "skip");
    volume.recently_infected = false;
    volume.free_bytes = 4u * 1024u * 1024u;
    printf("Same drive with only 4 MiB free:                           %s\n",
           stux_usb_should_infect(now, &cfg, &volume)
               ? "copy to drive"
               : "skip");
    puts("The hard stop is 24 June 2012, with a 21-day infection-age limit.");
    return 0;
}

static bool parse_profile(const char *text, stux_profile *profile)
{
    if (text == NULL || profile == NULL || text[0] == '\0' ||
        text[1] != '\0') {
        return false;
    }
    if (text[0] == 'A' || text[0] == 'a') {
        *profile = STUX_PROFILE_A;
        return true;
    }
    if (text[0] == 'B' || text[0] == 'b') {
        *profile = STUX_PROFILE_B;
        return true;
    }
    return false;
}

static void stamp_minutes(uint64_t minutes, char *out, size_t capacity)
{
    const uint64_t day = minutes / 1440u;
    const unsigned rem = (unsigned)(minutes % 1440u);

    (void)snprintf(out, capacity, "day %" PRIu64 ", %02u:%02u",
                   day, rem / 60u, rem % 60u);
}

static int cmd_sequence_ab(const char *profile_arg, const char *days_arg)
{
    stux_profile profile = STUX_PROFILE_A;
    unsigned long days = 50ul;
    uint64_t total_minutes;
    stux_ab_machine machine;

    if (profile_arg != NULL && !parse_profile(profile_arg, &profile)) {
        fprintf(stderr, "sequence-ab: profile must be A or B\n");
        return 2;
    }
    if (days_arg != NULL) {
        char *end = NULL;
        days = strtoul(days_arg, &end, 10);
        if (end == days_arg || *end != '\0' || days < 1ul || days > 3650ul) {
            fprintf(stderr, "sequence-ab: days must be 1..3650\n");
            return 2;
        }
    }

    stux_ab_init(&machine, profile);
    total_minutes = (uint64_t)days * 1440u;
    printf("Sequence %s, %lu simulated day(s), 60 valid events per minute\n",
           stux_profile_name(profile), days);
    printf("Initial state: %s; counter = %" PRIu64 "\n",
           stux_ab_state_name(machine.state), machine.events);
    puts("");

    for (uint64_t minute = 1u; minute <= total_minutes; ++minute) {
        const stux_ab_state before = machine.state;
        stux_ab_burst burst;
        char stamp[64];

        const bool emitted =
            stux_ab_minute(&machine, STUX_AB_EVENT_CAP_PER_MINUTE, &burst);
        stamp_minutes(machine.total_minutes, stamp, sizeof(stamp));

        if (machine.state != before) {
            if (before == STUX_AB_STATE_3 &&
                machine.state == STUX_AB_STATE_1) {
                printf("  [%s] state 3 -> 4 -> 5 -> 1 (counter reset, next "
                       "sequence %u)\n", stamp, machine.sequence);
            } else if (before == STUX_AB_STATE_3 &&
                       machine.state == STUX_AB_STATE_0) {
                printf("  [%s] state 3 -> 4 -> 5 -> 0 (error; 5 h timer)\n",
                       stamp);
            } else {
                printf("  [%s] state %s -> %s\n", stamp,
                       stux_ab_state_name(before),
                       stux_ab_state_name(machine.state));
            }
        }
        if (emitted) {
            printf("  [%s] send burst %u%c: %u frames",
                   stamp, burst.sequence, burst.tail ? 'b' : 'a',
                   burst.frames);
            if (burst.target_hz != 0u) {
                printf("; target %u Hz", burst.target_hz);
            } else {
                printf("; target not stated for this profile and burst");
            }
            putchar('\n');
        }
    }

    puts("");
    printf("End: state %s; sequence %u; cycles completed %u; "
           "counter %" PRIu64 "\n",
           stux_ab_state_name(machine.state), machine.sequence,
           machine.cycles_completed, machine.events);
    printf("Arithmetic check: first threshold takes %" PRIu64
           " minutes (~%.2f days) at 60/min.\n",
           (STUX_AB_EVENT_THRESHOLD - STUX_AB_EVENT_START + 59u) / 60u,
           (double)((STUX_AB_EVENT_THRESHOLD - STUX_AB_EVENT_START + 59u) / 60u)
               / 1440.0);
    printf("After reset to 0 the same threshold takes %" PRIu64
           " minutes (~%.2f days).\n",
           (STUX_AB_EVENT_THRESHOLD + 59u) / 60u,
           (double)((STUX_AB_EVENT_THRESHOLD + 59u) / 60u) / 1440.0);
    puts("State 4 (short tail burst) is instantaneous in this model.");
    return 0;
}

static int cmd_sequence_c(void)
{
    bool selected[STUX_SEQ_C_PERIPHERALS];
    unsigned total = 0;
    stux_sequence_c_activity activity;
    stux_sequence_c_install install;
    char ready_text[8];

    puts("Sequence C cluster table (six groups of 164 peripherals):");
    printf("  %-7s  %-14s  %-9s  %s\n",
           "cluster", "peripherals", "count", "affected");
    for (unsigned i = 0; i < STUX_SEQ_C_CLUSTERS; ++i) {
        const stux_sequence_c_cluster *c = &stux_sequence_c_clusters[i];
        printf("  %-7u  %3u..%-10u  %-9u  %u\n",
               c->cluster, c->first_peripheral,
               c->first_peripheral + c->peripheral_count - 1u,
               c->peripheral_count, c->affected_count);
    }

    memset(selected, 0, sizeof(selected));
    for (unsigned i = 0; i < STUX_SEQ_C_CLUSTERS; ++i) {
        total += stux_sequence_c_select(i, 0u, selected);
    }
    printf("  Total affected across all clusters: %u of %u (dossier: 110)\n",
           total, STUX_SEQ_C_PERIPHERALS);

    /* The dossier's worked example: cluster 4, eight peripherals 14..21,
     * six affected, selected starting at 20. */
    memset(selected, 0, sizeof(selected));
    (void)stux_sequence_c_select(4u, 6u, selected);
    printf("  Worked example, cluster 4 starting at peripheral 20: ");
    for (unsigned i = 0; i < STUX_SEQ_C_PERIPHERALS; ++i) {
        if (selected[i]) {
            printf("%u ", i);
        }
    }
    puts("(selected set, sorted; dossier cyclic order: 20, 21, 14, 15, 16, 17)");

    for (unsigned i = 0; i < STUX_SEQ_C_GROUPS; ++i) {
        activity.active_seconds[i] = 10u * STUX_SECONDS_PER_DAY;
    }
    (void)snprintf(ready_text, sizeof(ready_text), "%s",
                   stux_sequence_c_ready(&activity) ? "yes" : "no");
    printf("\nReadiness: six groups at 10 days each -> %s\n", ready_text);
    activity.active_seconds[0] = 36u * STUX_SECONDS_PER_DAY;
    printf("One group at 36 days, rest at 10 days -> %s\n",
           stux_sequence_c_ready(&activity) ? "yes" : "no");

    stux_sequence_c_failed_install(&install);
    puts("\nFailed injection as described in the dossier:");
    printf("  DB8061 created: %s; OB1 modified: %s\n",
           install.db8061_created ? "yes" : "no",
           install.ob1_modified ? "yes" : "no");
    printf("  SDB0/SDB4 touched: %s/%s; OB80 present: %s\n",
           install.sdb0_timestamp_incremented ? "yes" : "no",
           install.sdb4_timestamp_updated ? "yes" : "no",
           install.ob80_present_or_created ? "yes" : "no");
    printf("  Reason: %s\n", install.reason);
    puts("Reported blocks include FC6055-FC6084 and DB8062-DB8063 (32 static).");
    puts("DB8061 and DB8064-DB8070 bring the intended total to 40.");
    return 0;
}

static int cmd_c2(void)
{
    stux_config cfg;
    stux_host_report host = { 0 };
    char query[STUX_C2_STUDY_QUERY_MAX];
    uint8_t response[64];
    uint8_t plain[64];
    uint8_t module[] = { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00 };
    stux_c2_response decoded;
    size_t n;

    stux_config_defaults(&cfg);
    memcpy(cfg.c2_host_1, "c2-a.invalid", sizeof("c2-a.invalid"));
    memcpy(cfg.c2_host_2, "c2-b.invalid", sizeof("c2-b.invalid"));
    cfg.sequence_id = 0x12345678u;
    cfg.field_14 = 1u;
    cfg.report_source = 0x11223344u;
    memcpy(cfg.s7p_path, "c:\\a\\1.zip:\\proj.s7p",
           sizeof("c:\\a\\1.zip:\\proj.s7p"));

    host.os_major = 5u;
    host.os_minor = 1u;
    host.os_sp_major = 3u;
    host.suite_mask = 0x0100u;
    host.siemens_present = true;
    host.computer_name = "SLIDE-7";
    host.domain_name = "PLANT";
    host.ipv4[0] = stux_ipv4_from_octets(192u, 168u, 10u, 20u);

    puts("Demonstration hosts are reserved .invalid names; no request is sent.");
    n = stux_c2_build_query(&cfg, 0u, &host, query, sizeof(query));
    if (n == 0u) {
        fputs("c2: sample query did not fit\n", stderr);
        return 1;
    }
    puts("Sample report (payload XOR 0xFF, payload XOR 31-byte key, then hex):");
    puts(query);
    puts("");

    n = stux_c2_build_response(1u, module, sizeof(module),
                               response, sizeof(response));
    if (n == 0u ||
        !stux_c2_decode_response(response, n, plain, sizeof(plain), &decoded)) {
        fputs("c2: response round trip failed\n", stderr);
        return 1;
    }
    printf("Sample response decoded: command=%u, module_size=%" PRIu32
           ", first byte=0x%02X\n",
           decoded.command, decoded.module_size, decoded.module[0]);
    puts("The 0x1e-byte fixed header is zero-filled where the dossier says");
    puts("'unknown'; only the payload region is XOR-ed in this model.");
    return 0;
}

int main(int argc, char **argv)
{
    const char *command;

    if (argc < 2) {
        print_help();
        return 0;
    }
    command = argv[1];

    if (strcmp(command, "help") == 0 || strcmp(command, "--help") == 0 ||
        strcmp(command, "-h") == 0) {
        print_help();
        return 0;
    }
    if (strcmp(command, "exports") == 0) {
        return cmd_exports();
    }
    if (strcmp(command, "resources") == 0) {
        return cmd_resources();
    }
    if (strcmp(command, "usb") == 0) {
        return cmd_usb();
    }
    if (strcmp(command, "sequence-ab") == 0) {
        return cmd_sequence_ab(argc > 2 ? argv[2] : NULL,
                               argc > 3 ? argv[3] : NULL);
    }
    if (strcmp(command, "sequence-c") == 0) {
        return cmd_sequence_c();
    }
    if (strcmp(command, "c2") == 0) {
        return cmd_c2();
    }

    fprintf(stderr, "unknown command: %s\n", command);
    print_help();
    return 2;
}
