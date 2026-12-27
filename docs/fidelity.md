# Fidelity ledger

A reconstruction should be judged by what it claims, not by how confident it
sounds. This ledger separates four kinds of statement:

- **[REPORTED]** — printed in the cited source with the value or rule given.
- **[RECONSTRUCTED]** — a modelling choice needed to make the reported facts
  into executable C. The source may leave the details unstated.
- **[UNKNOWN]** — not published, or published as unknown. The code leaves a
  placeholder rather than inventing a value.
- **[CONFLICT]** — the sources, or two sections of the same source, disagree.

The primary reference is Symantec's **W32.Stuxnet Dossier v1.4**; page
numbers below refer to that document. Secondary references are listed in
`sources.md`.

---

## 1. Scope

| Statement | Status | Where |
| --- | --- | --- |
| This project is an independent reconstruction and does not use original Stuxnet source code | Project scope, not a claim about every possible source | whole repository |
| This model is a user-space, I/O-free teaching representation, not a Windows worm or a binary clone | [RECONSTRUCTED] | whole repository |
| The original used four Windows zero-days, two compromised code-signing certificates, a Windows rootkit and a PLC rootkit | [REPORTED] | dossier pp. 2, 16–20, 24, 53–55 |

The model deliberately does **not** implement exploits, drivers, API hooking,
PE packing, real MC7 bytecode or network transports. It models the logic
that the dossier explains in prose and tables.

---

## 2. Configuration block

| Statement | Status | Where |
| --- | --- | --- |
| Fields and offsets used in `config.c` (`+0x10`, `+0x6c`, `+0x70`, `+0x78`, `+0x80`, `+0x84`, `+0x8c`, `+0x9c`, `+0xa4`, `+0xc8`, `+0xcc`, `+0x14c`, `+0x1cc`, `+0x24c`, `+0x2cc`, `+0x34c`, `+0x418`) | [REPORTED] | Appendix A, pp. 56–57 |
| Report field `+0x14` | [REPORTED] | p. 21, not Appendix A |
| Initial configuration block is described as 744 bytes, yet the published offsets extend beyond that and the block is said to grow with a computer-description block | [CONFLICT] | pp. 15, 56–57 |
| `stux_config_write` uses a 0x700-byte study buffer and zeroes undocumented gaps | [RECONSTRUCTED] | `config.c` |
| Unterminated partial strings keep their defaults; full fixed fields are truncated to 127 bytes plus a terminator | [RECONSTRUCTED] parsing rule | `config.c` |
| Default good domains `windowsupdate.com`, `msn.com` and C&C hosts `www[.]mypremierfutbol[.]com`, `www[.]todaysfutbol[.]com`; URL `index.php` | [REPORTED]; Appendix A prints the good domains without `www.`, while p. 22 prose prints them with `www.` | pp. 21–22, 56 |
| USB defaults: three files and stop date 24 June 2012; the source prints `5MB` on p. 29 and `5Mb` on p. 56, which the model interprets as 5 MiB | [REPORTED] values and notation; [RECONSTRUCTED] binary-unit conversion | pp. 29–30, 56 |
| Appendix A partially describes `+0x6c`, `+0x70`, and the `+0x78` timestamp, but does not specify their full interaction with the prose checks | [REPORTED] descriptions; [UNKNOWN] complete combination | p. 56; `usb.c` stores the fields without interpreting them |
| `usb_infect_before` at `+0x78` defaults to zero, while the published 24 June 2012 deadline applies only to `+0x8c` | [RECONSTRUCTED] unset default | `config.c`; no shared default is printed |
| `stux_usb_should_infect` uses `cfg->infection_start`, treats zero timestamps as disabled checks, and implements a simplified conjunction of the other prose conditions | [RECONSTRUCTED] | `usb.c`; the flag and `+0x78` refinement is outside the model |
| `field_14` and `report_source` are passed through as opaque values; their meaning is unknown | [UNKNOWN] | dossier pp. 21, 56 |

The byte order used for fields is little-endian, as in the x86 samples and
the dossier's `DWORD`/`QWORD` notation. The helper `stux_filetime_from_ymd`
uses the standard Windows FILETIME epoch (1601-01-01 UTC).

---

## 3. Command and control

| Statement | Status | Where |
| --- | --- | --- |
| Report part 1 header, offsets, flags, computer and domain strings; part 2 IP dwords, config dword and `.s7p` path | [REPORTED] fields; the Siemens `0x08` mask is a [RECONSTRUCTED] one-based reading of "4th bit" | pp. 21–22 |
| The Siemens `0x08` reading and the StatusWord `0x0400` reading use different ordinal-bit conventions | [CONFLICT] or [UNKNOWN]; Table 6 numbers bits from zero, so the dossier does not settle the "4th bit" reading | pp. 21, 43–44 |
| Part 1 is 18 fixed bytes followed by two NUL-terminated strings; byte at +5 holds part-1 length | [REPORTED] for fields; [RECONSTRUCTED] for computing the length and concatenation | p. 21 |
| Payload is XOR-ed with `0xFF` | [REPORTED] | p. 21 |
| Request key (31 bytes) and response key (31 bytes) | [REPORTED] | p. 22 |
| Packet header begins with dword 1, a clsid, six bytes, IP and payload at `0x1e` | [REPORTED] | p. 22 |
| Byte order of IP dwords | [RECONSTRUCTED] little-endian DWORD; `stux_ipv4_from_octets` makes the fixture octets explicit | `c2.c` |
| Contents of the clsid and six "unknown" bytes | [UNKNOWN]; zero-filled | p. 22 |
| Exactly which bytes the `data=` parameter hex-encodes | [CONFLICT]/[UNKNOWN]; this model hex-encodes the full packet after XORing the payload region, and documents that reading | p. 22 |
| Server response is `[size dword][command 0/1][module]`, XOR-ed with the 31-byte response key | [REPORTED] fields; [RECONSTRUCTED] little-endian size | p. 22 |
| The response can load a module in the current process or a separate process via RPC | [REPORTED] possibilities; [UNKNOWN] numeric mapping | p. 22; not simulated |

**Why this reading?** The dossier says "the payload is then XOR-ed ... the
result is hexified." It does not state whether the 30 fixed header bytes are
inside the `data=` string or separate. `stux_c2_build_query` builds a packet
with the header intact and hex-encodes the whole packet, while applying the
31-byte key only to the payload region. This is a choice, not a claim. The
raw payload builder, key and response parser are separate functions so a
reader can test another reading without rewriting the module.

The report is modelled as a structure assembled at run time; the original
writes into a buffer passed through its export/injection plumbing. The
logical bytes match the published tables; the plumbing does not.

---

## 4. Rootkit, USB and load point

| Statement | Status | Where |
| --- | --- | --- |
| Hide `.lnk` of exactly 4,171 bytes; hide `~WTR[four digits].TMP` between the source's `4Kb` and `8Mb` when the digits sum to a multiple of 10 | [REPORTED] names and rule; unit conversion is reconstructed below | p. 24 |
| The same two rules are applied in user mode by `~WTR4141.tmp` and in kernel mode by `mrxnet.sys` | [REPORTED] | pp. 24, 30 |
| The source prints `4Kb` and `8Mb`; the model interprets them as 4 KiB and 8 MiB and includes both endpoints | [RECONSTRUCTED] binary-unit conversion and inclusive endpoints | p. 24; `rootkit.c` |
| Hidden/tmp file names: four `Copy of ... Shortcut to.lnk` names, `~WTR4132.tmp`, `~WTR4141.tmp` | [REPORTED] | pp. 24, 29–30 |
| `~WTR4141.tmp` is 25,720 bytes (resource 241); LNK template is 4,171 bytes (resource 240) | [REPORTED] | pp. 30, 53 |
| `~WTR4132.tmp` is approximately `500Kb` in source notation | [REPORTED] approximate value; the model preserves `~500Kb` without assigning a binary multiplier | p. 29 |
| USB suitability prose includes a configuration-flag check, infection age below 21 days, the source's `5MB` free-space threshold on p. 29, at least three files, and no recent infection | [REPORTED]; the model's 5 MiB conversion and simplified predicate are reconstructed | pp. 29–30; separate setup-deadline check |
| A drive's files are removed after it has infected three computers | [REPORTED] | p. 29; not modelled |
| Load-point targets and modules (`services.exe`, `S7tgtopx.exe`, `CCProjectMgr.exe` → `oem7A.PNF`; `explorer.exe` → `oem7m.PNF`) | [REPORTED] | p. 20 |
| The model uses resource 201 = `mrxcls.sys` and 242 = `mrxnet.sys` | [CONFLICT]; this follows the Table 12 filenames, not a conflict-free source | see below |

### The 201/242 contradiction

The dossier is not internally consistent about the two driver resources:

- Table 4 (p. 13) calls 201 the "MrxNet.sys load driver" and 242 the
  "MRxnet.sys rootkit driver", so both rows there name a MrxNet/MRxnet
  variant.
- Export 16 on p. 18 maps resource 201 to `Mrxnet.sys` and 242 to
  `Mrxcls.sys`.
- The Load Point section (p. 20) says resource 242 is `MrxCls.sys`; the
  Rootkit section (p. 24) says resource 201 is `MrxNet.sys`.
- Resource descriptions on pp. 51–52 again call 201 the rootkit driver and
  242 the rootkit file.
- Table 12 on p. 54 lists 201 as `mrxcls.sys` and 242 as `mrxnet.sys`, but
  calls both entries rootkit files.

`catalog.c` follows **201 = mrxcls.sys, 242 = mrxnet.sys**, the filenames in
Table 12. The service names in the Load Point and Rootkit sections also pair
`MRxCls` with `mrxcls.sys` and `MRxNet` with `mrxnet.sys`. The sizes in the
catalog come from Table 8 for the March 2010 variant. The conflict remains
part of the evidence rather than something this model can settle.

---

## 5. PLC fingerprint and DP_RECV records

| Statement | Status | Where |
| --- | --- | --- |
| Target CPU is 6ES7-315-2 | [REPORTED] | p. 38 |
| SDB dword at offset `0x50` equals `0x0100CB2C` (CP 342-5) | [REPORTED] | p. 39 |
| Count of `0x7050` and `0x9500` values must be ≥ 33 | [REPORTED] | p. 39 |
| More Vacon (`0x9500`) → sequence A; more Fararo Paya (`0x7050`) → sequence B | [REPORTED] | p. 39 |
| A tie between the two counts | [UNKNOWN]; model returns none | `sequence_ab.c` |
| SDBs are parsed, but the exact record-walk alignment is not published | [RECONSTRUCTED] aligned little-endian words across each block | `sequence_ab.c` |
| DP_RECV frames hold 31 records of 28 or 32 bytes; StatusWord at 8, ACT at 10, PD1 at 12 | [REPORTED] layout | pp. 41–43 |
| The fieldbus mask is `0x0400`, interpreting "tenth bit" as zero-based bit 10 | [RECONSTRUCTED]; the dossier does not print a mask or numbering convention | p. 43; `sequence_ab.c` |
| SDB marker bytes are `2C CB 00 01` at `0x50`, consistent with the little-endian dword `0x0100CB2C` | [REPORTED] byte sequence in the Symantec PLC infection article; scan alignment remains [RECONSTRUCTED] | secondary article; `sequence_ab.c` |
| DP record fields are decoded as little-endian fixture bytes | [RECONSTRUCTED]; the original in-memory byte order is not stated | `sequence_ab.c` |
| A raw PD1 above 1210 selects decihertz and all frequency values are divided by 10 | [REPORTED] rule; [RECONSTRUCTED] application independently to each frame rather than a persistent system mode | pp. 41, 44; `stux_dp_parse_frame` |
| Standalone record parsing takes an explicit `decihertz` argument | [RECONSTRUCTED] API contract; no second per-record inference is made | `stux_dp_parse_record` |
| Exact "simple criteria" counting a record as an event | [RECONSTRUCTED] fieldbus bit set and normalised PD1 in [807, 1210] | `sequence_ab.c` |
| Record `ID`, `INDEX`, `VALUE` are preserved in the parsed struct | [REPORTED] layout; parsing is [RECONSTRUCTED] | p. 43 |

The parser and counter do not invent a sampling relationship. One frame has
31 records. `stux_ab_minute` accepts an independently aggregated count and
accepts `min(N, 60)` for that simulated minute. The dossier describes up to
six communications modules on p. 41 and a possible pre-cap count of 186 on
p. 42.
The CLI supplies 60 directly rather than deriving it from one parsed frame.

---

## 6. Sequence A/B state machine

| Statement | Status | Where |
| --- | --- | --- |
| Initial counter 1,187,136; threshold 2,299,104; cap 60 events/min | [REPORTED] | pp. 41–42 |
| Normal state path 1 → 2 → 3 → 4 → 5 → 1 | [REPORTED] | pp. 41–44 |
| State 0 has a 5-hour timer | [REPORTED] | pp. 41, 43 |
| State 2 lasts 2 hours | [REPORTED] | pp. 41–42 |
| State 3 lasts 15 minutes for sequence 1 and 50 minutes for sequence 2 | [REPORTED] | p. 43 |
| Burst frame counts for A and B | [REPORTED] | pp. 42–43 |
| Burst frequencies: A sequence 1a = 1410 Hz, 2a = 2 Hz, 2b = 1064 Hz | [REPORTED] | p. 43 |
| A's 1b end frequency and B-specific target-frequency narrative | [UNKNOWN]; the function returns 0 for A's 1b and every B query | `sequence_ab.c`; Appendix C parameter tables are not treated as an equivalent narrative |
| Original OB1/OB35 execution is suspended during states 3 and 4 | [REPORTED] | p. 43 |
| DB890 synchronisation can short-circuit states 0/1 to state 3 | [REPORTED] | pp. 41, 43 |
| Error path enters state 0 with a 5-hour timer; OB1 execution over 13 seconds is a typical error | [REPORTED] | pp. 41–43 |
| State 3→4 waits 15/50 min; how long state 4 itself lasts | [UNKNOWN]; model resolves 4→5 immediately | `sequence_ab.c` |
| After state 5 the counter is reset and later cycles take about 26.6 days | [REPORTED] | pp. 43–44 |
| The reset value is 0, inferred from the 26.6-day figure; a whole-minute model needs `ceil(2,299,104 / 60) = 38,319` minutes | [RECONSTRUCTED] | `finish_cycle` |
| A cycle alternates sequence 1 and sequence 2 | [REPORTED] narrative timeline, pp. 43–45 | `sequence_ab.c` |
| Burst observations are returned by the transition call rather than retained in a queue | [RECONSTRUCTED] API choice | `stux_ab_minute`, `stux_ab_sync_now` |
| `DW#16#DEADF007` is the OB1/OB35 short-circuit marker | [REPORTED] | pp. 40, 49 |

Two small timing compressions are deliberate: a threshold crossing is
processed at the end of that simulated minute, and state 4 is not held for a
separate minute because the dossier gives no duration for it. Neither
changes the 12.87/26.61-day arithmetic.

The dossier's own cycle narrative states "12.8 days" on p. 42. Direct
division of the printed integers gives exactly
12.87 days before whole-minute rounding. The code uses the integers and
ceiling division, so the source's 12.8 is a discrepancy to preserve rather
than a conventional rounding error.

---

## 7. Sequence C

| Statement | Status | Where |
| --- | --- | --- |
| Target 6ES7-417; unfinished | [REPORTED] | p. 45 |
| Six groups of 164 peripherals; all active ≥ 3 days; total > 297 days or one group > 35 days | [REPORTED] | p. 47 |
| 15 clusters with the affected counts in `sequence_c.c`; 110 of 164 affected | [REPORTED] | p. 47, Table 7 |
| Affected peripherals are consecutive cyclically from a pseudo-random starting point within a cluster | [REPORTED] example (cluster 4 → 20, 21, 14, 15, 16, 17) | p. 47 |
| The pseudo-random generator itself | [UNKNOWN]; `stux_sequence_c_select` takes the start offset as a parameter | `sequence_c.c` |
| If sabotage of one peripheral fails, the next peripheral is selected | [REPORTED]; not modelled | p. 47 |
| State 1 records 7 DBs × 3 sub-blocks = 21 snapshots at 1 s intervals | [REPORTED] | p. 47 |
| State 3 has a two-minute break; state 5→6 takes 2 min 53 s; state 6 lasts 6 min 58 s; > 7 s between OB1 calls resets | [REPORTED] | p. 47 |
| Missing DLL function throws; DB8061 is never created; OB1 is never modified | [REPORTED] | pp. 45–46 |
| The DLL writes sequence C blocks, inserts a 10-byte record in SDB0, increments its timestamp and replicates it to SDB4, and creates OB80 if absent | [REPORTED] | p. 46 |
| Blocks include FC6055–FC6084, DB8062–DB8063, DB8064–DB8070; 30 FCs plus two static DBs give 32, and DB8061 plus seven dynamic DBs bring the intended total to 40 | [REPORTED] counts with [RECONSTRUCTED] reconciliation using secondary identifiers | pp. 45–47; Symantec blog |
| After SDB7 write, three bytes in a coincidental DB8061 are modified | [REPORTED] conditional | p. 46; `accidental_db8061_edit` defaults to false |
| Readiness is checked in seconds in the model, translating days with 86,400 s/day | [RECONSTRUCTED] | `sequence_c.c` |

The reported waits are thresholds for starting the attack, not a promise that
every sequence-C installation ran for exactly 35 days. The code checks the
published inequalities without extrapolating from them. The sum branch is
mathematically redundant under the six-group rule because any sum above 297
days requires at least one group above 35 days. The model preserves the
published formula so readers can compare it directly with p. 47.

---

## 8. The fake `s7otbxdx.dll`

| Statement | Status | Where |
| --- | --- | --- |
| Original DLL renamed `s7otbxsx.dll`; fake placed at `s7otbxdx.dll` | [REPORTED] | p. 37 |
| 109 exports total; 93 forwarded; 16 intercepted | [REPORTED] | pp. 37–38, 48 |
| Names of the 16 intercepted exports | [REPORTED] | pp. 48–49 |
| Reading DP_RECV returns the original kept in FC1869; reading Stuxnet's own blocks gives an error; OB1/OB35 reads are cleaned on the fly | [REPORTED] | p. 48 |
| Writing OB1/OB35 re-infects the new block; first DP_RECV write is redirected to FC1869, subsequent ones error | [REPORTED] | p. 48 |
| Writes to hidden Stuxnet blocks return `STUX_WRITE_HIDDEN_INTERCEPTED` without mutation | [RECONSTRUCTED] neutral result; the exact external status is [UNKNOWN] | p. 48; `plc_proxy.c` |
| Enumeration skips Stuxnet's own blocks; deletion hooks can trigger disinfection or fake OB80 writes | [REPORTED] | p. 48 |
| Block ranges FC1865–FC1874 and FC1876–FC1880; DB888–DB891 | [REPORTED] | Symantec blog (21 Sep 2010); dossier pp. 38–40 |
| Exact block counts ("17 blocks" / "20 blocks") | [CONFLICT]; the named ranges have 18 sequence entries after excluding saved FC1869, so counting OB1, OB35, and DP_RECV does not fully reconcile the totals | dossier p. 40; blog; model uses named ranges |
| Function signatures, forwarding ABI, `s7blk_delete` edge cases | [UNKNOWN] / outside scope | `plc_proxy.c` models logical return values only |
| `s7blk_delete` disinfection and SDB-triggered conjunctures | [REPORTED] as possibilities ("may", "seems") | p. 48; not modelled |
| Sequence C injection through `s7blk_write` | [REPORTED]; exact conditions are [UNKNOWN] and the behavior is not modelled | p. 48 |

The proxy model intentionally has no pointer-sized arguments or Windows
handles. `STUX_READ_OK_CLEANED_ON_THE_FLY` means "the caller sees a cleaned
copy from the hook", not that a byte-level MC7 clean-up was performed. The
optional `backing_block` pointer still identifies the infected model record.
Recorded-frequency replay through variable-read hooks is reported on p. 49
but is not modelled.

---

## 9. Known source quirks worth keeping

These are not errors in this project; they are features of the record.

1. **Table 4 vs Table 12 on resources 201/242** — discussed in §4.
2. **Sequence C block totals** — the dossier gives 32 static blocks on p. 45
   and 40 intended blocks on p. 46. Thirty FCs plus two static DBs give 32.
   Adding DB8061 and seven dynamic DBs gives 40. The failed DB8061 creation
   still prevents a successful installation.
3. **MS10-067 typo** — the payload-resource description on p. 52 calls
   resource 222 "MS10-067"; the propagation section and Microsoft's bulletin
   name the Print Spooler bug MS10-061. Use MS10-061.
4. **Cluster 9** — prose on p. 47 says each cluster is affected, while Table 7
   gives cluster 9 zero affected peripherals. The model follows the table.
5. **12.8 days vs 12.87 days** — direct division gives exactly 12.87 days,
   while the dossier states 12.8. Ordinary one-decimal rounding would give
   12.9, so the discrepancy is not conventional rounding.
6. **"17 blocks" vs named ranges** — the named ranges contain 18 sequence
   entries after excluding saved FC1869. The off-by-one difference remains
   unresolved.
7. **P2P update direction** — the routine table on p. 25 and client steps on
   p. 26 support method 4 for pulling a newer version and method 1 for pushing
   one. The closing prose on p. 26 reverses that direction. The architecture
   follows the routine table and numbered steps.

When a choice had to be made, the code chose the reading that keeps the
largest number of reported facts consistent and wrote the choice down here.
