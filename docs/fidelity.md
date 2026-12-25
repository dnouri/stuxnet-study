# Fidelity Ledger

A reconstruction should be judged by what it claims, not by how confident it
sounds. This ledger separates three kinds of statement:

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
| No original Stuxnet source tree is public; every readable copy is a reconstruction | [REPORTED] / general fact | dossier's nature as a reverse-engineering report |
| This model is a user-space, I/O-free teaching representation, not a Windows worm or a binary clone | [RECONSTRUCTED] | whole repository |
| The original used four Windows zero-days, two compromised code-signing certificates, a Windows rootkit and a PLC rootkit | [REPORTED] | dossier pp. 2, 16–20, 24, 53–55 |

The model deliberately does **not** implement exploits, drivers, API hooking,
PE packing, real MC7 bytecode or network transports. It models the logic
that the dossier explains in prose and tables.

---

## 2. Configuration block

| Statement | Status | Where |
| --- | --- | --- |
| Fields and offsets used in `config.c` (`+0x10`, `+0x14`, `+0x6c`, `+0x70`, `+0x78`, `+0x80`, `+0x84`, `+0x8c`, `+0x9c`, `+0xa4`, `+0xc8`, `+0xcc`, `+0x14c`, `+0x1cc`, `+0x24c`, `+0x2cc`, `+0x34c`, `+0x418`) | [REPORTED] | Appendix A, pp. 56–57 |
| Initial configuration block is described as 744 bytes, yet the published offsets extend beyond that and the block is said to grow with a computer-description block | [CONFLICT] | pp. 15, 56–57 |
| `stux_config_write` uses a 0x700-byte study buffer and zeroes undocumented gaps | [RECONSTRUCTED] | `config.c` |
| Default good domains `windowsupdate.com`, `msn.com` and C&C hosts `www.mypremierfutbol.com`, `www.todaysfutbol.com`; URL `index.php` | [REPORTED]; Appendix A prints the good domains without `www.`, while p. 21 prose prints them with `www.` | pp. 21–22, 56 |
| USB defaults: three files, 5 MiB free, stop date 24 June 2012 | [REPORTED] | pp. 29–30, 56 |
| Meaning of flags `+0x6c`, `+0x70`, `+0x78`, and the disjunction between "just infected", age and timestamp checks | [UNKNOWN] / [RECONSTRUCTED] | `usb.c` checks the five conditions in the prose and leaves the flags as stored fields |
| `field_14` and `report_source` are passed through as opaque values; their meaning is unknown | [UNKNOWN] | dossier pp. 21, 56 |

The byte order used for fields is little-endian, as in the x86 samples and
the dossier's `DWORD`/`QWORD` notation. The helper `stux_filetime_from_ymd`
uses the standard Windows FILETIME epoch (1601-01-01 UTC).

---

## 3. Command and control

| Statement | Status | Where |
| --- | --- | --- |
| Report part 1 header, offsets, flags, computer and domain strings; part 2 IP dwords, config word and `.s7p` path | [REPORTED] | pp. 21–22 |
| Part 1 is 18 fixed bytes followed by two NUL-terminated strings; byte at +5 holds part-1 length | [REPORTED] for fields; [RECONSTRUCTED] for computing the length and concatenation | p. 21 |
| Payload is XOR-ed with `0xFF` | [REPORTED] | p. 21 |
| Request key (31 bytes) and response key (31 bytes) | [REPORTED] | p. 22 |
| Packet header begins with dword 1, a clsid, six bytes, IP and payload at `0x1e` | [REPORTED] | p. 22 |
| Byte order of IP dwords | [RECONSTRUCTED] little-endian DWORD | `c2.c` |
| Contents of the clsid and six "unknown" bytes | [UNKNOWN]; zero-filled | p. 22 |
| Exactly which bytes the `data=` parameter hex-encodes | [CONFLICT]/[UNKNOWN]; this model hex-encodes the full packet after XORing the payload region, and documents that reading | p. 22 |
| Server response is `[size LE32][command 0/1][module]`, XOR-ed with the 31-byte response key | [REPORTED] | p. 22 |
| Command 0 loads in the current process; command 1 uses RPC/separate process | [REPORTED] | p. 22; not simulated |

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
| Hide `.lnk` of exactly 4,171 bytes; hide `~WTR[four digits].TMP` between 4 KiB and 8 MiB when the digits sum to a multiple of 10 | [REPORTED] | p. 24 |
| The same two rules are applied in user mode by `~WTR4141.tmp` and in kernel mode by `mrxnet.sys` | [REPORTED] | pp. 24, 30 |
| Endpoints of "between 4 KiB and 8 MiB" | [RECONSTRUCTED] inclusive in this model | `rootkit.c` |
| Hidden/tmp file names: four `Copy of ... Shortcut to.lnk` names, `~WTR4132.tmp`, `~WTR4141.tmp` | [REPORTED] | pp. 24, 29–30 |
| `~WTR4141.tmp` is 25,720 bytes (resource 241); LNK template is 4,171 bytes (resource 240); `~WTR4132.tmp` is "~500 KiB" | [REPORTED] | pp. 30, 53 |
| USB suitability conditions: not recently infected, infection < 21 days, ≥ 5 MiB free, ≥ 3 files, before 24 June 2012 | [REPORTED] | pp. 29–30 |
| A drive's files are removed after it has infected three computers | [REPORTED] | p. 29; not modelled |
| Load-point targets and modules (`services.exe`, `S7tgtopx.exe`, `CCProjectMgr.exe` → `oem7A.PNF`; `explorer.exe` → `oem7m.PNF`) | [REPORTED] | p. 20 |
| Resource 201 = `mrxcls.sys` and 242 = `mrxnet.sys` | [REPORTED], after resolving a [CONFLICT] | see below |

### The 201/242 contradiction

The dossier is not internally consistent about the two driver resources:

- Table 4 (p. 13) calls 201 the "MrxNet.sys load driver" and 242 the
  "MRxnet.sys rootkit driver", so both rows there name a MrxNet/MRxnet
  variant.
- The Load Point section (p. 20) says resource 242 is `MrxCls.sys`; the
  Rootkit section (p. 24) says resource 201 is `MrxNet.sys`.
- Resource descriptions (p. 52) again call 201 the rootkit driver and 242
  the rootkit file.
- Table 12 (p. 54) lists 201 as `mrxcls.sys` and 242 as `mrxnet.sys`. The
  service names in the Load Point and Rootkit sections pair `MRxCls` with
  `mrxcls.sys` and `MRxNet` with `mrxnet.sys`, and independent analyses of
  the samples report the same file mapping.

`catalog.c` follows **201 = mrxcls.sys, 242 = mrxnet.sys**, the mapping in
Table 12 and independent analyses. The sizes in the catalog are from Table 8
(March 2010 variant). The Load Point section's resource number and the
Rootkit section's resource number are swapped relative to this mapping.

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
| DP_RECV frames hold 31 records of 28 or 32 bytes; StatusWord at 8, ACT at 10, PD1 at 12; fieldbus control is bit 10 (`0x0400`) | [REPORTED] | pp. 41–43 |
| PD1 above 1210 is treated as decihertz, dividing by 10 | [REPORTED] | p. 41 |
| Exact "simple criteria" counting a record as an event | [RECONSTRUCTED] fieldbus bit set and normalised PD1 in [807, 1210] | `sequence_ab.c` |
| Record `ID`, `INDEX`, `VALUE` are preserved in the parsed struct | [REPORTED] layout; parsing is [RECONSTRUCTED] | p. 43 |

The §5.1 arithmetic is exact given the printed counter values. If a frame
contains N valid records, the model accepts `min(N, 60)` per simulated minute.

---

## 6. Sequence A/B state machine

| Statement | Status | Where |
| --- | --- | --- |
| Initial counter 1,187,136; threshold 2,299,104; cap 60 events/min | [REPORTED] | pp. 41–42 |
| Normal state path 1 → 2 → 3 → 4 → 5 → 1 | [REPORTED] | pp. 41–44 |
| State 0 has a 5-hour timer | [REPORTED] | pp. 41, 43 |
| State 2 lasts 2 hours | [REPORTED] | pp. 41, 44 |
| State 3 lasts 15 minutes for sequence 1 and 50 minutes for sequence 2 | [REPORTED] | p. 42 |
| Burst frame counts for A and B | [REPORTED] | p. 42 |
| Burst frequencies: A sequence 1a = 1410 Hz, 2a = 2 Hz, 2b = 1064 Hz | [REPORTED] | pp. 42–43 |
| 1b end frequency and B-specific frequency values | [UNKNOWN]; function returns 0 ("not stated") for 1b and applies the same attack narrative to A and B | `sequence_ab.c` |
| Original OB1/OB35 execution is suspended during states 3 and 4 | [REPORTED] | p. 43 |
| DB890 synchronisation can short-circuit states 0/1 to state 3 | [REPORTED] | pp. 41, 43 |
| Error path enters state 0 with a 5-hour timer | [REPORTED] | pp. 41–43 |
| State 3→4 waits 15/50 min; how long state 4 itself lasts | [UNKNOWN]; model resolves 4→5 immediately | `sequence_ab.c` |
| After state 5 the counter is reset and later cycles take about 26.6 days | [REPORTED] | pp. 43–44 |
| The reset value is 0 (not 1,187,136), inferred from the 26.6-day figure: 2,299,104/60 min = 26.61 days | [RECONSTRUCTED] | `finish_cycle` |
| A cycle alternates sequence 1 and sequence 2 | [REPORTED] narrative timeline, pp. 43–44 | `sequence_ab.c` |
| `DW#16#DEADF007` is the OB1/OB35 short-circuit marker | [REPORTED] | pp. 40, 49 |

Two small timing compressions are deliberate: a threshold crossing is
processed at the end of that simulated minute, and state 4 is not held for a
separate minute because the dossier gives no duration for it. Neither
changes the 12.87/26.61-day arithmetic.

The dossier's own cycle narrative says the first transition takes "about
12.8 days" (p. 42); using 60 events/min for the printed integers gives
12.87 days. The code uses the integers, not the rounded prose.

---

## 7. Sequence C

| Statement | Status | Where |
| --- | --- | --- |
| Target 6ES7-417; unfinished | [REPORTED] | p. 45 |
| Six groups of 164 peripherals; all active ≥ 3 days; total > 297 days or one group > 35 days | [REPORTED] | p. 46 |
| 15 clusters with the affected counts in `sequence_c.c`; 110 of 164 affected | [REPORTED] | p. 47, Table 7 |
| Affected peripherals are consecutive cyclically from a pseudo-random starting point within a cluster | [REPORTED] example (cluster 4 → 20, 21, 14, 15, 16, 17) | p. 47 |
| The pseudo-random generator itself | [UNKNOWN]; `stux_sequence_c_select` takes the start offset as a parameter | `sequence_c.c` |
| State 1 records 7 DBs × 3 sub-blocks = 21 snapshots at 1 s intervals | [REPORTED] | p. 46 |
| State 3 has a two-minute break; state 5→6 takes 2 min 53 s; state 6 lasts 6 min 58 s; > 7 s between OB1 calls resets | [REPORTED] | p. 47 |
| Missing DLL function throws; DB8061 is never created; OB1 is never modified | [REPORTED] | pp. 45–46 |
| The DLL writes sequence C blocks, inserts a 10-byte record in SDB0, increments its timestamp and replicates it to SDB4, and creates OB80 if absent | [REPORTED] | p. 46 |
| Blocks include FC6055–FC6084, DB8062–DB8063, DB8064–DB8070; block counts differ between passages (32 vs 40) | [CONFLICT]; identifiers listed, counts not asserted | pp. 45–47; Symantec blog |
| After SDB7 write, three bytes in a coincidental DB8061 are modified | [REPORTED] conditional | p. 46; `accidental_db8061_edit` defaults to false |
| Readiness is checked in seconds in the model, translating days with 86,400 s/day | [RECONSTRUCTED] | `sequence_c.c` |

The reported waits are thresholds for starting the attack, not a promise that
every sequence-C installation ran for exactly 35 days. The code checks the
published inequalities without extrapolating from them.

---

## 8. The fake `s7otbxdx.dll`

| Statement | Status | Where |
| --- | --- | --- |
| Original DLL renamed `s7otbxsx.dll`; fake placed at `s7otbxdx.dll` | [REPORTED] | p. 37 |
| 109 exports total; 93 forwarded; 16 intercepted | [REPORTED] | pp. 37–38, 48 |
| Names of the 16 intercepted exports | [REPORTED] | pp. 48–49 |
| Reading DP_RECV returns the original kept in FC1869; reading Stuxnet's own blocks gives an error; OB1/OB35 reads are cleaned on the fly | [REPORTED] | p. 48 |
| Writing OB1/OB35 re-infects the new block; first DP_RECV write is redirected to FC1869, subsequent ones error | [REPORTED] | p. 48 |
| Enumeration skips Stuxnet's own blocks; deletion hooks can trigger disinfection or fake OB80 writes | [REPORTED] | p. 48 |
| Block ranges FC1865–FC1874 and FC1876–FC1880; DB888–DB891 | [REPORTED] | Symantec blog (21 Sep 2010); dossier pp. 38–40 |
| Exact block counts ("17 blocks" / "20 blocks") | [CONFLICT] counting convention | dossier p. 40; blog; model uses named ranges |
| Function signatures, forwarding ABI, `s7blk_delete` edge cases | [UNKNOWN] / outside scope | `plc_proxy.c` models logical return values only |
| `s7blk_delete` disinfection and SDB-triggered conjunctures | [REPORTED] as possibilities ("may", "seems") | p. 48; not modelled |

The proxy model intentionally has no pointer-sized arguments or Windows
handles. `STUX_READ_OK_CLEANED_ON_THE_FLY` means "the caller sees a cleaned
copy from the hook", not that a byte-level MC7 clean-up was performed.

---

## 9. Known source quirks worth keeping

These are not errors in this project; they are features of the record.

1. **Table 4 vs Table 12 on resources 201/242** — discussed in §4.
2. **Sequence C block totals** — the dossier says both 32 blocks (p. 45) and
   40 blocks (p. 46); the blog's FC range and generated DBs do not add up to
   either without assumptions. We keep the concrete identifiers.
3. **MS10-067 typo** — the payload-resource description on p. 52 calls
   resource 222 "MS10-067"; the propagation section and Microsoft's bulletin
   name the Print Spooler bug MS10-061. Use MS10-061.
4. **"109 exports" vs the 16 names + forwarding count** — 93 + 16 = 109; this
   arithmetic is consistent, but some public summaries say "92" by mistake.
5. **12.8 days vs 12.87 days** — the dossier rounds the counter arithmetic.
6. **"17 blocks" vs named ranges** — Symantec's counts exclude or include
   `DP_RECV`, `OB1`, and `OB35` differently in different publications.

When a choice had to be made, the code chose the reading that keeps the
largest number of reported facts consistent and wrote the choice down here.
