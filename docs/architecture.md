# Architecture: A Worm With Two Halves

Stuxnet is easiest to understand as two systems joined by one programming
cable. On one side is an ordinary — if unusually stubborn — Windows worm. On
the other is a short, patient program that lives inside a Siemens PLC and
speaks Profibus. The Windows half exists to reach the right PC, learn how the
PLC is wired, replace the DLL that carries every PLC conversation, and then
stay out of sight while the PLC half goes to work.

The page references below are to Symantec's **W32.Stuxnet Dossier v1.4**
(February 2011). The full citation is in `sources.md`.

---

## 1. The Windows half: getting to the cable

### Delivery

Stuxnet did not rely on a single infection route. The dossier describes five
complementary ones (pp. 25–35):

- **Removable drives.** The 2010 variant used the Windows shortcut parsing
  bug (MS10-046 / CVE-2010-2568). Four specially crafted `.lnk` files and
  two `.tmp` files sit on the drive. Merely browsing the drive triggers the
  shortcut, which runs `~WTR4141.tmp`. The loader hides the files and then
  loads `~WTR4132.tmp`, which carries the main Stuxnet DLL. The 2009 variant
  still used `autorun.inf` (resource 207).
- **Network shares.** Using the current user's token or WMI with the
  `explorer.exe` token, Stuxnet copies a generated executable built from the
  resource-210 template and schedules it to run.
- **The Print Spooler bug (MS10-061).** Resource 222 writes
  `%System%\winsta.exe` on a vulnerable remote machine. The dossier notes
  this route is limited to dates before 1 June 2011.
- **The Server Service RPC bug (MS08-067).** Resource 221 exploits the same
  flaw that made Conficker famous. The dossier lists date and antivirus
  definition checks before this route is attempted.
- **Infected Step 7 projects.** Stuxnet hooks file opens and drops a DLL and
  data files into project folders, exploiting DLL search order when a
  project is opened in SIMATIC Manager. It can also copy itself to WinCC
  computers through the hard-coded database password and SQL stored
  procedures (pp. 26–27, 33–35).

The detail that matters for an air-gapped plant is the USB route: four
shortcut names are just ordinary files, and the hiding is done twice — first
by `~WTR4141.tmp` in user mode, and later by `mrxnet.sys` in the kernel. Both
filter directory queries using the same two rules (p. 24):

```
.lnk                                              size == 4,171 bytes
~WTR<four decimal digits>.TMP                     4 KiB <= size <= 8 MiB
                                                  digit sum % 10 == 0
```

So `~WTR4132.tmp` (4+1+3+2 = 10) and `~WTR4141.tmp` (4+1+4+1 = 10) hide;
`~WTR4133.tmp` would not.

### Packing and the export table

The main body is a DLL (pp. 12–15). The dropper embeds it, the two encrypted
configuration blocks, and a copy of the `.stub` section. Every stage passes
that same `.stub` pointer onward so that any injected layer can unpack the
DLL and its configuration again. The DLL exposes 21 named exports in the
dossier's table, including the initial entry point (15), main installation
(16), Step 7 DLL replacement (17), USB infection (1/19/32), network spreading
(22), command-and-control report/send (28/29), and uninstall (18). The first
called export, 15, rejects 64-bit Windows, checks the OS version and
administrator rights, and uses the two privilege-escalation bugs when needed
(pp. 16–20). Export 16 does the actual installation.

### Persistence and concealment

Installation leaves several artifacts on disk (pp. 20, 24, 50–52):

| Artifact | Role |
| --- | --- |
| `%System%\drivers\mrxcls.sys` | Signed boot-start service `MRxCls`; injects copies of the main DLL into `services.exe`, `S7tgtopx.exe`, `CCProjectMgr.exe`, and (with `oem7m.PNF`) `explorer.exe` |
| `%System%\drivers\mrxnet.sys` | Signed filesystem filter driver `MRxNet`; hides the USB files by filtering directory-query results |
| `%Windir%\inf\oem7A.PNF` | Copy of the main Stuxnet DLL injected into the load-point processes |
| `%Windir%\inf\oem7m.PNF` | Image for `explorer.exe`; the dossier says it is not seen being dropped |
| `%Windir%\inf\mdmcpq3.PNF` | Stuxnet configuration file |
| `%Windir%\inf\oem6c.pnf` | Fixed-size, encrypted activity log (323,848 bytes) |

In the studied 2010 samples, both drivers used a compromised Realtek digital
certificate; a variant of the load-point driver signed with a compromised
JMicron certificate was also found (pp. 20, 24). Stuxnet also keeps the real
Step 7 DLL alive as `s7otbxsx.dll` before putting its own fake `s7otbxdx.dll`
in the original's place (pp. 36–38). That single rename is the hinge between
the Windows half and the PLC half.

A second persistence route is peer-to-peer RPC (pp. 25–26). Every infected
host listens; a caller asks for the remote version number (method 0), and
either pulls a newer build (method 4) or pushes its own (method 1). This lets
a version introduced anywhere on a LAN percolate through an estate that may
have no route to the Internet.

### The phone home that is almost simple

Export 28 builds a small system report: OS version, service pack, computer
and domain names, up to three interface addresses, flags saying whether Step
7 or WinCC is present, and a copy of the recorded `.s7p` path (pp. 21–22).
Export 29 wraps it in a fixed `0x1e`-byte header, XORs the payload with
`0xFF`, applies a repeating 31-byte XOR key, hex-encodes it, and requests
`http://<c2>/index.php?data=...`. Two servers are named in the dossier:
`www.mypremierfutbol.com` and `www.todaysfutbol.com`, with
`windowsupdate.com` and `msn.com` in the configuration table used as
connectivity probes. The dossier's prose writes those probes with a `www.`
prefix (p. 21), while Appendix A prints them without one (p. 56).

The response is binary HTTP content: a 32-bit module size, a command byte
(0 or 1), and an executable module, all XOR-ed with a second 31-byte key.
That gave the operators a general-purpose backdoor before the domains were
sinkholed.

### One optional curiosity: how it hid inside Step 7 projects

The dossier documents a DLL preloading trick (pp. 33–35). For a `.s7p`
project, Stuxnet writes `xutils\listen\xr000000.mdx` (an encrypted copy of
its main DLL), small `.dbf` and `.mdx` data files, and a loader DLL dropped
into subfolders under `hOmSave7`. It modifies a Step 7 data file under
`Apilog\types` so that opening the project makes SIMATIC Manager search for
the loader — and because the loader is not in the earlier search folders,
the copy in the project is loaded. For `.mcp`/WinCC projects the analogous
files sit in `GracS` (`cc_alg.sav`, `db_log.sav`, and a CAB named
`cc_tlg7.sav`). The names are worth knowing because they are also the sort
of artifacts an analyst can hunt for on disk.

---

## 2. The PLC half: three programs, one very long wait

### The fingerprint

When the fake `s7otbxdx.dll` is active, it watches block reads and writes.
For a 6ES7-315-2 (S7-300 family), it enumerates the System Data Blocks and
looks for two things (p. 39):

1. A dword `0x0100CB2C` at offset `0x50` in some SDB — the fingerprint of a
   CP 342-5 Profibus communications processor;
2. At least 33 occurrences across the SDBs of the IDs `0x9500` (Vacon NX
   frequency converter) and `0x7050` (Fararo Paya KFC750V3). If Vacon
   outnumbers Fararo Paya, the PLC receives **sequence A**; if Fararo Paya
   wins, it receives **sequence B**. A tie is not specified in the source.

The CP 342-5 matters because it is the PLC's window onto the Profibus
network. The drive count matters because 33 high-frequency drives in one
place is an unusual installation — the dossier itself notes that frequency
converters are common in water, HVAC and pipelines, so the fingerprint alone
did not prove the plant was a centrifuge hall.

### The infection

The proxy does not need a fresh download to insert its payload (pp. 38–40):

- Copy `DP_RECV` to `FC1869`, then replace `DP_RECV` with the Stuxnet
  version.
- Write the sequence's blocks: FC1865–FC1874 and FC1876–FC1880, plus
  DB888–DB891. (FC1869 is the saved original, not a new malicious block.)
- Prepend a stub to `OB1` (the cyclic main program) and `OB35` (the 100 ms
  watchdog). The stub calls the sequence and uses the marker
  `DW#16#DEADF007` to decide whether to skip the original code.

The exact block counts vary between Symantec publications because they count
the saved `DP_RECV`, the infected OBs and the sequence blocks differently;
the named ranges above are the concrete identifiers.

### The A/B state machine

The logic is a small state machine driven by normal operation. It is not a
timer that fires after "two weeks": it counts evidence that the drives are
running in the expected 807–1210 Hz band (pp. 41–44).

```
state 0  wait 5 hours                                   ─┐ error path
   │                                                     │
   ▼                                                     │
state 1  count qualifying records, max 60 per minute     │
   │     initial counter 1,187,136 → 2,299,104          │
   ▼                                                     │
state 2  wait 2 hours                                    │
   │                                                     │
   ▼                                                     │
state 3  send burst a (suspend original OB1/OB35)        │
   │     wait 15 min for sequence 1, 50 min for sequence 2
   ▼                                                     │
state 4  send short burst b                              │
   │                                                     │
   ▼                                                     │
state 5  reset counter and DP_RECV monitor ──────────────┘
   │
   └──► state 1 (or state 0 if an error was reported)
```

The exact state-3 dwell is `15` minutes for sequence 1 and `50` minutes for
sequence 2. The frame counts (p. 42) are:

| Profile | Sequence 1a | 1b | Sequence 2a | 2b |
| --- | ---: | ---: | ---: | ---: |
| A (Vacon) | 145 | 2 | 127 | 36 |
| B (Fararo Paya) | 34 | 23 | 32 | 27 |

Each Profibus frame carries 31 records of 28 or 32 bytes, one per slave. The
monitor studies the StatusWord (fieldbus-control bit), the sign of the actual
value, and PD1 at record offset `0xC`, the output frequency. If PD1 exceeds
1210, the code treats the numbers as decihertz. Sequence A's reported effect
is to set the maximum frequency to 1410 Hz (1a), then to 2 Hz (2a), then to
1064 Hz (2b); the nominal band says the drives should be between 807 and
1210 Hz. The full parameter tables run for pages in Appendix C; many of the
higher-numbered parameters are clearly device-specific and their descriptions
are uncertain.

The arithmetic is deliberate: at the 60-events-per-minute cap,
`2,299,104 − 1,187,136 = 1,111,968` events take **18,533 minutes (12.87
days)**. After a cycle the counter is reset to zero, so the next wait is
`2,299,104 / 60 = 38,319 minutes (26.61 days)` — matching the dossier's
"around 26.6 days". The cycle repeats, alternating sequence 1 and 2.

Two details make the attack more than a frequency step:

- **Synchronisation (DB890).** A Windows-side monitor thread probes DB890 on
  every S7-315 on the bus. Once one PLC has waited out its delay, the thread
  sets a flag in the others so they skip states 0 and 1 and begin together
  (p. 41). In the model this is `stux_ab_sync_now()`.
- **The watchdog and the operator's view.** Original OB1/OB35 execution is
  suspended while the bursts are sent. The proxy also replays previously
  recorded operating frequencies to WinCC through the variable-read hooks, so
  the monitoring station does not necessarily see the abnormal values
  (pp. 48–49). OB35's watchdog continues to matter: the dossier observes
  that if OB35 normally drives a graceful shutdown, its suppression leaves
  the operator with fewer ways out.

### The proxy's rules

The fake `s7otbxdx.dll` has 109 exports; 93 are forwarded to `s7otbxsx.dll`
and 16 are intercepted (pp. 37–38, 48). The names in `catalog.c` are the
dossier's 16. The behaviour that matters fits on one page:

| Call | What the operator sees | What is really there |
| --- | --- | --- |
| `s7blk_read("DP_RECV")` | Original `DP_RECV` | Saved copy in `FC1869` |
| `s7blk_read("FC1865"...)` | Error (block does not exist) | Stuxnet sequence block |
| `s7blk_read("OB1")` | A cleaned OB1 | Infected OB1 with Stuxnet prefix |
| `s7blk_findfirst/next` | Ordinary blocks only | Stuxnet's blocks are skipped |
| `s7blk_write("OB1")` | The write succeeds | New content re-infected before hitting the PLC |
| `s7blk_write("DP_RECV")` (first) | Write succeeds | Redirected to `FC1869`; later writes fail |
| `s7blk_write` of a sequence C target | Write succeeds | Sequence C blocks may be added (installation fails later) |

The proxy also hooks block deletion, PLC information queries, variable
reads/writes, and the `s7_event`/`s7ag_*` family. Some of their purposes were
still "obscure" to the dossier's authors; the model includes the names and
the rules that were clear, not a guessed ABI.

---

## 3. Sequence C: the unfinished second draft

Sequence C targets the 6ES7-417, a larger S7-400 CPU. It is never properly
activated in the samples Symantec studied: a missing function in the DLL
throws a Windows exception, `DB8061` is never created, and the code that
would modify `OB1` never completes (pp. 45–47). The blocks that *are* written
include FC6055–FC6084, DB8062–DB8063, and an empty `OB80` if one did not
exist.

It is worth reading both for its shape and for its cautionary value:

- **State 0 (wait).** Expect six groups of 164 peripherals. All six must be
  active for at least three days; the sum of group activity must exceed 297
  days, or one group must exceed 35 days.
- **State 1 (recording).** `DB8064`–`DB8070` are created, each with three
  sub-blocks (21 total). The peripheral input image is copied into each at
  one-second intervals: a 21-second recording.
- **States 2–6 (sabotage).** State 3 has two parts separated by a two-minute
  break. State 5 to 6 takes 2 min 53 s; state 6 lasts 6 min 58 s. Each
  cascade is split into 15 clusters. The number of affected peripherals per
  cluster runs `2, 2, 2, 4, 6, 8, 10, 13, 14, 0, 14, 13, 10, 8, 4`, totaling
  **110 of 164**. Within a cluster the chosen peripherals are consecutive
  cyclically from a pseudo-random starting point (the dossier's cluster-4
  example selects 20, 21, 14, 15, 16, 17).
- **State 7 (reset).** Delete the seven dynamic DBs and reset data. If more
  than seven seconds elapse between two OB1 calls, or an error occurs, jump
  here.

The dossier's descriptions of the data written in state 6 depend on
`DB8061`, which does not exist; the exact intent is therefore unknown. It
also gives two different block totals in different places (32 in one passage,
40 in another). Both facts are evidence, not bugs to smooth away.

---

## 4. What the model leaves out

The study copy focuses on logic that can be stated without a Windows
compiler or a PLC rack:

- no exploit payloads (LNK, Print Spooler, SMB, Win32k, Task Scheduler);
- no PE packing, section mapping, API hooking or process injection;
- no drivers, registry writes or filesystem I/O;
- no real MC7 bytecode — the sequence blocks are represented by their names,
  visibility and state machine, not assembled MC7 bytes;
- no actual HTTP or RPC transport, and no fake DNS resolution.

Those exclusions keep the model honest and readable. The source ledger in
`fidelity.md` marks each bridge from report to code.
