# Sources and page map

The project cites the public reverse-engineering record, not leaked source.
The source PDFs are not redistributed here (Symantec's document carries its
own copyright notice); the links below are the ones used while writing the
study copy. Access date: 2026-12-25.

## Primary source

**Nicolas Falliere, Liam O Murchu and Eric Chien**, *W32.Stuxnet Dossier*,
Version 1.4, Symantec Security Response, February 2011.

- PDF (Broadcom mirror):
  <https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en>
- 69 pages. The page numbers in this repository are the printed page numbers
  in the footer, not the PDF viewer's page index.

| Dossier pages | Subject | Used for |
| --- | --- | --- |
| 2 | Executive summary | The two faces of the threat; four zero-days; rootkit and PLC payload overview |
| 12–15 | Architecture, exports, resources, injection, configuration | Export table, `.stub` pattern, resource list, config description |
| 16–20 | Installation and load point | Export 15 checks, `mrxcls.sys`, load targets |
| 21–23 | Command and control | Report layout, `0xFF` pass, 31-byte keys, response format |
| 24 | Windows rootkit | `mrxnet.sys`, directory filter rules, `mrxnet` hidden-file criteria |
| 25–28 | Network propagation | P2P RPC methods, WinCC SQL/WMI routes, MS10-061 and MS08-067 |
| 28–32 | Removable drive propagation | Four LNK names, two TMP files, old `autorun.inf` variant |
| 33–35 | Step 7 project infection | `xutils`, `GracS`, `.s7p`/`.mcp`/`.tmp` paths, update exports |
| 36–49 | Modifying PLCs | `s7otbxdx.dll` replacement, A/B fingerprint, state machine, frame counts, sequence C, rootkit hooks |
| 50–52 | Payload exports and resources | Export purposes, resource descriptions (with the 201/242 inconsistency) |
| 53–54 | Variants | Compile dates, Table 8 resource sizes, 2009 vs 2010 differences |
| 55 | Summary | Why the threat mattered |
| 56–57 | Appendix A | Configuration data offsets; propagation data block |
| 58 | Appendix B | `oem6c.pnf` log record IDs |
| 59–67 | Appendix C | Frequency-converter parameter/value tables |

## Exact block identifiers

**Nicolas Falliere**, "Exploring Stuxnet's PLC Infection Process", Symantec
Security Response blog, 21 September 2010. Archived copy:

- <https://community.broadcom.com/symantecenterprise/communities/community-home/librarydocuments/viewdocument?DocumentKey=ad4b3d10-b808-414c-b4c3-ae4a2ed85560&CommunityKey=1ecf5f55-9545-44d6-b0f4-4e4a7f5f5e68&tab=librarydocuments>

Used for the concrete FC/DB block ranges that the dossier gives only in
diagrams:

- Sequence A/B: FC1865–FC1874 and FC1876–FC1880 (FC1869 is a copy of the
  original `DP_RECV`), DB888–DB891.
- Sequence C: FC6055–FC6084, DB8062, DB8063, and on-the-fly DB8061,
  DB8064–DB8070.

The same note says sequence A/B has "20 blocks" under one counting convention
while the dossier says "17 blocks" plus `DP_RECV`, OB1, and OB35 on p. 40.
The named ranges contain 18 sequence entries after excluding the saved
`FC1869` copy. Counting the other three blocks therefore leaves an off-by-one
difference. The model follows the named ranges and does not claim to resolve
that discrepancy.

For sequence C, the ranges give 30 FCs and two static DBs, matching the 32
static blocks on dossier p. 45. Adding the intended DB8061 and seven dynamic
DBs gives the total of 40 on p. 46. The failed DB8061 creation means this is
an intended composition, not a successful installation.

## Further reading (not used as primary evidence)

- **ESET**, *Stuxnet under the Microscope* (2011; updated 2011), a detailed
  reverse-engineering report. Useful for PE internals and code-level detail.
- **Ralph Langner**, *To Kill a Centrifuge: A Technical Analysis of What
  Stuxnet's Creators Tried to Achieve* (November 2013). Useful for process
  context and the centrifuge interpretation.
- **Symantec**, *W32.Stuxnet Dossier* earlier versions (1.0–1.3) and
  *Stuxnet: A Breakthrough* (November 2010) for how the frequency-drive
  target interpretation evolved.
- **Microsoft Security Bulletins**: MS08-067, MS10-046, MS10-061, MS10-073
  and MS10-092. (MS10-092 is the Task Scheduler escalation referred to as
  undisclosed in the February 2011 dossier.)
- **Kaspersky Lab**, "The Stuxnet saga" and later *Resource 207* research
  for the connection between Stuxnet and the Flame codebase.

## Citation shorthand in code and docs

- `[REPORTED]` — present in the dossier or the Symantec blog note.
- `[RECONSTRUCTED]` — our implementation choice, explained in
  `docs/fidelity.md`.
- `[UNKNOWN]` — the source does not say; left zero, optional, or "not
  stated".
- `[CONFLICT]` — the source disagrees with itself or another source.
