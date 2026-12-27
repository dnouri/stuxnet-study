# Stuxnet study copy

A portable C11 model of the mechanisms documented in the public Stuxnet
record, written for defensive education and authorized research.

Public reports describe Stuxnet in prose and tables. This repository turns
those descriptions into source code that you can read, test, and modify. You
can follow a PLC state transition, test a directory-filter rule, or decode a
command-and-control response without a disassembler, a malware sample, a
Windows system, or a Siemens PLC.

## Why use this copy

The published reports remain the evidence. The code adds a way to check your
understanding of them.

- Read reported constants, offsets, file filters, export tables, and state
  machines in small C modules.
- Run the logic with chosen inputs and inspect the resulting state changes.
- Move between a function and the dossier pages that support it.
- Distinguish reported facts from reconstructed logic, unknown values, and
  conflicting reports.
- Study the mechanisms without handling the original malware or enabling its
  harmful operations.

Use the code with the dossier, not instead of it. If the two disagree, the
dossier is the evidence and the code needs correction.

## Defensive purpose and limits

This is a white hat project. Use it for education, detection research, and
authorized analysis. Do not use it to develop, deploy, or assist malware.

This repository is an independent reconstruction based chiefly on Symantec's
*W32.Stuxnet Dossier v1.4*. It does not use original Stuxnet source code, and
it contains no Stuxnet binary.

The simulator runs in user space and prints to `stdout` and `stderr`. It
opens no sockets and does not read or write files. The code contains no
exploit payloads, Windows drivers, process injection, API hooking, registry
operations, real MC7 bytecode, or network transport. It cannot infect a
computer or a PLC.

## Build and test

You need a C11 compiler and `make`.

```sh
make check
```

The command compiles the library, the print-only CLI, and the test binary. It
runs only the test binary. The final line should be:

```text
all study checks passed
```

The tests check published values, dates, keys, filters, counters, boundary
conditions, and state transitions. They perform no network,
filesystem, Windows, or PLC operations.

Follow the [test-only study guide](docs/study-guide.md) for a guided reading
path and exercises. The CLI is optional and is never needed for the exercises.
Its C2 demonstration uses reserved `.invalid` hosts and sends no request.
`make` alone builds only the CLI. To inspect its print-only command summary,
run `./build/stuxnet-study help`. This command is not part of the exercises.

Run `make verify` to add the offline documentation checks. This target needs
Python 3 in addition to the C toolchain.

## Code map

| Path | Contents |
| --- | --- |
| `include/stuxnet.h` | Public types, functions, and reported constants |
| `src/config.c` | Configuration fields at their reported offsets |
| `src/c2.c` | Report encoding, XOR keys, and response decoding |
| `src/catalog.c` | Exports, resources, load points, and intercepted exports |
| `src/rootkit.c` | The `.LNK` and `~WTRdddd.TMP` directory filter |
| `src/usb.c` | Removable-drive files and suitability checks |
| `src/sequence_ab.c` | S7-315 fingerprint, DP_RECV parsing, and A/B state machine |
| `src/plc_proxy.c` | Logical model of the fake `s7otbxdx.dll` |
| `src/sequence_c.c` | Unfinished S7-417 sequence and its failed installation |
| `src/main.c` | Command-line simulator |
| `tests/test_study.c` | Checks for reported values and model behavior |
| `tests/check_docs.py` | Offline checks for local links and safe domain presentation |
| `docs/study-guide.md` | Guided reading and test-based exercises |
| `docs/architecture.md` | Attack chain and design explanation |
| `docs/fidelity.md` | Evidence, reconstruction choices, unknowns, and conflicts |
| `docs/sources.md` | Citations and page references |

Start with `src/sequence_ab.c`. Its counter arithmetic derives whole-minute
waits of 18,533 minutes initially and 38,319 minutes after a reset. Then read
`src/plc_proxy.c` to see how the fake DLL hid blocks and substituted logical
operator views. Recorded-frequency replay is explained in the dossier and
`docs/architecture.md`, but it is not implemented in the model.

## Evidence and uncertainty

The project uses four labels in `docs/fidelity.md`:

- `REPORTED` means that a cited source gives the value or rule.
- `RECONSTRUCTED` means that the code adds logic that the source does not
  specify.
- `UNKNOWN` means that the source does not provide the value.
- `CONFLICT` means that sources disagree.

Reported facts keep their published names, values, and offsets. The code
zeroes unknown fields or marks them as not stated. Comments and the fidelity
ledger identify reconstructed logic. The ledger also records contradictions
in the dossier, including the resource 201/242 mapping and the A/B block
counts. It reconciles Sequence C's 32 static blocks with its 40 intended
blocks without hiding the failed installation.

## Primary source

Nicolas Falliere, Liam O Murchu, and Eric Chien, *W32.Stuxnet Dossier*,
version 1.4, Symantec Security Response, February 2011.
[Read the Broadcom PDF mirror](https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en).

Additional block identifiers come from Nicolas Falliere, "Exploring Stuxnet's
PLC Infection Process", Symantec Security Response, 21 September 2010. See
[`docs/sources.md`](docs/sources.md) for full references and page pointers.

## License

You may use, study, modify, and redistribute the code and prose under the MIT
License. See [`LICENSE`](LICENSE).

The cited reports remain the property of their authors. This independent
project is not affiliated with Symantec, Broadcom, Siemens, or Stuxnet's
operators.
