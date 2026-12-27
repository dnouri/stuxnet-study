# Study the model through tests

You will build a mental model that connects public evidence, C data structures,
and observable test results. You need a C11 compiler and `make`. Python 3 is
required only for `make verify` and `make docs-check`.

The exercises never need the study CLI, a malware sample, Windows, or a
Siemens PLC. `make check` compiles the CLI but runs only the in-memory test
binary. The C tests need no network access. Source comparisons use the linked
dossier when you already have a copy. If it is unavailable, use the values and
page references in `docs/fidelity.md` instead of fetching anything. The ledger
is a guide to the evidence, not a substitute for independent byte verification.

## Run the checks

1. Run the behavior and transcription tests.

   ```sh
   make check
   ```

   The final line should be:

   ```text
   all study checks passed
   ```

2. Run the documentation checks too.

   ```sh
   make verify
   ```

   The final line should be `documentation checks passed`.

3. Open `tests/test_study.c`. Each `test_*` function owns one topic. `CHECK`
   records a failed expectation. `REQUIRE` stops a test when later steps would
   depend on an invalid pointer, missing output, or wrong fixture size.

## Trace one claim into code

1. Open `docs/sources.md` and find the page map for the PLC fingerprint.
2. If you have the dossier, read page 39. Otherwise, read section 5 of
   `docs/fidelity.md`.
3. Open `test_dossier_transcription` in `tests/test_study.c`. Compare its
   literals with the page.
4. Open `stux_plc_fingerprint_sdb` in `src/sequence_ab.c`. Follow the marker,
   the drive counts, and the majority decision.
5. Find the aligned little-endian word scan in `docs/fidelity.md`.

The literal values are reported. The scan alignment and byte order are
reconstructed. A test can prove that the code implements a reconstruction. It
cannot prove that the reconstruction matches unpublished code.

## Test a rule at its boundaries

1. Read `test_rootkit_and_usb` in `tests/test_study.c`.
2. Compare `~WTR4141.tmp` with `~WTR4133.tmp`. Their digit sums differ by one.
3. Find the cases one tick below, exactly at, and one tick above the 21-day
   age limit.
4. Find the exact minimum file count and free-space cases.

The expected result is false at exactly 21 days because the reported rule is
"less than 21 days". The expected result is true at exactly three files and
5 MiB because those rules use "at least".

Change one boundary input in `tests/test_study.c` if you want to explore
another case. Rerun `make check`, then restore the original input.

## Derive the A/B waits

1. Read the counter constants in `include/stuxnet.h`.
2. Compute the first counter difference.

   ```text
   2,299,104 - 1,187,136 = 1,111,968 events
   ```

3. Divide by the cap of 60 events per minute and round up to a whole minute.

   ```text
   ceil(1,111,968 / 60) = 18,533 minutes, about 12.87 days
   ```

4. Reset the counter to zero for a later cycle and repeat the calculation.

   ```text
   ceil(2,299,104 / 60) = 38,319 minutes, about 26.61 days
   ```

5. Find these exact minute counts in `test_sequence_ab`.

Direct division gives exactly 12.87 days before whole-minute rounding. The
dossier states 12.8 days and about 26.6 days. The first figure is not
conventional one-decimal rounding, so the guide preserves the discrepancy.
The test uses whole simulated minutes derived from the printed integers. The
zero reset is a reconstruction explained in `docs/fidelity.md`.

## Separate frames from minutes

1. Read `test_dp_frame_units`.
2. Note that each frame has 31 records, even though the minute counter accepts
   up to 60 events.
3. Compare the mixed frame with the standalone record parse.

In the mixed frame, one raw value of 10,000 selects decihertz for the frame.
The raw values 1,000, 900, and 10,000 become 100, 90, and 1,000 Hz. Only the
last value is in the normal band. A standalone parse takes the unit decision
as an argument. Passing `true` for the first record gives the same 100 Hz
result as the frame parse.

The repository does not define how many frames make one minute. The dossier
describes up to six communications modules and a possible pre-cap count of
186. The CLI's fixed count of 60 is an example, not a parser result.

## Inspect the operator view

1. Read `test_plc_proxy` and `test_plc_proxy_atomic`.
2. Compare the result of reading `DP_RECV` with the result of reading `FC1869`.
3. Compare `STUX_READ_OK_CLEANED_ON_THE_FLY` with the `infected_ob` flag on the
   backing block.
4. Find the setup case with only 18 free slots. The failed setup must leave the
   whole model byte-for-byte unchanged.
5. Find the hidden-block write cases. The neutral intercepted result does not
   claim a specific published error code.

The model stores block metadata, not MC7 bytes. A cleaned read is a logical
outcome. Recorded-frequency replay through variable-read hooks is described
in the dossier but is not implemented.

## Distinguish provenance from round trips

1. Read `test_dossier_transcription`. If you have the dossier, compare both
   key arrays with page 22. Otherwise, read section 3 of `docs/fidelity.md`
   and note that independent byte verification needs the source itself.
2. Read `test_c2`. Notice that applying XOR twice restores the input for any
   key, even a wrong key.
3. Read `test_c2_boundaries`. The full-size unterminated arrays must be
   rejected before string processing.
4. Inspect `cmd_c2` in `src/main.c` without running it. Its demonstration uses
   reserved `c2-a.invalid` and `c2-b.invalid` hosts.

A round trip checks internal consistency. An independent literal checks
transcription. Neither test sends traffic or executes a returned module.

## Reconcile Sequence C

1. Read `test_sequence_c`. If you have the dossier, read page 47. Otherwise,
   read sections 7 and 9 of `docs/fidelity.md`.
2. Compare exactly 35 days with 35 days plus one second. The strict threshold
   rejects the first and accepts the second.
3. Find cluster 9. Its table entry selects zero peripherals despite the prose
   saying that each cluster is affected.
4. Calculate the block sets.

   ```text
   30 FCs + DB8062 + DB8063 = 32 static blocks
   32 + DB8061 + DB8064 through DB8070 = 40 intended blocks
   ```

The total of 40 describes the intended composition. The failed DB8061
creation prevents that complete installation. The model preserves the
readiness formula even though its single-group branch makes the sum branch
redundant.

## Check your understanding

Answer these questions before opening the answers.

1. Why can a successful XOR round trip still use a wrong published key?
2. Why does one valid 31-record frame not produce 60 events?
3. Why is exactly 21 days outside the USB age rule?
4. Why can a cleaned OB read return a backing block marked as infected?
5. Why does Profile B return zero for target frequency?
6. Why do 32 and 40 not need to be competing Sequence C totals?

<details>
<summary>Answers</summary>

1. XOR is reversible with any key. Compare the key with independent source
   literals to check its provenance.
2. A frame and a minute have different units. The minute count is an
   independently supplied aggregate capped at 60.
3. The rule is strictly less than 21 days.
4. The result describes the operator view. The backing pointer identifies the
   stored model record, not a cleaned byte copy.
5. The explicit numerical target narrative applies to sequence A. Zero means
   unknown for B.
6. The first counts static blocks. The second adds the intended generated
   blocks.

</details>
