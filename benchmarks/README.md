# Local performance checks

With Crystal 1.22 or newer, from the repository root, build once and pass any subset of the tab-separated cases on standard input.

```sh
crystal build --release benchmarks/run.cr -o /tmp/measure
/tmp/measure < benchmarks/cases.tsv
head -n 10 benchmarks/cases.tsv | /tmp/measure
```

Columns are operation, fixture, scale and expected CRC32 of the result summary.
Omit the checksum when exploring a new input. The runner appends median nanoseconds
and GC-allocated bytes per operation over five warmed batches. Fixture generation
and checksumming are outside the timed region. Allocation counts are approximate
and exclude native allocations. They do not measure peak resident memory.

For comparisons build the same runner against both revisions with the same compiler
and dependencies, run on an idle machine and repeat noisy cases. Checksums flag
changes in the measured result and supplement the full spec suite.

Scale counts vectors, alternating two metric profiles. Each end-to-end operation includes parsing except for the isolated metric split. Checksums cover counts, versions, scores, metric maps or canonical strings.

Metric validation cases focus on versions 1 through 3.1, including all 22 metrics in the optional fixture. Scale counts inputs. The results check accepted counts, severity, metric lookups and canonical spelling.

Use `--fixed` to run exactly 100 operations per case in a single batch.
This mode reports the mean per operation and is intended for whole-process measurements.
Without that flag the runner uses warmed batches as described above.

Metric decoding cases include base and extended vectors through version 4. Scale counts vectors. Each result checks the decoded pairs, last pair, version, selected code or complete rebuilt vector.
