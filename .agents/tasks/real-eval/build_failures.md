# Feature build failures (plan item 14a)

None. `phylax build --workers 2` (2026-12-07 13:24:33 to 13:33:20, exit 0) featurized all 516
uncached manifest rows and reported "0 failures"; build.err.log is empty. Every one of the 1002
manifest rows has `.cache/features/v8/<sha256>.npz`. Details: features-log.md.
