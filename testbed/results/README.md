# Experiment results

`testbed/run_experiment.py` writes one directory per experiment here:

```
results/<experiment-id>/
  metadata.json        experiment ID, timestamps, versions, images, configuration hashes
  manifest.json        every scan: target, seed, repetition, command, exit code, output paths
  ground_truth.json    copy of the ground truth used
  seeds.json           copy of the seed manifest (seeds supplied to the scanner)
  scans/<scan-id>.json        raw `sergak active --json` output (stdout)
  scans/<scan-id>.stderr.txt  scanner messages (stderr)
  scans/<scan-id>.passive.json  `sergak passive --json` output (T_cov(page) targets only)
  evaluation.json      written by testbed/evaluate.py
  summary.md           written by testbed/evaluate.py
```

Directory contents are ignored by git (`testbed/.gitignore`). An existing experiment
directory is never overwritten. Archive the whole directory after a live run.

With `--repeat N` every scan runs N times; repetition 1 keeps the scan ID, later ones
are `<scan-id>--r<N>`. Manifest fields read by the evaluator: `scan_id`, `target`,
`seed`, `output`, `exit_code`, optional `repetition` (default 1) and `passive_output`.
