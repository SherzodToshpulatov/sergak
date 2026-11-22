# Experiment results

`testbed/run_experiment.py` writes one directory per experiment here:

```
results/<experiment-id>/
  metadata.json        experiment ID, timestamps, versions, images, configuration hashes
  manifest.json        every scan: target, seed, command, exit code, output paths
  ground_truth.json    copy of the ground truth used
  seeds.json           copy of the seed manifest (seeds supplied to the scanner)
  scans/<scan-id>.json        raw `sergak active --json` output (stdout)
  scans/<scan-id>.stderr.txt  scanner messages (stderr)
  evaluation.json      written by testbed/evaluate.py
  summary.md           written by testbed/evaluate.py
```

Directory contents are ignored by git (`testbed/.gitignore`). An existing experiment
directory is never overwritten. Archive the whole directory after a live run.
