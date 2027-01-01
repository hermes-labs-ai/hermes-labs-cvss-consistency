# Hermes Labs CVSS consistency challenge scorer

An offline, read-only CLI that checks whether CVSS 3.0 and 3.1 base scores stored in local CVE 5.x JSON records agree with their vectors. It never fetches data or tests a target.

It is a deterministic check: the same input JSON always produces the same
score/vector consistency verdict, with no model calls, network access, or
randomness — so a CVSS score-and-vector contradiction is either reported or
it isn't, the same way on every run.

To look up one published CVE without installing anything, use the
[CVE score check](https://hermes-labs.ai/cve-score-check) in your browser.

## Does the CVSS score in your CVE record match its vector?

Put your CVE ID in the first line and paste both lines into a terminal. They
download that one public record from the CVE Program's record service and check it.

Run this in an empty folder. The download replaces any existing `record.json`.
To check a local draft, run only the second line.

```console
curl -fsS -o record.json https://cveawg.mitre.org/api/cve/CVE-2024-3094 &&
uvx --from git+https://github.com/hermes-labs-ai/hermes-labs-cvss-consistency@v0.1.0 hermes-labs-cvss-consistency record.json --format text
```

If your draft has another name, put that name in place of `record.json`.
This needs [uv](https://docs.astral.sh/uv/getting-started/installation/)
and Git. The first run downloads the checker. The check itself runs on your
computer and sends the record nowhere.

A match exits with `0`:

```text
consistent CVE-2024-3094 cvssV3_1 10 -> 10.0 /containers/cna/metrics/1/cvssV3_1
```

A mismatch exits with `1`. This is an [earlier copy of CVE-2026-14216](https://raw.githubusercontent.com/hermes-labs-ai/hermes-labs-cvss-consistency/v0.1.0/fixtures/CVE-2026-14216.before.json),
which has since been corrected:

```text
mismatch   CVE-2026-14216 cvssV3_1 5.3 -> 6.5 /containers/adp/0/metrics/0/cvssV3_1
```

The first number is the score in the record. The second is the score computed
from its vector. The path shows where the score is: `cna` is the CVE's assigning
organization, `adp` is another provider that added data. You get one line for
each CVSS 3 score. Run `echo $?` directly afterwards to see the exit code.

Exit `2` means at least one check could not be completed. That alone does not mean
a score is wrong. Other scores in the record still get their own line:

| What you see | What it means |
| --- | --- |
| `no supported cvssV3_0 or cvssV3_1 metric found` | The record has no CVSS 3.0 or 3.1 score, for example only CVSS 2.0 or 4.0, or none at all. |
| `JSONDecodeError` | The file is not JSON, for example a saved web page. |
| `invalid ... -> None` | A score or vector is missing or malformed. Use `--format json` to see the reason. |

If `curl` reports `404`, the service has no record under that ID and no check runs.

**Limits:** it checks CVSS 3.0 and 3.1 base scores only. It checks the arithmetic,
not whether the rating is right for the vulnerability. A mismatch does not tell
you whether the score or the vector needs to change.

Without uv, install the same version with pip (Python 3.9 or newer, and Git):

```console
python3 -m venv cvss-check
cvss-check/bin/python -m pip install git+https://github.com/hermes-labs-ai/hermes-labs-cvss-consistency@v0.1.0
cvss-check/bin/hermes-labs-cvss-consistency record.json --format text
```

## How Hermes Labs verified 36 CISA corrections

If an agent brings you everything rated High or Critical, which records make the list?
Two public records said **8.4 (High)**. Their own inputs gave **6.2 (Medium)**.

In [What changes when a vulnerability rating drops from High to Medium?](reports/2026-12-cisa-cvss/README.md),
Rolando Bosch explains how that difference can affect what gets reviewed and when a fix is due.
Hermes Labs verified [all 36 CISA corrections](reports/2026-12-cisa-cvss/corrections.csv).
The [machine-readable timeline](reports/2026-12-cisa-cvss/trace.json) separates the published
corrections from six later reports covering 7,095 records.

## Replay the correction

```console
git clone https://github.com/hermes-labs-ai/hermes-labs-cvss-consistency.git
cd hermes-labs-cvss-consistency
python -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[test]'
python -m hermes_labs_cvss_consistency --version
before_exit=0
python -m hermes_labs_cvss_consistency fixtures/CVE-2026-14216.before.json || before_exit=$?
after_exit=0
python -m hermes_labs_cvss_consistency fixtures/CVE-2026-14216.after.json || after_exit=$?
printf 'before exit: %s (expected 1); after exit: %s (expected 0)\n' "$before_exit" "$after_exit"
test "$before_exit" -eq 1 && test "$after_exit" -eq 0
```

The before fixture reports the CISA ADP score mismatch (`5.3` stated, `6.5` computed) and exits `1`. The corrected after fixture computes `6.5` and exits `0`. The final `test` makes the example fail if either exit differs from expectation.

The CVSS rule proposal and its placement question are posted in the [cve-schema discussion #505](https://github.com/CVEProject/cve-schema/discussions/505#discussioncomment-20354958). For interrupted-check handling, coordination is posted on [cve-validation-library issue #62](https://github.com/CVEProject/cve-validation-library/issues/62#issuecomment-7664761977), and [draft PR #65 targets `dev`](https://github.com/CVEProject/cve-validation-library/pull/65). These are proposals. Maintainers have not adopted them, and no deployment is claimed.

Use the checker on one CVE JSON object, a JSON array of records, or several local files:

```console
python -m hermes_labs_cvss_consistency record.json --format json
hermes-labs-cvss-consistency records-a.json records-b.json --format text
```

JSON output has a stable top-level envelope with the tool and schema versions, resolved `cvss` dependency version, file errors, and metric results. Each result contains `cve_id`, `record_index`, `metric_version`, `vector`, `stated_score`, `computed_score`, `status`, `json_path`, and `metric_source`. The record index, JSON Pointer path, and provider metadata make repeated array records and CNA versus ADP metrics distinguishable. Results are ordered by input, path, and metric version; object keys are sorted when serialized.

Statuses are `consistent`, `mismatch`, and `invalid`. Exit `0` means every metric is valid and consistent, `1` means at least one valid metric mismatches, and `2` means an input is malformed, contains no supported metric, or contains an invalid metric. The calculation dependency is pinned to `cvss==3.6`.

The fixtures preserve the complete public records at their source commits. [`fixtures/provenance.json`](fixtures/provenance.json) records repositories, paths, commits, retrieval date, source hashes, shipped hashes, and the sole byte-level transformation. The historical scanner is archived separately with its exact hash and scope in [`archive/README.md`](archive/README.md).

This fixture replay checks the CVSS score/vector inconsistency corrected in [CISA Vulnrichment issue #333](https://github.com/cisagov/vulnrichment/issues/333). It does not reproduce the original time-bounded corpus audit, vulnerability behavior, or exploitation.

CISA confirmed the correction in the issue, and the refreshed record appears in [Vulnrichment commit `4dad138`](https://github.com/cisagov/vulnrichment/commit/4dad1386622ef620991b1f7e886a92a9fd9c7d73). The exact corrected fixture comes from upstream [cvelistV5 commit `fa52a90`](https://github.com/CVEProject/cvelistV5/commit/fa52a90c974f64966065f0beb9f4ffcefaf1208f); the later Vulnrichment update bundled 114 files and should not be read as a standalone numeric correction diff.

The original fixed-snapshot run recorded 178,776 JSON records seen, 5,324 eligible CISA ADP records, and 1,060 CVSS 3.x metrics checked. Those historical counts are tied to result SHA-256 `463f28d4ba2e3bdb2eadc81758d0cb80481ab40565b616653a2fe22d1c51d6ce`; they are not output from this fixture replay.

## GitHub Action scorer

This Action does not check CVE records. It scores answers to a fixed ten-case
quiz. To check a record, use [the command above](#does-the-cvss-score-in-your-cve-record-match-its-vector).

The root [`action.yml`](action.yml) scores a caller-owned predictions JSON file
against this fixed ten-case starter manifest. Pin a released immutable commit
when using it in CI. It returns the exact score receipt, a scoped job summary, and a local receipt
path; it does not upload artifacts. Prediction files are limited to 64 KiB. Set `fail-on-mismatch: "true"` only when a
non-perfect result should fail the job.

```yaml
- uses: hermes-labs-ai/hermes-labs-cvss-consistency@4b0985b442cef0069d18de5c4811c433a2c77209
  with:
    predictions-path: results/predictions.json
    fail-on-mismatch: "false"
```

## Public CVSS consistency challenge scorer

[Run the ten-case CVSS consistency challenge scorer](benchmark/README.md), score
your own checker or normalize saved structured model answers without provider
credentials, and share a reproducible result through the benchmark issue form.
The versioned starter set includes public before/after fixtures and synthetic
edge cases; it is not a held-out corpus evaluation or a provider comparison.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for environment setup, running
`tests/test_replay.py`, fixture/provenance handling, and how to report a
security issue.

## License and citation

The checker software is MIT licensed. The copied public records retain their upstream terms: CISA publishes Vulnrichment under [CC0-1.0](https://github.com/cisagov/vulnrichment/blob/develop/LICENSE), and cvelistV5 directs record users to the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse). Citation metadata for this software is available in [`CITATION.cff`](CITATION.cff). The companion case study is at <https://hermes-labs.ai/case-studies/cisa-vulnrichment-score-consistency>.
