# Platform Routing And Full-Stream Retrieval

## Route Contract: platform-routing/v1

`platform_routing.json` records `mode` (linux/esxi/mixed/unknown), per-platform
record counts, reason counts, bounded evidence-line examples, playbooks and
current `facet_counts`. Every sample carries `analysis_route` with platform,
reason and the precise metadata basis. Source declarations are not events;
compact records route after hydration, exactly like legacy envelopes.

The recognized producer IDs in `scripts/platform_routing.py` are contract
identifiers. An absent schema_version routes to unknown with reason missing_schema;
only the exact linux-dfir/v1 schema permits platform selection. An explicit
value other than linux-dfir/v1 (including null or a non-string type) routes to
unknown with reason unsupported_schema, regardless of collector/source_type.
Hydrated compact records use the template schema. This isolates unsupported
facts without rejecting independent supported facts, and is not full schema
validation. Missing schema cannot be rescued by a familiar producer name. Producer IDs are
identifiers, not substring keywords: Linux uses host/process/logs and the other
linux_dfir module names; ESXi uses esxi/esxi_vm_support. Source types procfs/sysfs
support Linux; vm_support/vm_support_archive support ESXi. Generic file/command/
generated types do not choose a platform. The shared linux-dfir/v1 schema name
does not mean Linux. An ESXi stream corroborates or conflicts with a recognized
envelope but does not rescue an unknown producer. Conflicting metadata routes to
unknown with reason metadata_conflict; missing recognition uses
unrecognized_envelope. Generic session metadata may consequently remain unknown.

Neither input filename, source path, body text nor arbitrary `data.os` selects
the platform. No manifest fallback is applied: a bundle-wide label cannot assign
unrecognized facts in merged evidence. Envelope provenance is assumed to follow
the collector contract; routing is not authentication of that provenance.

Mode is an inventory summary, not a global override. Linux plus unknown has
mode linux and requires_unknown_review=true; Linux plus ESXi has mode mixed.
Unknown-only and empty inputs use unknown. A source may contain conflicting
records; no previous record donates a platform to later records.

`platform_samples/<platform>/<facet>.jsonl` has independent per-platform/facet
sample budgets. Unknown facts enter other or quality, not a guessed domain.
ESXi facts outside its explicit streams enter esxi or quality, never a guessed
Linux domain. Old `facet_samples/` files remain compatible but may combine
platforms. Use only files enumerated in the current routing facet_counts; files
from an older tool's reused output directory are not evidence of current coverage.
The builder now requires a fresh output directory with an existing parent and
rejects all existing output directories/files/symlinks rather than changing their
permissions or contents. With --collector-output, the destination must also be
outside that collector directory. POSIX directories/files are created as 0700/0600
even with a permissive umask; Windows permission bits do not enforce POSIX privacy,
so use an ACL-protected parent. Missing parents fail explicitly. A failed build
may leave a private incomplete directory; do not consume it as a successful pack
or rerun into it. Choose another new directory. Counts are full-input counts, whereas
sample files are bounded and cannot prove absence or timeline completeness.

## Search And Retrieve

Commands are relative to the skill directory:

```bash
python3 scripts/search_evidence.py --collector-output /path/to/output \
  --platform esxi --stream facts/esxi_logs --source-contains hostd \
  --contains PowerOffVM --contains ReconfigVM --max-results 100 \
  --out /path/to/analysis-pack/task_matches.jsonl
```

Different filters are ANDed; repeats of one kind are ORed. `--stream` is exact;
`--facet` uses the domain classifier followed by the same route isolation as
platform_samples, even without a platform filter; `--platform` uses the route
contract. In mixed input always pair a domain filter with its platform.
`--source-contains` ignores case and normalizes path separators; `--contains`
matches a case-insensitive literal substring in serialized data, including field
names. It is not a regex or a semantic event detector. Start with source-only
retrieval when event wording is unknown, then search actual observed join keys.

Output contains bounded exact hydrated rows with `_evidence_line`, not shortened
samples. Stderr JSON reports scanned_lines, matched_after_line, written, omitted
and next_after_line. Pass next_after_line as `--after-line` for the next page.
Every page scans and validates the entire input, even after the result limit.
Invalid JSON, UTF-8 or source references fail without publishing partial output;
previous output is unchanged and must not be treated as a successful new run.
Source declarations are excluded. All helpers use standard-library Python and
platform-neutral paths, without a local machine dependency.

Search is record-local. A phrase split across compact chunks, alternate wording,
encoded/binary bodies or uncollected sources may not match. Retrieve adjacent
physical rows and verify available raw bytes before interpreting fragments:

```bash
python3 scripts/extract_evidence_lines.py --collector-output /path/to/output \
  --lines 1201,1686-1690 --out /path/to/analysis-pack/evidence_refs.jsonl
```

No-match results cannot establish a clean host. These helpers do not normalize
timestamps, join causal chains automatically, decode all binaries or classify
malware. Preserve physical evidence_line, original source/byte references,
host/session identity and actual event-time uncertainty in the report.

Exact extraction rejects an output that is the input itself or a symlink/hardlink
to it. It validates the entire stream, including unselected rows, with strict
JSON and UTF-8 handling before emitting stdout or atomically replacing an output
file. Missing requested lines, malformed JSON and broken source references fail;
existing output remains unchanged and temporary output is removed on failure.
Do not mistake a previous output file for a successful new extraction.

Collection status omitted is a coverage gap, including budget-limited omissions.
With other usable observations it yields ready_with_gaps, not ready; without
observations it remains no_observations. Retained partial content never supports
absence claims about omitted material.
