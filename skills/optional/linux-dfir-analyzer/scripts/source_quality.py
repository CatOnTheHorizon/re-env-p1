"""Summarize local evidence gaps without invalidating independent sources."""

from collections import Counter


def incomplete(data):
    status = str(data.get("status", "")).lower()
    return (status in ("partial", "truncated", "error", "failed", "timeout",
                       "permission_denied", "unavailable", "absent", "missing", "skipped", "omitted")
            or data.get("complete") is False or data.get("truncated") is True
            or data.get("exists") is False or bool(data.get("error"))
            or data.get("exit_code") not in (None, 0, "0", ""))


class SourceQuality:
    def __init__(self):
        self.observations = 0
        self.partial_observations = 0
        self.gaps = {}
        self.not_applicable = 0
        self.scope_records = Counter()

    def observe(self, record, line):
        data = record.get("data")
        if not isinstance(data, dict):
            return
        stream = record.get("stream", "")
        status = str(data.get("status", "")).lower()
        if status in ("disabled", "not_applicable", "unsupported"):
            self.not_applicable += 1
            return
        partial = incomplete(data)
        undecoded = data.get("parsing_status") in ("binary_unparsed", "incomplete_source")
        error = stream == "errors" or "error" in str(record.get("record_type", ""))
        if stream not in ("errors", "collection_log") and not error:
            # A retained prefix can support positive observations, never claims
            # that an event is absent from the complete original source.
            if partial:
                if any(data.get(k) for k in ("raw_line", "content", "output")):
                    self.partial_observations += 1
            elif not undecoded and status not in ("absent", "skipped", "missing"):
                self.observations += 1
        if not (partial or error or undecoded):
            return
        code = str(data.get("code") or data.get("parsing_status") or status or "diagnostic")
        scope = data.get("failure_scope")
        if "failure_scope" not in data:
            scope = "member" if not error and (partial or undecoded) else "unknown"
        elif scope not in ("member", "archive", "collection"):
            scope = "unknown"
        if code in ("fatal_import_error", "import_interrupted", "native_diagnostic_gap"):
            scope = "collection"
        elif code in ("gzip_integrity", "archive_error"):
            scope = "archive"
        source = str(record.get("source_path") or data.get("source_path") or "unknown")
        if source in ("unknown", "/collection", "/vm-support") and scope == "member":
            scope = "unknown"
        self.scope_records[scope] += 1
        gap = self.gaps.setdefault(source, {
            "source_path": source, "first_evidence_line": line,
            "last_evidence_line": line, "record_count": 0,
            "codes": [], "raw_artifact_refs": [], "failure_scopes": [],
            "boundary": "Member-level gap; inspect dependencies before applying conclusions. Independent evidence remains usable."
        })
        gap["last_evidence_line"] = line
        gap["record_count"] += 1
        if code not in gap["codes"] and len(gap["codes"]) < 20:
            gap["codes"].append(code)
        ref = record.get("raw_artifact_ref") or data.get("raw_copy_ref")
        if ref and ref not in gap["raw_artifact_refs"] and len(gap["raw_artifact_refs"]) < 20:
            gap["raw_artifact_refs"].append(ref)
        if scope and scope not in gap["failure_scopes"]:
            gap["failure_scopes"].append(scope)
        if (scope in ("archive", "collection", "unknown")
                or source in ("unknown", "/collection", "/vm-support")):
            gap["boundary"] = "Archive, collection-level or unknown scope; inspect the cited record before assessing coverage."

    def summary(self, invalid_json_count):
        usable = self.observations + self.partial_observations > 0
        has_gaps = bool(self.gaps or invalid_json_count)
        examples = sorted(self.gaps.values(), key=lambda g: (
            not any(s in ("unknown", "collection", "archive") for s in g["failure_scopes"]),
            g["first_evidence_line"]))
        scope_examples = {}
        for gap in examples:
            for scope in gap["failure_scopes"]:
                scope_examples.setdefault(scope, gap)
        return {
            "analysis_status": ("ready_with_gaps" if has_gaps else "ready") if usable else "no_observations",
            "observation_record_count": self.observations,
            "partial_content_record_count": self.partial_observations,
            "not_applicable_record_count": self.not_applicable,
            "affected_source_count": len(self.gaps),
            "affected_source_examples": examples[:200],
            "affected_source_examples_truncated": len(self.gaps) > 200,
            "failure_scope_record_counts": dict(self.scope_records),
            "failure_scope_examples": scope_examples,
            "policy": "Analyze independent evidence normally. Partial content supports only observed facts; gaps never establish absence or a clean host. Counts are records, not unique events or proof of complete coverage.",
            "integrity_boundary": "Malformed source-reference provenance remains fatal; member-level collection gaps do not abort analysis."
        }
