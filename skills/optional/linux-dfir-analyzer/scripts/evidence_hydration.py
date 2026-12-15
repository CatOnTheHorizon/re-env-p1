"""Strict, streaming expansion of source-reference/v1 evidence records."""

from copy import deepcopy
import json


class HydrationError(ValueError):
    """The evidence cannot be expanded without losing provenance."""


LOG_FIELDS = {
    "raw_line", "line_number", "chunk_index", "raw_byte_offset",
    "raw_byte_length", "continued",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HydrationError("duplicate JSON field: " + key)
        result[key] = value
    return result


class EvidenceHydrator:
    def __init__(self):
        self.sources = {}

    def read(self, line, line_no, read_only=False):
        try:
            record = json.loads(line, object_pairs_hook=_unique_object)
            return self.expand(record, read_only=read_only)
        except HydrationError as exc:
            raise HydrationError(f"evidence line {line_no}: {exc}") from exc

    def expand(self, record, read_only=False):
        if not isinstance(record, dict):
            raise HydrationError("record must be an object")
        kind = record.get("record_type")
        if kind not in ("source", "log"):
            if "source_id" in record or "record_template" in record:
                raise HydrationError("unknown compact record_type")
            return record
        # Full legacy envelopes may also use 'log' as their record type.
        if kind == "log" and "source_id" not in record and "stream" in record:
            return record
        expected = {"record_type", "source_id", "record_template" if kind == "source" else "data"}
        if set(record) != expected:
            raise HydrationError(f"invalid {kind} fields (missing or unexpected fields)")
        source_id = record["source_id"]
        if not isinstance(source_id, str) or not source_id:
            raise HydrationError("source_id must be a nonempty string")
        if kind == "source":
            if source_id in self.sources:
                raise HydrationError("duplicate source_id: " + source_id)
            template = record["record_template"]
            if not isinstance(template, dict) or not isinstance(template.get("data"), dict):
                raise HydrationError("record_template and its data must be objects")
            if template.get("artifact_id") != source_id:
                raise HydrationError("template artifact_id must match source_id")
            if {"source_id", "record_template", "evidence_line", "_evidence_line"} & template.keys():
                raise HydrationError("reserved provenance field in template")
            if LOG_FIELDS & template["data"].keys():
                raise HydrationError("template data contains per-log fields")
            self.sources[source_id] = deepcopy(template)
            return None
        if source_id not in self.sources:
            raise HydrationError("unknown source_id (source must precede log): " + source_id)
        data = record["data"]
        if not isinstance(data, dict) or set(data) != LOG_FIELDS:
            raise HydrationError("log data must contain exactly the six per-log fields")
        if not isinstance(data["raw_line"], str) or type(data["continued"]) is not bool:
            raise HydrationError("raw_line must be a string and continued must be boolean")
        for key in ("line_number", "chunk_index", "raw_byte_offset", "raw_byte_length"):
            if type(data[key]) is not int or data[key] < (1 if key == "line_number" else 0):
                raise HydrationError("invalid nonnegative integer field: " + key)
        # Streaming consumers only read nested provenance. Copying a 150-part
        # fragment manifest for every text line defeats the compact transport.
        # Default callers retain the fully independent, mutable-copy contract.
        if read_only:
            template = dict(self.sources[source_id])
            template["data"] = dict(template["data"])
        else:
            template = deepcopy(self.sources[source_id])
        template["artifact_id"] += f"-L{data['line_number']}-C{data['chunk_index']}"
        template["data"].update(data)
        return template
