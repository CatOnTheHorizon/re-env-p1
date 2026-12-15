"""Envelope-only platform routing for this collector's evidence contract."""

from collections import Counter


# These are producer IDs in linux_dfir, not keywords found in evidence bodies.
LINUX_COLLECTORS = frozenset({
    "host", "time", "timeinfo", "disk", "users", "sessions", "process",
    "network", "persistence", "files", "packages", "kernel", "logs",
    "container", "browser", "system", "scanner",
})
ESXI_COLLECTORS = frozenset({"esxi", "esxi_vm_support"})
SOURCE_PLATFORMS = {"vm_support": "esxi", "vm_support_archive": "esxi",
                    "procfs": "linux", "sysfs": "linux"}


def route_record(record):
    if "schema_version" not in record:
        return {"platform": "unknown", "reason": "missing_schema", "basis": []}
    if "schema_version" in record and record["schema_version"] != "linux-dfir/v1":
        return {"platform": "unknown", "reason": "unsupported_schema",
                "basis": ["schema_version:unsupported"]}
    signals = []
    collector = record.get("collector")
    source_type = record.get("source_type")
    if isinstance(collector, str):
        if collector in ESXI_COLLECTORS:
            signals.append(("collector:" + collector, "esxi"))
        elif collector in LINUX_COLLECTORS:
            signals.append(("collector:" + collector, "linux"))
    if isinstance(source_type, str) and source_type in SOURCE_PLATFORMS:
        signals.append(("source_type:" + source_type, SOURCE_PLATFORMS[source_type]))
    # A declared ESXi stream can corroborate or contradict the producer, but
    # cannot identify a platform on its own for an unknown producer.
    stream = record.get("stream")
    if signals and isinstance(stream, str) and stream.startswith("facts/esxi_"):
        signals.append(("stream:esxi_contract", "esxi"))
    platforms = {platform for _, platform in signals}
    return {"platform": next(iter(platforms)) if len(platforms) == 1 else "unknown",
            "reason": "metadata_conflict" if len(platforms) > 1 else
                      "recognized_envelope" if signals else "unrecognized_envelope",
            "basis": [basis for basis, _ in signals]}


def routed_facets(stream, platform, facets):
    """Isolate domains without changing the legacy facet classifier."""
    if platform == "unknown":
        return ["quality"] if "quality" in facets else ["other"]
    if platform == "esxi" and not stream.startswith("facts/esxi_"):
        return ["quality"] if "quality" in facets else ["esxi"]
    return facets


class PlatformRouting:
    def __init__(self):
        self.counts = Counter()
        self.reasons = Counter()
        self.examples = {}

    def observe(self, record, line_no):
        route = route_record(record)
        self.counts[route["platform"]] += 1
        self.reasons[route["reason"]] += 1
        examples = self.examples.setdefault(route["platform"], [])
        if len(examples) < 20:
            examples.append({"evidence_line": line_no, **route})
        return route

    def summary(self):
        known = [name for name in ("linux", "esxi") if self.counts[name]]
        return {"schema_version": "platform-routing/v1",
                "mode": "mixed" if len(known) == 2 else known[0] if known else "unknown",
                "record_counts": {name: self.counts[name] for name in ("linux", "esxi", "unknown")},
                "reason_counts": dict(self.reasons), "examples": self.examples,
                "requires_unknown_review": bool(self.counts["unknown"]),
                "playbooks": {name: "ESXi Host Investigation" if name == "esxi" else
                              "Linux module and scenario playbooks" for name in known},
                "sample_roots": {name: "platform_samples/" + name for name in self.counts},
                "policy": "Route each fact independently; unknown/conflicting facts require provenance review. "
                          "Never apply a global platform to mixed evidence. No filename/body/manifest fallback."}
