#!/usr/bin/env python3
"""Build a compact analysis pack from linux_dfir ai/evidence.jsonl."""

from __future__ import annotations

import argparse
import collections
import heapq
import json
import os
from pathlib import Path
from typing import Any

from evidence_hydration import EvidenceHydrator, HydrationError
from source_quality import SourceQuality
from platform_routing import PlatformRouting, routed_facets


STREAM_FACETS = {
    "entities/container": ("container",),
    "entities/file": ("files_packages",),
    "entities/kernel_module": ("kernel",),
    "entities/package": ("files_packages",),
    "entities/persistence_file": ("persistence", "files_packages"),
    "entities/process": ("process",),
    "entities/socket": ("network",),
    "entities/systemd_unit": ("persistence",),
    "errors": ("quality",),
    "facts/arp": ("network",),
    "facts/audit_events": ("sessions", "logs"),
    "facts/auth_events": ("sessions", "logs"),
    "facts/command_observations": ("network", "files_packages"),
    "facts/cron_entries": ("persistence",),
    "facts/dhcp_leases": ("network",),
    "facts/dns_config": ("network",),
    "facts/file_attributes": ("files_packages",),
    "facts/file_flags": ("files_packages",),
    "facts/file_hashes": ("files_packages",),
    "facts/file_package_owners": ("files_packages",),
    "facts/journal_events": ("logs",),
    "facts/kernel_consistency": ("kernel",),
    "facts/kernel_security": ("kernel",),
    "facts/log_events": ("logs", "sessions"),
    "facts/network_counters": ("network",),
    "facts/network_flows": ("network",),
    "facts/network_persistence": ("network", "persistence"),
    "facts/package_integrity": ("files_packages",),
    "facts/pam_persistence": ("persistence",),
    "facts/persistence_items": ("persistence",),
    "facts/process_lineage": ("process",),
    "facts/recent_files": ("files_packages",),
    "facts/routes": ("network",),
    "facts/session_observations": ("sessions",),
    "timeline": ("timeline",),
}

STREAM_PREFIX_FACETS = (
    ("entities/container", ("container",)),
    ("facts/container", ("container",)),
    ("facts/file_", ("files_packages",)),
    ("facts/kernel_", ("kernel",)),
    ("facts/network_", ("network",)),
    ("facts/package_", ("files_packages",)),
    ("facts/process_", ("process",)),
    ("facts/session_", ("sessions",)),
)

COLLECTOR_FACETS = {
    "browser": ("browser",),
    "container": ("container",),
    "files": ("files_packages",),
    "kernel": ("kernel",),
    "logs": ("logs",),
    "network": ("network",),
    "packages": ("files_packages",),
    "persistence": ("persistence",),
    "process": ("process",),
}

FACET_KEYWORDS = {
    "sessions": ("session", "auth", "login", "sudo", "wtmp", "btmp", "lastlog"),
    "persistence": (
        "persistence",
        "cron",
        "pam",
        "systemd",
        "autorun",
        "profile",
        "sudoers",
        "authorized",
        "xdg",
        "rc.local",
        "init.d",
        "upstart",
    ),
    "network": (
        "network",
        "socket",
        "flow",
        "dns",
        "route",
        "arp",
        "neighbor",
        "dhcp",
        "proxy",
        "tunnel",
        "firewall",
        "conntrack",
    ),
    "process": ("process", "lineage", "procfs"),
    "files_packages": ("file", "package", "hash", "integrity", "suid", "sgid", "recent"),
    "kernel": ("kernel", "module", "rootkit", "sysctl", "taint", "lockdown", "lsm"),
    "logs": ("log", "journal", "audit", "syslog"),
    "container": ("container", "cgroup", "namespace", "podman", "docker", "kubernetes", "cri-o"),
    "browser": ("browser", "history", "cookie", "bookmark", "download"),
    "quality": ("error", "absent", "permission", "status", "skipped"),
    "timeline": ("timeline",),
}

IMPORTANT_KEYS = {
    "content",
    "output",
    "status",
    "error",
    "issues",
    "exit_code",
    "log_type",
    "raw_line",
    "version",
    "build",
    "capability",
    "available",
    "supported",
    "truncated",
    "content_encoding",
    "size",
    "observed_start",
    "observed_end",
    "client",
    "session",
    "opID",
    "vmID",
    "op_id",
    "vm_id",
    "chunk_index",
    "raw_byte_offset",
    "raw_byte_length",
    "continued",
    "start_byte_observed",
    "first_line_may_be_partial",
    "line_number_origin",
    "capture_direction",
    "compressed_raw_ref",
    "key_values",
    "absent_reason",
    "actual_md5",
    "append_only",
    "category",
    "cmdline",
    "command",
    "commands",
    "container_id",
    "cwd",
    "entity_id",
    "entity_type",
    "event_type",
    "exe",
    "exists",
    "expected_md5",
    "file_exists",
    "flow_kind",
    "gid",
    "hash_available",
    "immutable",
    "item_type",
    "line_number",
    "lineage_key",
    "manager",
    "message",
    "mode",
    "mtime",
    "package_conffile",
    "package_key",
    "package_name",
    "parent_key",
    "path",
    "pid",
    "ppid",
    "process_name",
    "process_session_id",
    "raw_copy_ref",
    "remote_addr",
    "remote_address",
    "remote_port",
    "script_path",
    "service",
    "session_key",
    "sha256",
    "socket",
    "source_file",
    "target_path",
    "target_user",
    "timestamp",
    "tty",
    "uid",
    "unit",
    "user",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a compact linux_dfir analysis pack.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--collector-output", help="Collector output directory containing ai/evidence.jsonl")
    source.add_argument("--evidence", help="Path to ai/evidence.jsonl")
    parser.add_argument("--out", required=True, help="Output directory for the analysis pack")
    parser.add_argument("--max-examples", type=int, default=80, help="Max representative records per facet")
    parser.add_argument("--max-string", type=int, default=500, help="Max string length inside samples")
    parser.add_argument("--max-list", type=int, default=12, help="Max list length inside samples")
    parser.add_argument("--max-dict", type=int, default=40, help="Max dict keys inside samples")
    return parser.parse_args()


def evidence_path(args: argparse.Namespace) -> Path:
    if args.evidence:
        return Path(args.evidence)
    return Path(args.collector_output) / "ai" / "evidence.jsonl"


def shrink(value: Any, max_string: int, max_list: int, max_dict: int) -> Any:
    if isinstance(value, str):
        if len(value) > max_string:
            return value[:max_string] + "...<truncated>"
        return value
    if isinstance(value, list):
        result = [shrink(item, max_string, max_list, max_dict) for item in value[:max_list]]
        if len(value) > max_list:
            result.append({"truncated_items": len(value) - max_list})
        return result
    if isinstance(value, dict):
        items = list(value.items())
        selected = items[:max_dict]
        result = {str(k): shrink(v, max_string, max_list, max_dict) for k, v in selected}
        if len(items) > max_dict:
            result["_truncated_keys"] = len(items) - max_dict
        return result
    return value


def compact_data(data: Any, args: argparse.Namespace) -> Any:
    if not isinstance(data, dict):
        return shrink(data, args.max_string, args.max_list, args.max_dict)
    selected: dict[str, Any] = {}
    for key in sorted(data):
        if key in IMPORTANT_KEYS or any(token in key for token in ("time", "owner", "exec", "remote", "source")):
            selected[key] = data[key]
    if not selected:
        for key in list(data)[:20]:
            selected[key] = data[key]
    return shrink(selected, args.max_string, args.max_list, args.max_dict)


def record_facets(stream: str, collector: str, record_type: str, data: Any, source_path: str = "") -> list[str]:
    # Quality events are not observations of the command they failed to collect.
    if stream in ("errors", "collection_log"):
        return ["quality"]
    if stream.startswith("facts/esxi_"):
        facets = {"esxi"}
        values = data if isinstance(data, dict) else {}
        status = str(values.get("status", "")).lower()
        partial = (status in ("partial", "truncated") or values.get("truncated") is True
                   or values.get("complete") is False or values.get("exit_code") not in (None, 0, "0", ""))
        observed = any(values.get(key) for key in ("raw_line", "message", "output", "content"))
        if partial:
            facets.add("quality")
            if not observed:
                return ["esxi", "quality"]
        elif (status and status not in ("ok", "success", "collected", "complete")) or values.get("exists") is False or values.get("error"):
            return ["esxi", "quality"]
        if stream == "facts/esxi_logs":
            facets.add("logs")
            if values.get("log_type") in ("auth", "shell", "hostd", "vpxa", "rhttpproxy", "envoy-access"):
                facets.add("sessions")
        elif stream == "facts/esxi_commands":
            facets.update({
                "network": ("network",), "vib": ("files_packages",),
                "module": ("kernel",), "process": ("process",),
                "filesystem_metadata": ("files_packages",),
                "version": ("quality",), "capability": ("quality",),
            }.get(values.get("category"), ()))
        elif stream == "facts/esxi_config":
            facets.add("files_packages")
            if values.get("category") in ("cron", "local.sh", "ssh"):
                facets.add("persistence")
            elif values.get("category") == "accounts":
                facets.add("sessions")
        # Native support members carry their original path rather than our
        # command/category labels. Classify that source, never its verdict.
        member = source_path.replace("\\", "/").split("::", 1)[0].lower()
        base = member.rsplit("/", 1)[-1]
        if stream == "facts/esxi_logs":
            log_name = base.split(".", 1)[0]
            if log_name in ("auth", "shell", "hostd", "vpxa", "vmauthd", "rhttpproxy", "envoy-access"):
                facets.add("sessions")
            if log_name in ("vmkernel", "vmkwarning"):
                facets.add("kernel")
        elif stream == "facts/esxi_commands":
            if base.startswith(("localcli_network-", "esxcli_network-", "esxcfg-route_", "esxcfg-vswitch_", "esxcfg-vmknic_", "net-stats_", "tracenet")):
                facets.add("network")
            if base.startswith(("ps_", "vmkvsitools_lsof", "localcli_vm-process-", "localcli_system-process-", "esxcli_vm-process-", "esxcli_system-process-", "memstats_", "uwstats_")):
                facets.add("process")
            if base.startswith(("vmkload_mod_", "esxcfg-module_", "localcli_system-settings-kernel-", "esxcli_system-settings-kernel-")):
                facets.add("kernel")
            if base.startswith(("localcli_system-account-", "esxcli_system-account-",
                                "localcli_system-permission-", "esxcli_system-permission-")):
                facets.add("sessions")
            if base.startswith(("localcli_software-", "esxcli_software-", "sh_-c-binmd5sum")) or values.get("category") == "binary_hash":
                facets.add("files_packages")
        elif stream == "facts/esxi_config":
            if any(part in member for part in ("/etc/ssh/", "/etc/pam.d/", "/etc/rc.local", "/etc/cron", "/var/spool/cron/")) or base in ("vmautostart.xml", "inetd.conf"):
                facets.add("persistence")
            if base in ("passwd", "group", "authorization.xml"):
                facets.add("sessions")
            if "/etc/vmware/firewall/" in member:
                facets.add("network")
        return sorted(facets)
    facets = set(STREAM_FACETS.get(stream, ()))
    for prefix, prefix_facets in STREAM_PREFIX_FACETS:
        if stream.startswith(prefix):
            facets.update(prefix_facets)
    facets.update(COLLECTOR_FACETS.get(collector, ()))

    haystack = " ".join([stream, collector, record_type])
    if isinstance(data, dict):
        for key in ("category", "item_type", "entity_type", "event_type", "manager", "path", "source_file"):
            if key in data:
                haystack += " " + str(data[key])
    haystack = haystack.lower()
    for facet, keywords in FACET_KEYWORDS.items():
        if any(keyword in haystack for keyword in keywords):
            facets.add(facet)
    return sorted(facets) or ["other"]


def score_record(rec: dict[str, Any], data: Any) -> int:
    score = 0
    stream = str(rec.get("stream", ""))
    record_type = str(rec.get("record_type", ""))
    if isinstance(data, dict):
        if data.get("exists") is True:
            score += 8
        if data.get("exists") is False:
            score -= 4
        if data.get("absent_reason"):
            score -= 2
        for key in ("command", "commands", "cmdline", "socket", "remote_addr", "remote_address", "path", "sha256"):
            if data.get(key):
                score += 3
        if data.get("source_file") or data.get("raw_copy_ref"):
            score += 1
    if "error" in stream or "error" in record_type:
        score -= 3
    if "status" in record_type:
        score -= 2
    return score


def push_sample(heap: list[tuple[int, int, dict[str, Any]]], score: int, line_no: int, sample: dict[str, Any], limit: int) -> None:
    item = (score, line_no, sample)
    if len(heap) < limit:
        heapq.heappush(heap, item)
        return
    if item > heap[0]:
        heapq.heapreplace(heap, item)


def update_time_range(value: Any, time_range: dict[str, str | None], non_epoch_time_range: dict[str, str | None]) -> None:
	if not isinstance(value, str) or "T" not in value:
		return
	current_min = time_range["min"]
	current_max = time_range["max"]
	if current_min is None or value < current_min:
		time_range["min"] = value
	if current_max is None or value > current_max:
		time_range["max"] = value
	if value < "2000-01-01T00:00:00Z":
		return
	current_min = non_epoch_time_range["min"]
	current_max = non_epoch_time_range["max"]
	if current_min is None or value < current_min:
		non_epoch_time_range["min"] = value
	if current_max is None or value > current_max:
		non_epoch_time_range["max"] = value


def collect_value_counters(data: Any, counters: dict[str, collections.Counter[str]]) -> None:
    if not isinstance(data, dict):
        return
    for key in ("user", "target_user", "remote_addr", "remote_address", "unit", "service", "package_name", "path", "flow_kind"):
        value = data.get(key)
        if value is None or value == "":
            continue
        counters[key][str(value)] += 1
    socket = data.get("socket")
    if isinstance(socket, dict):
        remote = socket.get("remote_address")
        port = socket.get("remote_port")
        if remote and remote not in ("0.0.0.0", "::", "*"):
            counters["socket_remote"][f"{remote}:{port}"] += 1


def write_json(path: Path, value: Any) -> None:
    with private_text(path) as handle:
        handle.write(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def private_text(path: Path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                     "w", encoding="utf-8")


def main() -> int:
    args = parse_args()
    evidence = evidence_path(args)
    out = Path(args.out)
    facet_dir = out / "facet_samples"
    if not evidence.is_file():
        raise SystemExit(f"evidence file not found: {evidence}")
    if args.collector_output and (Path(args.collector_output).resolve() == out.resolve()
                                  or Path(args.collector_output).resolve() in out.resolve().parents):
        raise SystemExit("analysis output must be outside the collector output")
    # A fresh private directory prevents stale results and pre-existing links
    # from redirecting writes into evidence. The parent must already exist.
    out.mkdir(mode=0o700, exist_ok=False)
    facet_dir.mkdir(mode=0o700)
    (out / "platform_samples").mkdir(mode=0o700)

    streams: collections.Counter[str] = collections.Counter()
    collectors: collections.Counter[str] = collections.Counter()
    record_types: collections.Counter[str] = collections.Counter()
    source_paths: collections.Counter[str] = collections.Counter()
    facet_counts: collections.Counter[str] = collections.Counter()
    status_counts: collections.Counter[str] = collections.Counter()
    value_counters: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    facet_heaps: dict[str, list[tuple[int, int, dict[str, Any]]]] = collections.defaultdict(list)
    routed_heaps = collections.defaultdict(list)
    routed_counts = collections.Counter()
    routing = PlatformRouting()
    errors: list[dict[str, Any]] = []
    invalid_json: list[dict[str, Any]] = []
    time_range: dict[str, str | None] = {"min": None, "max": None}
    non_epoch_time_range: dict[str, str | None] = {"min": None, "max": None}

    total = 0
    hydrator = EvidenceHydrator()
    source_quality = SourceQuality()
    with evidence.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, 1):
            total += 1
            try:
                rec = hydrator.read(line, line_no, read_only=True)
            except json.JSONDecodeError as exc:
                invalid_json.append({"line": line_no, "error": str(exc)})
                continue

            if rec is None:
                continue

            source_quality.observe(rec, line_no)
            route = routing.observe(rec, line_no)

            stream = str(rec.get("stream", ""))
            collector = str(rec.get("collector", ""))
            record_type = str(rec.get("record_type", ""))
            data = rec.get("data", {})
            streams[stream] += 1
            collectors[collector] += 1
            record_types[record_type] += 1

            source_path = rec.get("source_path")
            if source_path:
                source_paths[str(source_path)] += 1
            if isinstance(data, dict):
                update_time_range(data.get("timestamp"), time_range, non_epoch_time_range)
                update_time_range(data.get("mtime"), time_range, non_epoch_time_range)
                update_time_range(data.get("ctime"), time_range, non_epoch_time_range)
                if data.get("exists") is False:
                    status_counts["exists_false"] += 1
                if data.get("absent_reason"):
                    status_counts["absent_reason"] += 1
                if data.get("issues"):
                    status_counts["records_with_issues"] += 1
                if stream.startswith("facts/esxi_") and data.get("status"):
                    status_counts["esxi_status:" + str(data["status"])] += 1
                if stream == "collection_log" and data.get("status"):
                    status_counts["collection_status:" + str(data["status"])] += 1
            update_time_range(rec.get("timestamp"), time_range, non_epoch_time_range)

            if stream == "errors" or "error" in record_type:
                if len(errors) < 200:
                    errors.append(
                        {
                            "line": line_no,
                            "stream": stream,
                            "collector": collector,
                            "record_type": record_type,
                            "source_path": source_path,
                            "data": compact_data(data, args),
                        }
                    )

            collect_value_counters(data, value_counters)
            facets = record_facets(stream, collector, record_type, data, str(source_path or ""))
            sample = {
                **rec,
                "evidence_line": line_no,
                "analysis_route": route,
                "stream": stream,
                "collector": collector,
                "record_type": record_type,
                "source_path": source_path,
                "source_type": rec.get("source_type"),
                "source_trust": rec.get("source_trust"),
                "collected_at": rec.get("collected_at"),
                "raw_artifact_ref": rec.get("raw_artifact_ref") or (data.get("raw_copy_ref") if isinstance(data, dict) else None),
                "data": compact_data(data, args),
            }
            if isinstance(data, dict) and "raw_line" in data:
                sample["data"] = dict(data)
                if "raw_line" in data:
                    sample["data"]["raw_line"] = shrink(data["raw_line"], args.max_string, args.max_list, args.max_dict)
            score = score_record(rec, data)
            for facet in facets:
                facet_counts[facet] += 1
                push_sample(facet_heaps[facet], score, line_no, sample, args.max_examples)
            for facet in routed_facets(stream, route["platform"], facets):
                key = (route["platform"], facet)
                routed_counts[key] += 1
                push_sample(routed_heaps[key], score, line_no, sample, args.max_examples)

    overview = {
        "evidence_path": str(evidence),
        "evidence_bytes": evidence.stat().st_size,
        "evidence_mib": round(evidence.stat().st_size / 1024 / 1024, 2),
        "total_lines": total,
		"invalid_json_count": len(invalid_json),
		"time_range": time_range,
		"non_epoch_time_range": non_epoch_time_range,
        "top_streams": streams.most_common(30),
        "top_collectors": collectors.most_common(30),
        "top_record_types": record_types.most_common(30),
        "top_source_paths": source_paths.most_common(30),
    }
    quality = {
        "invalid_json": invalid_json[:200],
        "status_counts": dict(status_counts),
        "error_examples": errors,
        "error_example_count": len(errors),
        "source_availability": source_quality.summary(len(invalid_json)),
    }
    facet_index = {
        "facet_counts": dict(facet_counts),
        "facet_files": {facet: f"facet_samples/{facet}.jsonl" for facet in sorted(facet_heaps)},
    }
    top_values = {key: counter.most_common(50) for key, counter in sorted(value_counters.items())}

    write_json(out / "evidence_overview.json", overview)
    write_json(out / "collection_quality.json", quality)
    write_json(out / "facet_index.json", facet_index)
    write_json(out / "top_values.json", top_values)
    routing_summary = routing.summary()
    routing_summary["facet_counts"] = {
        platform: {facet: count for (route, facet), count in routed_counts.items() if route == platform}
        for platform in routing.counts
    }
    write_json(out / "platform_routing.json", routing_summary)
    for (platform, facet), heap in sorted(routed_heaps.items()):
        folder = out / "platform_samples" / platform
        folder.mkdir(mode=0o700, exist_ok=True)
        with private_text(folder / (facet + ".jsonl")) as handle:
            for _, _, sample in sorted(heap, reverse=True):
                handle.write(json.dumps(sample, ensure_ascii=False, sort_keys=True) + "\n")

    for facet, heap in sorted(facet_heaps.items()):
        samples = [item[2] for item in sorted(heap, reverse=True)]
        with private_text(facet_dir / f"{facet}.jsonl") as handle:
            for sample in samples:
                handle.write(json.dumps(sample, ensure_ascii=False, sort_keys=True) + "\n")

    context = [
        "# Linux DFIR Analysis Pack",
        "",
        f"- Evidence: `{evidence}`",
        f"- Lines: {total}",
        f"- Size: {overview['evidence_mib']} MiB",
        f"- Invalid JSON: {len(invalid_json)}",
        f"- Platform route: {routing_summary['mode']}; unknown records: {routing.counts['unknown']}",
        "- Read platform_routing.json first. Use platform_samples/<platform>/ only with that platform's playbook.",
        "- Mixed input must be analyzed per fact/source, never assigned a single global platform. Unknown/conflicting envelopes require provenance review.",
        "- Missing evidence or unsupported capabilities never establish a clean host.",
        "- facet_samples/ is a compatibility overview, not a platform selector. Use only sample files listed in the current routing facet_counts.",
        f"- Analysis status: {quality['source_availability']['analysis_status']}",
        f"- Sources with gaps: {quality['source_availability']['affected_source_count']}",
        "- Source gaps do not invalidate independent evidence. Read collection_quality.json for affected sources and cite their limitations.",
		f"- Time range: {time_range['min']} to {time_range['max']}",
		f"- Non-epoch time range: {non_epoch_time_range['min']} to {non_epoch_time_range['max']}",
        "",
        "## Top Collectors",
    ]
    context.extend(f"- {name}: {count}" for name, count in collectors.most_common(12))
    context.extend(["", "## Top Streams"])
    context.extend(f"- {name}: {count}" for name, count in streams.most_common(20))
    context.extend(["", "## Facets"])
    if routing.counts["esxi"]:
        context.extend([
            "ESXi-routed evidence: read `platform_samples/esxi/` with the ESXi playbook only.",
            "Samples are bounded, not exhaustive. Missing evidence or unsupported capabilities never establish a clean host.",
        ])
    context.extend(f"- {name}: {count} records, samples in `facet_samples/{name}.jsonl`" for name, count in facet_counts.most_common())
    context.extend(
        [
            "",
            "## Suggested Reading Order",
            "1. `platform_routing.json`",
            "2. `collection_quality.json`",
            "3. Current facets listed under `platform_samples/linux/`: Linux playbooks only, if present.",
            "4. Current facets listed under `platform_samples/esxi/`: ESXi playbooks only, if present.",
            "5. `platform_samples/unknown/`: provenance review; no platform default.",
            "",
            "Use `evidence_line` to fetch exact source rows from the original JSONL when a finding needs proof.",
        ]
    )
    with private_text(out / "ai_context.md") as handle:
        handle.write("\n".join(context) + "\n")

    print(json.dumps({"out": str(out), "lines": total, "invalid_json": len(invalid_json), "facets": dict(facet_counts)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (HydrationError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
