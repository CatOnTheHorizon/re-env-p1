# Evidence Facets

Use facets as model-sized slices over `ai/evidence.jsonl`. A single stream may feed multiple facets; keep evidence references instead of copying full records into reports.

Select the platform first using `platform_routing.json`, then read the matching
`platform_samples/<platform>/` facets. Path-based ESXi facet rules below only
categorize an already declared ESXi stream; they do not determine the platform.
For full-stream retrieval outside samples see `retrieval-and-routing.md`.

## esxi

Explicit streams (do not route by words in command output):

- `facts/esxi_logs`: `log_type`, `raw_line`/`message`, `line_number`; logs facet, plus sessions for auth/shell/hostd/vpxa/rhttpproxy when present.
- `facts/esxi_commands`: `category`, `command`, `status`, `output`, `key_values`; route successful network/vib/module/process observations to their corresponding facets, filesystem_metadata to files/packages. Version/capability observations also enter quality. `key_values` is a bounded convenience parse, not a complete or authoritative CLI schema; verify against output/raw bytes, including duplicate keys and omitted lines.
- `facts/esxi_config`: `category`, `source`, `content`; files/packages, plus persistence for cron/local.sh/ssh and sessions for accounts; system remains files/packages only.
- `collection_log` and `errors`: quality only, even when their metadata names a command or security-sensitive path.

Failed/unavailable ESXi records without observations enter esxi + quality only. Partial/truncated records with content retain their domain facets AND quality; review exit_code and content_encoding before interpreting combined stdout/stderr or encoded bytes. Unknown ESXi streams/categories remain visible in esxi without invented semantics. Keep evidence_line, source_path, collected_at and raw_artifact_ref; compact content/output can be truncated. An observed command output is not automatically a parsed entity, verified signature, process lineage or log timestamp. Absence of records is a coverage gap, not evidence of a clean system.

Log provenance: preserve `chunk_index`, `raw_byte_offset`, `raw_byte_length`, `continued`, `source_size_observed`, `start_byte_observed`, `first_line_may_be_partial`, `line_number_origin`, `capture_direction` and `compressed_raw_ref`. A line number relative to captured bytes is not an absolute source-file line number. Reassemble adjacent chunks only with matching raw artifact/line references, and verify the raw bytes before interpreting truncated commands. Tail captures and decompressed prefixes cover different windows; compressed-artifact metadata alone is not decoded log evidence.

## sessions

Purpose: reconstruct who logged in, from where, on which tty/session, and what sudo/auth activity followed.

Typical streams:

- `facts/session_observations`
- `facts/auth_events`
- `facts/audit_events`
- `facts/log_events`
- `timeline`

Useful fields: `user`, `target_user`, `remote_addr`, `tty`, `pid`, `session_key`, `login_session_id`, `command`, `cwd`, `timestamp`, `source_file`, `raw_copy_ref`.

## persistence

Purpose: explain durable or delayed execution entries.

Typical streams:

- `facts/persistence_items`
- `facts/cron_entries`
- `facts/pam_persistence`
- `entities/systemd_unit`
- `entities/persistence_file`

Useful fields: `category`, `item_type`, `path`, `command`, `commands`, `exec_directives`, `target_path`, `script_path`, `sha256`, `package_owner`, `enabled_hint`.

## network

Purpose: connect sockets and flows to processes, users, routes, DNS, proxy/tunnel configuration, and containers.

Typical streams:

- `facts/network_flows`
- `entities/socket`
- `facts/dns_config`
- `facts/routes`
- `facts/arp`
- `facts/dhcp_leases`
- `facts/network_persistence`
- `facts/network_counters`
- `facts/command_observations`

Useful fields: `flow_kind`, `socket`, `remote_addr`, `remote_address`, `remote_port`, `owner_pids`, `owner_processes`, `owner_lineage_keys`, `route_interface_hint`, `dns_source_hint`, `container_ids`.

## process

Purpose: reconstruct execution chain and process context.

Typical streams:

- `entities/process`
- `facts/process_lineage`

Useful fields: `pid`, `ppid`, `lineage_key`, `parent_key`, `cmdline`, `exe`, `cwd`, `uid`, `gid`, `process_session_id`, `tty`, `cgroup_lines`, `namespaces`, `issues`.

## files_packages

Purpose: evaluate command replacement and file/package integrity evidence.

Typical streams:

- `entities/file`
- `facts/file_hashes`
- `facts/file_attributes`
- `facts/file_package_owners`
- `facts/package_integrity`
- `entities/package`

Useful fields: `path`, `sha256`, `hash_available`, `package_name`, `package_key`, `expected_md5`, `actual_md5`, `file_exists`, `package_conffile`, `mode`, `uid`, `gid`, `mtime`, `ctime`, `capability`, `immutable`, `append_only`.

## kernel

Purpose: support rootkit clue analysis from consistency facts, not collector verdicts.

Typical streams:

- `entities/kernel_module`
- `facts/kernel_consistency`
- `facts/kernel_security`

Useful fields: `module`, `name`, `path`, `sha256`, `loaded`, `proc_present`, `sysfs_present`, `tainted`, `lockdown`, `lsm`, `sysctl`.

## logs

Purpose: build time-ordered supporting evidence from auth, syslog, audit, and journal.

Typical streams:

- `facts/log_events`
- `facts/auth_events`
- `facts/audit_events`
- `facts/journal_events`
- `timeline`

Useful fields: `timestamp`, `event_type`, `unit`, `pid`, `uid`, `message`, `command`, `service`, `source_file`, `raw_copy_ref`, `line_number`.

## container

Purpose: map process/network/file evidence into container or namespace context.

Typical streams:

- `entities/container`
- `facts/container_*`
- `facts/process_lineage`
- `facts/network_flows`

Useful fields: `container_id`, `runtime`, `pod`, `namespace`, `image`, `cgroup`, `pid`, `mounts`, `host_path`.

## browser

Purpose: summarize browser activity metadata without treating raw browser databases as model input.

Typical streams:

- Browser collector records for profiles, history, downloads, cookies, bookmarks, and raw copy metadata.

Useful fields: `browser_name`, `profile_name`, `user`, `url`, `host`, `download_path`, `timestamp`, `raw_copy_ref`, `source_path`.

## quality

Purpose: keep collection limitations separate from security conclusions.

Typical streams:

- `errors`
- status records
- absent facts
- records with permission-denied issues

Useful fields: `collector`, `error`, `absent_reason`, `exists`, `source_path`, `source_type`, `source_trust`, `issues`.

## timeline

Purpose: provide a lightweight ordering surface for follow-up analysis.

Typical streams:

- `timeline`
- timestamped facts copied into other facets

Useful fields: `timestamp`, `event`, `collector`, `summary`, `evidence_line`, `source_path`.
