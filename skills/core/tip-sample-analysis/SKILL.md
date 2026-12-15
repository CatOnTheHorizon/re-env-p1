---
name: tip-sample-analysis
description: "API-only retrieval of malware samples by MD5/SHA1/SHA256, upload of password-protected sample archives, TIP task polling, IOA/CAPE/static artifact retrieval, and evidence preservation. Use when a work order contains only hashes, or when the user asks to retrieve, submit, or analyze a sample through TIP."
---

# TIP Sample Analysis

## Mandatory transport rule

- Use HTTP API calls for upload, task polling, result retrieval, and artifact downloads. Do not use the browser, browser automation, DOM interaction, or a web upload form for any operational TIP action.
- All TIP requests must connect directly, bypassing system and environment proxies. This is a persistent user preference for uploads, queries, polling, and downloads. With requests, use a Session with `trust_env = False`; with urllib, install `ProxyHandler({})`; with curl, use `--noproxy '*'`. Do not fall back to a proxy or disable TLS certificate verification when direct access fails.
- The browser may be used only for a user-authorized login/authorization step or to read the official API documentation. After authorization, return to the API client and keep the sample workflow API-only.
- Sole documented exception: when dynamic-sandbox (CAPE/dynamic-engine) evidence is required for an MD L3 escalation, the authenticated TIP web interface may be used per `md-l3-escalation`, because the API submission path may expose only static-engine analysis. Note in the case record that the web path was used and why; keep every other TIP action API-only.

## 已有哈希先查再传（2026-12-08 固化）

工单里给出的哈希**不要默认需要上传**。按顺序判断，每一步都别跳过：

1. `tip-analysis latest-report <sha256>` —— 若哈希已收录，直接返回逐引擎结果（`MD_LOCAL`/`MD_CLOUD`/`TrendMicro`/`CAPE`/`IOA`…），**无需上传、无需轮询**。
2. `tip-analysis reputation <hash>` —— 只给裁决与家族，无引擎级结果，**不能替代**第 1 步。
3. `tip-analysis hash-sizes <hash>` —— 判断是否已收录及其大小。
4. 只有上述均为 `未收录` 时才走上传流程，此时才需要 `prepare_tip_archive.py` + `submit-archive`。

配套纪律：

- `未收录` **不等于** `未检出`，报告里必须区分。
- 已收录时还可用 `tip-analysis report-history <hash>` 看历史多次结论（同一哈希不同日期的判定可能不同，版本相关差异本身就是证据）。
- 需要动态证据时用 `tip-analysis submit-archive --enable-dynamic-engine --enable-sandbox` + `tip_poll.py` 后台托管，**禁止前台 while 轮询**（见 `~/ai-brain/decisions/2026-12-08-tip-async-submit-poll.md`：完成判据曾长期写错字段，每次轮询都耗尽窗口）。
- 历史教训（SR-210620）：哈希已收录却先现写 multipart 上传脚本，两次 120 秒硬超时；一条 `latest-report` 即可拿到结论。**不要为 TIP 手写 HTTP 客户端**——`~/.codex/tip-analysis.exe` 已覆盖 upload/wait/report/artifact 全链路。

## Prepare the upload archive

### Mandatory filename preservation

- Preserve every sample's original filename inside the archive submitted to TIP.
- Do not replace sample filenames with hashes, sequence numbers, normalized names,
  aliases, or generated identifiers unless the user explicitly requests renaming.
- If a working copy is currently hash-named, restore each file to its verified
  original name before archive creation, then verify that the archive member names
  and SHA-256 values both match the source mapping.
- This rule applies to every TIP upload, including batch uploads, duplicate-hash
  handling, temporary staging, retries, and resubmissions.

Use `scripts/prepare_tip_archive.py` before every submission when the user gives a
sample directory, its parent directory, or an existing ZIP. The script implements
the archive-selection policy and emits a sanitized JSON manifest:

```powershell
python <HOME>\.dsh\skills\tip-sample-analysis\scripts\prepare_tip_archive.py `
  --path E:\virus\case\202607\Dysphoria\batch_20260725_000123_14_of_17 `
  --case-root E:\virus\case\202607\Dysphoria `
  --password <archive-password: read the default entry in ~/.codex/memory/credentials.md, or the case-specified one> `
  --manifest E:\virus\case\202607\Dysphoria\analysis\tip-archive-preparation.json
```

The preparation rules are:

- Treat direct child files whose names are exactly 32, 40, or 64 hexadecimal characters as
  samples. Ignore ZIP files, manifests, reports, logs, IDA databases, and other
  non-sample artifacts.
- Accept a path to the sample directory, the directory containing that sample
  directory, or an existing ZIP. Resolve paths and require them to remain inside
  the approved case root.
- Search both the supplied directory and its immediate child/sample directories
  for ZIP candidates. Prefer a valid archive outside the sample directory over an
  otherwise equivalent archive inside it; never select by filename alone.
- Validate each existing candidate with 7-Zip using the user/case password. Confirm
  encryption, successful password-based integrity testing, and SHA-256 coverage of
  every source sample after temporary extraction. A manifest file is allowed; an
  archive is not accepted merely because it can list filenames.
- If no candidate passes, create a new AES-256 ZIP containing only the source
  sample files. Use an explicit `--output` path when a fixed destination is
  required; otherwise write a new `*.tip.zip` beside the sample directory and do
  not overwrite an existing archive.
- Never include the password in a manifest, log, report, or command transcript.
  The preparation manifest records the selected archive, archive SHA-256, source
  sample hashes, archive contents, validation failures, and whether repacking was
  required.

The script must be run again if the source sample set changes. Use the manifest's
`archive_sha256` and `inner_sha256` values as the idempotency key before uploading.

## Credential and endpoint model

- Treat the API key as one credential. The site header `TIP-KEY` and the external-gateway header `X-API-KEY` refer to the same key; they are not two separate keys.
- Use the currently authenticated site API first when the user has logged in or supplied a valid site key:
  - Base URL: `https://analysis.tip.asiainfo-sec.com`
  - Upload: `/api/tip/analysis/upload`
  - Task result: `GET /api/tip/analysis/get/task/result?task_id=<TASK_ID>`
  - Artifact: `/api/tip/analysis/artifact/download`
- The documented external gateway is `https://api.tip.asiainfo-sec.com:443/ti_analyzer` with `X-API-KEY`. Use it only with the documented route and parameters. A 403 from this gateway while the same key succeeds on the site API means the gateway route or permission context is different; do not conclude that the key itself is invalid.
- Obtain the key from an environment variable, `~/.codex/memory/credentials.md` (user-authorized persistence), or an explicitly authorized API credential handoff. Never use a browser session as the upload/result transport. Keep the key out of case analysis notes and customer-facing deliverables.

## Sample download by hash

For an authorized work order that contains MD5, SHA1, or SHA256 values but no sample attachment, retrieve the corresponding samples through TIP before local static analysis. Use the bundled script:

```powershell
python <HOME>\.dsh\skills\tip-sample-analysis\scripts\download_tip_samples.py `
  --case-root E:\virus\case\202609\SR-000000 `
  --hash 0123456789abcdef0123456789abcdef
```

Configure `TIP_API_KEY` and `TIP_DOWNLOAD_PASSWORD` in the process environment or an approved secret launcher. Configure `WORKORDER_7ZIP_PATH` when 7-Zip is not discoverable. `TIP_BASE_URL` may override the default site base URL, but it must remain HTTPS.

The script:

1. Accepts one or more 32-, 40-, or 64-character hexadecimal hashes and deduplicates them.
2. Calls `GET /api/v1/download/zip/prepare?hash=<HASH>` with `TIP-KEY`, then follows only same-origin HTTPS download URLs. Never forward the key to another origin.
3. Saves the encrypted ZIP under `<case-root>\analysis\tip-downloads`, records its SHA-256, validates member paths, and tests it with 7-Zip.
4. Extracts into `<case-root>\analysis\tip-samples\<requested-hash>` and computes MD5, SHA1, and SHA256 for every member.
5. Requires at least one extracted file to match the requested hash. A successful prepare or HTTP 200 without an inner hash match is a failed retrieval.
6. Writes a sanitized manifest to `<case-root>\analysis\tip-download-manifest.json`. It never records the API key or archive password.

Use `--hash-file` for a ticket-provided list and `--dry-run` to validate paths and configuration without contacting TIP. Do not use `--overwrite-download` unless the existing archive is known to be incomplete or incorrect; preserve both the reason and the replacement hash.

After a verified download, identify actual file type before opening it in a specialist analyzer. Never execute a downloaded sample on the analyst workstation. Dynamic execution belongs only in an explicitly authorized isolated-analysis workflow.

## Upload workflow

1. Accept a local sample path or archive path and a case identifier. Run the preparation script, verify that the selected target is inside the approved case area, and use the returned archive path.
2. Require a password-protected archive. Use the password supplied by the case or user; do not upload an unprotected archive, raw extracted malware, or a password guessed from unrelated cases.
3. Confirm the archive hash and enumerate its unique inner-file SHA-256 values before upload. If two source filenames have the same hash, record the alias relationship and avoid unnecessary duplicate submissions.
4. Send a multipart upload to `/api/tip/analysis/upload` with the archive, archive password, `source=ANALYSIS_WEB`, and the requested engine options. The validated SR-196406 configuration enabled static engines, dynamic engines, IOA, CAPE, local/cloud detection, and MM on `win10x64`, while disabling AI, YARA, and email notification. Re-check current API documentation before adding or renaming form fields.
5. Require a successful HTTP response and a returned `task_id`. Save a redacted upload record containing timestamp, endpoint, archive name/hash, password-protected status, options, unique inner hashes, counts, and task ID. Do not save the password itself.
6. On HTTP 403, preserve the status and sanitized error (`api_access_denied` or equivalent), then check the endpoint, header name, key availability, and API permission. Do not fall back to browser upload, retry blindly, or switch credentials without user authorization.

## Task result workflow

1. Poll `GET /api/tip/analysis/get/task/result?task_id=<TASK_ID>` using the returned task ID and the same site base URL/header until the result is complete or the configured timeout is reached. Use bounded intervals and stop after repeated unchanged responses.
2. Treat `HTTP 200` plus `code=200` and `message=success` as a valid response envelope. Extract each `data` item: filename, filetype, hashes, size, first/last analysis time, engine results, `last_analysis_stats`, errors, and report URLs.
3. Keep task-level results separate from per-file results. A task can contain multiple unique files, and one file can be unsupported by IOA/MM while still having static or CAPE results.
4. Record engine errors as limitations, not as clean results. For example, an unsupported Text object is not equivalent to an undetected PE.
5. Normalize the response into an internal summary, but preserve the raw response unchanged when it contains malformed escaping or unusual server fields.

## Artifact download workflow

1. Read the relative `report_url` returned for the specific file and join it with the same site base URL. Do not invent a different path from a documentation example.
2. For the standard artifact route, pass `type=ioa_report`, `type=cape_report`, or `type=static_strings`, together with the file `sha256` and URL-encoded `first_analysis_time`.
3. Send the same site header. Save successful binary/text artifacts using a case-specific filename that includes the file hash or original name and analysis date.
4. Interpret download status precisely: `200` is a saved artifact; `404` means the returned artifact route was not available for that task or endpoint; `400` means the request parameters or artifact type were rejected; `403` means the current key/route lacks access. Preserve each attempt with URL parameters but redact credentials.
5. When the site route returns a result but artifact downloads fail, keep the task result and report the missing artifact separately. Do not fabricate an IOA/CAPE timeline from summary fields alone.

## Evidence and reporting

- Save raw upload response, task result JSON, artifact download attempts, downloaded IOA/CAPE reports, and a concise internal summary under the case `analysis` role.
- Record archive hash, task ID, per-file hashes, endpoint, header type used, engine options, timestamps, HTTP statuses, and failures.
- Keep public-intelligence lookups separate from TIP results. A family label or verdict is an external classification, not a substitute for observed behavior.
- Customer-facing reports may describe results as coming from a sandbox or dynamic-analysis platform, but must not contain API names, endpoint URLs, task IDs, local paths, keys, or cookies.
- State evidence limits explicitly: an IP list is not automatically C2, a rule hit is not proof that persistence succeeded, and an unsupported text file is not proven malicious execution.
- When IOA/CAPE/static artifacts contain remote-thread, APC, thread-context,
  hollowing, or remote section-mapping evidence, invoke `remote-thread-analysis`.
  Preserve and normalize each event's source/target PID and image, handle access,
  allocation/map base and size, protection changes, write source/length/hash, start
  address/argument/new TID, call stack/timestamp, and correlated effects when the
  platform exposes them. A platform label or `T1055` hit without those fields is a
  lead, not a completed analysis.
- Route reachable code and recovered payloads to `dnspy-dotnet-analyze`,
  `ida-mcp-analyze`, or `ida-skill`. If the start routine exists only in runtime
  memory, request an explicitly authorized isolated dynamic capture and list the
  missing dump/base/size/protection/thread-context fields. Never summarize the
  branch only as "remote thread detected."

## Required outputs

- Sanitized upload manifest with archive hash, unique inner hashes, task ID, options, and timestamp.
- Raw task result and a per-file normalized summary.
- Artifact download manifest listing each requested artifact, HTTP status, saved-file hash/size, and failure reason.
- Internal evidence-linked analysis note and, when requested, a separate customer-facing conclusion.
- For hash retrieval: requested hash, prepare outcome, encrypted-ZIP SHA-256, extracted-file hashes, requested-hash match result, and sanitized download manifest.

## Failure boundaries

- Never submit without a password-protected archive accepted by the service.
- Do not print the API key in debugging output or include it in case notes/customer deliverables; storing it in the designated credential file is fine.
- Never treat `HTTP 200` alone as an analysis verdict; inspect `code`, `message`, engine fields, and per-file errors.
- Never treat an empty or unsupported engine result as a clean verdict.
- Never overwrite raw JSON to repair malformed server escaping; create a normalized copy and retain the original.
- Never claim that the external gateway and site API are separate credentials. They use the same key but may enforce different route or permission behavior.

## Validation

- Re-read the saved raw response and compare every stored hash with the source or response.
- Scan logs and reports for the API key, cookie values, authorization tokens, and passwords.
- Verify that every completed task has a task ID and every downloaded artifact has an HTTP 200 response and local hash.
- Verify that customer-facing output contains no internal endpoint, task ID, local path, or unsupported certainty.
- Run the workflow idempotently: key records by task ID, archive hash, file hash, artifact type, and analysis timestamp.
