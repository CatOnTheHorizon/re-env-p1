---
name: controlled-payload-acquisition
description: Retrieve a malware sample's next-stage payload through one tightly bounded protocol request when the user explicitly authorizes real acquisition. Use for real C2 payload retrieval, not ordinary IOC lookup or sample execution.
---

# Controlled Payload Acquisition

Use this workflow when the user needs the actual server-delivered payload and explicitly authorizes a real request.

## Authorization and scope

- Require explicit authorization in the current task immediately before the request.
- Perform exactly one request to the endpoint recovered from the sample or supplied by the user.
- Do not execute the sample, load the response, follow redirects, retry, scan adjacent hosts, or probe alternate ports.
- Use a bounded connect timeout, total timeout, and response-size limit. Prefer HTTP request replay over launching the sample.
- If the endpoint is unavailable, stop. Do not retry automatically.

## Before the request

1. Preserve the original sample and calculate its SHA-256.
2. Recover the request method, URI, headers, body encoding, and endpoint from static analysis.
3. Rebuild the request body offline and verify its expected length and endpoint fields.
4. Save the request bytes and metadata before transmission.

## Acquisition

- Send only the reconstructed request.
- Capture DNS result, remote address, TCP/HTTP outcome, response headers, and raw response bytes.
- Never pass response bytes to a loader, interpreter, shell, document parser, or the original sample.
- On any unexpected redirect, certificate warning, route change, propagation indicator, or tool error, stop and preserve the error as evidence.

## After the request

- Hash the raw response before decoding.
- Keep raw response, headers, request, metadata, and errors together in a case-local evidence directory.
- Decode only offline. Preserve every intermediate artifact and hash.
- Distinguish clearly between: no connection, connected with empty response, protocol rejection, decoded payload, and executed behavior. This workflow never executes the payload.

## Case-specific reference

For the documented example protocol, the validated request was `POST http://<c2-host>:8080/` with a 2762-byte reconstructed body. The original helper script was not retained with this skill; re-derive the body from the sample's static artifacts. Reuse this reference only after verifying that the source sample hash and embedded endpoint still match; otherwise re-derive the protocol from scratch.
