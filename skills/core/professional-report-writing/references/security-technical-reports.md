# Security Technical Reports

## Analysis Depth

- Trace strings to their consumers and then to the resulting action.
- For each important function, explain inputs, transformations, APIs or callees, outputs, and the next stage.
- Resolve whether files are downloaded, decrypted, decompressed, copied, generated, or released from resources.
- Record concrete registry paths, value names, value data, access type, and the function or stage performing the operation.
- Record network protocol, host, path, parameters, response processing, decoded configuration, and consumer function.
- Explain process creation, injection, side loading, task scheduling, service installation, driver loading, persistence, and security-control changes as ordered call chains.
- Do not stop at packer, VM, reflective loader, shellcode, or embedded PE boundaries. Follow the released object when available.

## Evidence Handling

Keep source categories distinct during analysis: direct runtime observation, static code behavior, decoded configuration, log or packet record, user-provided observation, and external intelligence. In the publication narrative, integrate them naturally without repetitive status labels. State a limitation only when it materially affects interpretation.

## Security Terminology

Prefer standard terms such as remote code execution, lateral movement, privilege escalation, persistence, defense evasion, DLL side loading, process injection, reflective loading, scheduled task, service installation, and data exfiltration. Do not overstate attribution, C2 ownership, infection scope, or business impact.

## Recommendations

Tie each recommendation to a described behavior. Include endpoint hunting paths, relevant registry keys, file or process relationships, network indicators, service or task artifacts, driver objects, and a verification step. Separate immediate containment from long-term hardening.

