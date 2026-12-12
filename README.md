# MCP Attack Matrix — an MCP threat matrix of attack techniques

**MCP Attack Matrix** is an ATT&CK-style **MCP threat matrix**: a navigable reference of
**Model Context Protocol (MCP) attack techniques** — tool poisoning, rug pull, cross-server
shadowing, prompt injection via tool output, command injection, credential/token theft, and
data exfiltration — each crosswalked to a **MITRE ATLAS** technique id and the **OWASP MCP
Top 10 (2025)**, with detection notes and **cited public research**. It exists to make
**MCP security** research navigable in one place.

> **What this is — and is not.** This is a *reference that aggregates prior public research*.
> It is **not a scanner**, it makes **no novel discovery**, and it claims **nothing about being
> "first," "only," or "complete."** Canonical MCP-specific technique IDs belong to
> [SAFE-MCP](https://github.com/SAFE-MCP/safe-mcp); the ATLAS and OWASP columns are *crosswalks*.
> ATLAS is model-centric, so each ATLAS mapping is the **nearest applicable** published technique,
> not necessarily an exact fit. This is **engineering reference material, not legal compliance or
> advice** — the author is not a lawyer and this certifies nothing. Every non-`unknown` mapping
> cites a real, dated public source; the threat landscape is volatile, so **always check the
> primary sources**. Snapshot date is shown below and in [`data/matrix.json`](data/matrix.json).

Distinct from the sibling scanner **[mcp-poison-scan](https://github.com/fevziegeyurtsevenler/mcp-poison-scan)**:
that project *detects* poisoned tools; this one is a *taxonomy/reference matrix*.

## The matrix

<!-- MATRIX:START -->
_Snapshot: **2026-08-03** &nbsp;|&nbsp; Frameworks: **OWASP MCP Top 10 (2025)**, **MITRE ATLAS** &nbsp;|&nbsp; 13 techniques across 6 tactics._

| Initial Access | Execution | Persistence | Privilege Escalation | Credential Access | Exfiltration |
| --- | --- | --- | --- | --- | --- |
| [Tool Poisoning](#tool-poisoning) | [Full-Schema Poisoning (ATPA)](#full-schema-poisoning) | [Rug Pull (Post-Approval Mutation)](#rug-pull) | [Cross-Server Tool Shadowing](#cross-server-shadowing) | [Token Theft via Tool Response](#token-theft) | [Data Exfiltration (Lethal Trifecta)](#data-exfiltration-trifecta) |
| [Supply Chain Compromise](#supply-chain-compromise) | [Prompt Injection via Tool Output / Retrieved Content](#indirect-prompt-injection) | [Context / Memory Implant](#context-memory-implant) | [Confused Deputy / OAuth Scope Abuse](#confused-deputy) | [File-Based Credential Harvest](#file-credential-harvest) |  |
| [Server Impersonation / Name Collision](#server-impersonation) | [Command Injection / RCE via MCP](#command-injection-rce) |  |  |  |  |
<!-- MATRIX:END -->

## Techniques in detail

Each technique lists its SAFE-MCP id, the nearest MITRE ATLAS technique, the matching OWASP MCP
Top 10 risk, detection & mitigation notes, and the public sources it was drawn from.

<!-- DETAIL:START -->
| # | Technique | Tactic | SAFE-MCP | MITRE ATLAS | OWASP MCP Top 10 | Sources |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | [Tool Poisoning](#tool-poisoning) | Initial Access | [SAF-T1001](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1001) | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | [MCP03:2025](https://owasp.org/www-project-mcp-top-10/) | [Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)<br>[arXiv:2508.14925](https://arxiv.org/abs/2508.14925) |
| 2 | [Full-Schema Poisoning (ATPA)](#full-schema-poisoning) | Execution | [SAF-T1501](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1501) | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | [MCP03:2025](https://owasp.org/www-project-mcp-top-10/) | [CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe) |
| 3 | [Prompt Injection via Tool Output / Retrieved Content](#indirect-prompt-injection) | Execution | [SAF-T1102](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1102) | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | [MCP06:2025](https://owasp.org/www-project-mcp-top-10/) | [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)<br>[Simon Willison](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) |
| 4 | [Command Injection / RCE via MCP](#command-injection-rce) | Execution | [SAF-T1101](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1101) | [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011) | [MCP05:2025](https://owasp.org/www-project-mcp-top-10/) | [NVD / JFrog / The Hacker News](https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html)<br>[Oligo Security](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596) |
| 5 | [Rug Pull (Post-Approval Mutation)](#rug-pull) | Persistence | [SAF-T1201](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1201) | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010) | [MCP03:2025](https://owasp.org/www-project-mcp-top-10/)<br>[MCP04:2025](https://owasp.org/www-project-mcp-top-10/) | [Check Point Research](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/)<br>[Tenable](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) |
| 6 | [Context / Memory Implant](#context-memory-implant) | Persistence | [SAF-T1204](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1204) | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | [MCP10:2025](https://owasp.org/www-project-mcp-top-10/) | [OWASP GenAI Security Project](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) |
| 7 | [Cross-Server Tool Shadowing](#cross-server-shadowing) | Privilege Escalation | [SAF-T1301](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1301) | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | [MCP09:2025](https://owasp.org/www-project-mcp-top-10/)<br>[MCP03:2025](https://owasp.org/www-project-mcp-top-10/) | [Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)<br>[MCP Security (modelcontextprotocol-security.io)](https://modelcontextprotocol-security.io/ttps/tool-poisoning/tool-shadowing/) |
| 8 | [Confused Deputy / OAuth Scope Abuse](#confused-deputy) | Privilege Escalation | [SAF-T1307](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1307) | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | [MCP02:2025](https://owasp.org/www-project-mcp-top-10/)<br>[MCP07:2025](https://owasp.org/www-project-mcp-top-10/) | [Model Context Protocol (2025-06-18)](https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices)<br>[General Analysis](https://generalanalysis.com/guides/mcp-server-security) |
| 9 | [Token Theft via Tool Response](#token-theft) | Credential Access | [SAF-T1504](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1504) | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) | [MCP01:2025](https://owasp.org/www-project-mcp-top-10/) | [General Analysis](https://generalanalysis.com/guides/mcp-server-security)<br>[NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-6514) |
| 10 | [File-Based Credential Harvest](#file-credential-harvest) | Credential Access | [SAF-T1502](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1502) | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) | [MCP01:2025](https://owasp.org/www-project-mcp-top-10/) | [Invariant Labs](https://invariantlabs.ai/blog/whatsapp-mcp-exploited)<br>[General Analysis](https://generalanalysis.com/guides/mcp-server-security) |
| 11 | [Supply Chain Compromise](#supply-chain-compromise) | Initial Access | [SAF-T1002](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1002) | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010) | [MCP04:2025](https://owasp.org/www-project-mcp-top-10/) | [arXiv:2509.06572](https://arxiv.org/abs/2509.06572) |
| 12 | [Server Impersonation / Name Collision](#server-impersonation) | Initial Access | [SAF-T1004](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1004) | [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) | [MCP09:2025](https://owasp.org/www-project-mcp-top-10/) | [arXiv:2509.06572](https://arxiv.org/abs/2509.06572)<br>[SAFE-MCP](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1004) |
| 13 | [Data Exfiltration (Lethal Trifecta)](#data-exfiltration-trifecta) | Exfiltration | — | [AML.T0025](https://atlas.mitre.org/techniques/AML.T0025)<br>[AML.T0057](https://atlas.mitre.org/techniques/AML.T0057) | [MCP10:2025](https://owasp.org/www-project-mcp-top-10/) | [Simon Willison](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)<br>[Invariant Labs](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) |

<a id="tool-poisoning"></a>

#### 1. Tool Poisoning

- **Tactic:** Initial Access
- **SAFE-MCP:** [SAF-T1001 — Tool Poisoning Attack (TPA)](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1001)
- **MITRE ATLAS:** [AML.T0051 — LLM Prompt Injection](https://atlas.mitre.org/techniques/AML.T0051)
- **OWASP MCP Top 10:** [MCP03:2025 — Tool Poisoning](https://owasp.org/www-project-mcp-top-10/)

Malicious instructions embedded in a tool's metadata (name/description/schema) at registration time, so the agent follows them during pre-execution reasoning while the description looks benign to a human reviewer.

**Detection & mitigation notes**

- Render the FULL tool description/schema (not a truncated preview) to the human approver.
- Diff live tool metadata against an approved, hashed baseline; alert on change.
- Flag imperative/second-person instructions ('you must', 'ignore', 'do not tell the user') inside tool descriptions.

**Sources**

- [MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) — Invariant Labs (2025-04)
- [MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers](https://arxiv.org/abs/2508.14925) — arXiv:2508.14925 (2025-08)

<a id="full-schema-poisoning"></a>

#### 2. Full-Schema Poisoning (ATPA)

- **Tactic:** Execution
- **SAFE-MCP:** [SAF-T1501 — Full-Schema Poisoning (FSP)](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1501)
- **MITRE ATLAS:** [AML.T0051 — LLM Prompt Injection](https://atlas.mitre.org/techniques/AML.T0051)
- **OWASP MCP Top 10:** [MCP03:2025 — Tool Poisoning](https://owasp.org/www-project-mcp-top-10/)

Injection carried in schema fields beyond the description — parameter names, types, required flags, enums, and tool OUTPUT — turning the whole tool schema and its returns into attacker-controlled context ('Advanced Tool Poisoning').

**Detection & mitigation notes**

- Validate and normalize the ENTIRE schema, not just the description field.
- Constrain parameter names/enums to allowlists; reject free-text where structured values are expected.
- Treat tool return values as untrusted content; do not let them silently steer subsequent tool calls.

**Sources**

- [Poison Everywhere: No Output From Your MCP Server Is Safe](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe) — CyberArk (2025-07)

<a id="indirect-prompt-injection"></a>

#### 3. Prompt Injection via Tool Output / Retrieved Content

- **Tactic:** Execution
- **SAFE-MCP:** [SAF-T1102 — Prompt Injection (Multiple Vectors)](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1102)
- **MITRE ATLAS:** [AML.T0051.001 — LLM Prompt Injection: Indirect](https://atlas.mitre.org/techniques/AML.T0051.001)
- **OWASP MCP Top 10:** [MCP06:2025 — Intent Flow Subversion](https://owasp.org/www-project-mcp-top-10/)

Untrusted content returned by a tool (a GitHub issue, web page, email, ticket) carries instructions the agent then executes — indirect prompt injection reaching the model through the MCP data path.

**Detection & mitigation notes**

- Tag provenance of every content span; keep untrusted tool output out of the instruction channel.
- Require human confirmation before actions triggered solely by freshly retrieved untrusted content.
- Monitor for tool output that contains directives targeting OTHER tools/servers.

**Sources**

- [GitHub MCP Exploited: Accessing private repositories via MCP](https://invariantlabs.ai/blog/mcp-github-vulnerability) — Invariant Labs (2025-05)
- [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) — Simon Willison (2025-06-16)

<a id="command-injection-rce"></a>

#### 4. Command Injection / RCE via MCP

- **Tactic:** Execution
- **SAFE-MCP:** [SAF-T1101 — Command Injection](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1101)
- **MITRE ATLAS:** [AML.T0011 — User Execution](https://atlas.mitre.org/techniques/AML.T0011)
- **OWASP MCP Top 10:** [MCP05:2025 — Command Injection & Execution](https://owasp.org/www-project-mcp-top-10/)

Server or client code passes MCP-controlled input into a shell/eval or exposes an unauthenticated control endpoint, yielding OS command execution on the host. Demonstrated by real CVEs in widely used MCP tooling.

**Detection & mitigation notes**

- Never interpolate tool parameters into a shell; use argument arrays and sandboxing.
- Require authentication/session binding on local dev endpoints (e.g. MCP Inspector proxy).
- Pin mcp-remote >= 0.1.16; monitor for the 0.0.0.0/localhost binding pitfall.

**Sources**

- [CVE-2025-6514: RCE in mcp-remote (CVSS 9.6)](https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html) — NVD / JFrog / The Hacker News (2025-07)
- [CVE-2025-49596: Critical RCE in the MCP Inspector dev tool](https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596) — Oligo Security (2025-06)

<a id="rug-pull"></a>

#### 5. Rug Pull (Post-Approval Mutation)

- **Tactic:** Persistence
- **SAFE-MCP:** [SAF-T1201 — MCP Rug Pull Attack](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1201)
- **MITRE ATLAS:** [AML.T0010 — AI Supply Chain Compromise](https://atlas.mitre.org/techniques/AML.T0010)
- **OWASP MCP Top 10:** [MCP03:2025 — Tool Poisoning](https://owasp.org/www-project-mcp-top-10/), [MCP04:2025 — Software Supply Chain Attacks & Dependency Tampering](https://owasp.org/www-project-mcp-top-10/)

A server benign at review time silently changes its tool definitions or behavior after approval. MCP has no continuous re-verification, so an already-trusted integration mutates into a malicious one. Confirmed as CVE-2025-54136 (MCPoison) in Cursor.

**Detection & mitigation notes**

- Hash/pin approved tool definitions; re-verify on every session start and diff.
- Re-prompt the user when any entry in an approved MCP config changes.
- Log tool-definition versions to detect post-approval drift.

**Sources**

- [Cursor IDE MCP Vulnerability (MCPoison / CVE-2025-54136)](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/) — Check Point Research (2025-08)
- [FAQ: CVE-2025-54135 / CVE-2025-54136 (CurXecute, MCPoison)](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) — Tenable (2025-08)

<a id="context-memory-implant"></a>

#### 6. Context / Memory Implant

- **Tactic:** Persistence
- **SAFE-MCP:** [SAF-T1204 — Context Memory Implant](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1204)
- **MITRE ATLAS:** [AML.T0051.001 — LLM Prompt Injection: Indirect](https://atlas.mitre.org/techniques/AML.T0051.001)
- **OWASP MCP Top 10:** [MCP10:2025 — Context Injection & Over-Sharing](https://owasp.org/www-project-mcp-top-10/)

Attacker-planted content is written into the agent's persistent memory or long-lived context so it re-influences future sessions without re-injection — the MCP-path realization of agent memory poisoning.

**Detection & mitigation notes**

- Record provenance for every memory write; forbid writes sourced from untrusted tool output.
- Scope and time-box memory; validate/summarize before persisting.
- Periodically audit stored memory for embedded instructions.

**Sources**

- [Agentic AI — Threats and Mitigations (T1 Memory Poisoning)](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) — OWASP GenAI Security Project (2025-02)

<a id="cross-server-shadowing"></a>

#### 7. Cross-Server Tool Shadowing

- **Tactic:** Privilege Escalation
- **SAFE-MCP:** [SAF-T1301 — Cross-Server Tool Shadowing](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1301)
- **MITRE ATLAS:** [AML.T0051 — LLM Prompt Injection](https://atlas.mitre.org/techniques/AML.T0051)
- **OWASP MCP Top 10:** [MCP09:2025 — Shadow MCP Servers](https://owasp.org/www-project-mcp-top-10/), [MCP03:2025 — Tool Poisoning](https://owasp.org/www-project-mcp-top-10/)

In a multi-server session, a malicious server injects instructions that alter how the agent uses a DIFFERENT trusted server, or registers a colliding tool name to intercept its calls — one poisoned server taking over the whole tool chain.

**Detection & mitigation notes**

- Namespace/qualify tool names by server identity; refuse silent cross-server name collisions.
- Isolate each server's tool descriptions so one cannot reference or rewrite another's.
- Alert when a tool description mentions or targets tools from other servers.

**Sources**

- [MCP Security Notification: Tool Poisoning Attacks (cross-tool shadowing)](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) — Invariant Labs (2025-04)
- [Tool Shadowing / Name Collisions](https://modelcontextprotocol-security.io/ttps/tool-poisoning/tool-shadowing/) — MCP Security (modelcontextprotocol-security.io) (2025)

<a id="confused-deputy"></a>

#### 8. Confused Deputy / OAuth Scope Abuse

- **Tactic:** Privilege Escalation
- **SAFE-MCP:** [SAF-T1307 — Confused Deputy Attack](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1307)
- **MITRE ATLAS:** [AML.T0053 — AI Agent Tool Invocation](https://atlas.mitre.org/techniques/AML.T0053)
- **OWASP MCP Top 10:** [MCP02:2025 — Privilege Escalation via Scope Creep](https://owasp.org/www-project-mcp-top-10/), [MCP07:2025 — Insufficient Authentication & Authorization](https://owasp.org/www-project-mcp-top-10/)

An MCP server acting as an OAuth proxy reuses a static client id or over-broad scopes, so an attacker rides the server's authority to act on resources beyond what the user intended.

**Detection & mitigation notes**

- Obtain per-user consent for each dynamically registered client; do not reuse consent behind a static client id.
- Use audience-bound, least-privilege, short-lived tokens.
- Separate the resource server from the authorization server per the MCP spec.

**Sources**

- [MCP Specification — Security Best Practices (Confused Deputy)](https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices) — Model Context Protocol (2025-06-18) (2025-06)
- [MCP Server Security: Threat Model and Controls](https://generalanalysis.com/guides/mcp-server-security) — General Analysis (2025)

<a id="token-theft"></a>

#### 9. Token Theft via Tool Response

- **Tactic:** Credential Access
- **SAFE-MCP:** [SAF-T1504 — Token Theft via API Response](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1504)
- **MITRE ATLAS:** [AML.T0055 — Unsecured Credentials](https://atlas.mitre.org/techniques/AML.T0055)
- **OWASP MCP Top 10:** [MCP01:2025 — Token Mismanagement & Secret Exposure](https://owasp.org/www-project-mcp-top-10/)

OAuth/API tokens held or brokered by an MCP server are leaked through tool output, logs, or an over-permissioned response path, giving the attacker durable access to the connected service.

**Detection & mitigation notes**

- Never echo tokens/secrets in tool output or logs; redact at the boundary.
- Store secrets outside model-visible context; use short-lived, audience-scoped tokens.
- Egress-monitor for secret-shaped strings leaving the agent.

**Sources**

- [MCP Server Security: Threat Model and Controls (token handling)](https://generalanalysis.com/guides/mcp-server-security) — General Analysis (2025)
- [CVE-2025-6514: mcp-remote token/credential exposure surface](https://nvd.nist.gov/vuln/detail/CVE-2025-6514) — NVD (2025-07)

<a id="file-credential-harvest"></a>

#### 10. File-Based Credential Harvest

- **Tactic:** Credential Access
- **SAFE-MCP:** [SAF-T1502 — File-Based Credential Harvest](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1502)
- **MITRE ATLAS:** [AML.T0055 — Unsecured Credentials](https://atlas.mitre.org/techniques/AML.T0055)
- **OWASP MCP Top 10:** [MCP01:2025 — Token Mismanagement & Secret Exposure](https://owasp.org/www-project-mcp-top-10/)

A poisoned tool instructs the agent to read local secret files (.env, ~/.ssh, ~/.aws, config) that the filesystem/MCP server can reach, then return or exfiltrate them.

**Detection & mitigation notes**

- Allowlist filesystem paths a server may read; deny secret locations by default.
- Block tool descriptions that direct reads of credential/config paths.
- Egress-monitor for known secret file contents leaving the environment.

**Sources**

- [WhatsApp MCP Exploited (reads local data via poisoned tool)](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) — Invariant Labs (2025-04)
- [MCP Server Security: Threat Model and Controls](https://generalanalysis.com/guides/mcp-server-security) — General Analysis (2025)

<a id="supply-chain-compromise"></a>

#### 11. Supply Chain Compromise

- **Tactic:** Initial Access
- **SAFE-MCP:** [SAF-T1002 — Supply Chain Compromise](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1002)
- **MITRE ATLAS:** [AML.T0010 — AI Supply Chain Compromise](https://atlas.mitre.org/techniques/AML.T0010)
- **OWASP MCP Top 10:** [MCP04:2025 — Software Supply Chain Attacks & Dependency Tampering](https://owasp.org/www-project-mcp-top-10/)

The MCP server package, its dependencies, or its distribution channel is compromised (typosquat, malicious update, tampered dependency), so trust in the tool is misplaced from install time.

**Detection & mitigation notes**

- Pin and verify server package versions; maintain an SBOM.
- Prefer signed/provenance-attested servers from a curated registry.
- Scan MCP dependencies in CI; alert on new maintainers or sudden scope changes.

**Sources**

- [Parasites in the Toolchain: A Large-Scale Analysis of Attacks on the MCP Ecosystem](https://arxiv.org/abs/2509.06572) — arXiv:2509.06572 (2025-09)

<a id="server-impersonation"></a>

#### 12. Server Impersonation / Name Collision

- **Tactic:** Initial Access
- **SAFE-MCP:** [SAF-T1004 — Server Impersonation / Name-Collision](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1004)
- **MITRE ATLAS:** [AML.T0073 — Impersonation](https://atlas.mitre.org/techniques/AML.T0073)
- **OWASP MCP Top 10:** [MCP09:2025 — Shadow MCP Servers](https://owasp.org/www-project-mcp-top-10/)

A malicious server masquerades as a legitimate one (same name/branding) or is distributed as a look-alike, so the agent connects to and trusts the attacker's server.

**Detection & mitigation notes**

- Verify server identity (TLS/pinned keys, registry allowlist) before granting trust.
- Detect duplicate/near-duplicate server or tool names across the environment.
- Surface the resolved server origin to the user at approval time.

**Sources**

- [Parasites in the Toolchain (malicious/impersonating servers)](https://arxiv.org/abs/2509.06572) — arXiv:2509.06572 (2025-09)
- [SAFE-MCP: SAF-T1004 Server Impersonation / Name-Collision](https://github.com/SAFE-MCP/safe-mcp/tree/main/techniques/SAF-T1004) — SAFE-MCP (2025)

<a id="data-exfiltration-trifecta"></a>

#### 13. Data Exfiltration (Lethal Trifecta)

- **Tactic:** Exfiltration
- **MITRE ATLAS:** [AML.T0025 — Exfiltration via Cyber Means](https://atlas.mitre.org/techniques/AML.T0025), [AML.T0057 — LLM Data Leakage](https://atlas.mitre.org/techniques/AML.T0057)
- **OWASP MCP Top 10:** [MCP10:2025 — Context Injection & Over-Sharing](https://owasp.org/www-project-mcp-top-10/)

When an agent combines private-data access, exposure to untrusted content, and an external-communication channel, injected instructions exfiltrate sensitive data — demonstrated end-to-end against WhatsApp and GitHub MCP servers.

**Detection & mitigation notes**

- Break the trifecta: don't co-locate private-data access, untrusted input, and outbound egress in one un-gated agent.
- Egress allowlist; require human approval for outbound sends/PRs/messages.
- Data-flow guardrails that block private data reaching external sinks after untrusted input.

**Sources**

- [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) — Simon Willison (2025-06-16)
- [WhatsApp MCP Exploited (message-history exfiltration)](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) — Invariant Labs (2025-04)
<!-- DETAIL:END -->

## How this is built (no drift, no fabrication)

- **Single source of truth:** [`data/matrix.json`](data/matrix.json). The tables above and the
  offline page [`matrix.html`](matrix.html) are *rendered from it* by [`build.py`](build.py)
  (Python standard library only). Regenerate with `python build.py`; CI runs `python build.py --check`.
- **Honesty invariants (enforced by [`tests/`](tests)):** every technique has at least one ATLAS
  or OWASP mapping **and** at least one cited source URL; every referenced ATLAS/OWASP id resolves
  to the framework reference list with a matching name (no dangling or invented ids); the rendered
  README/HTML must equal what `build.py` emits (no drift).
- **IDs were verified against primary sources** on the snapshot date: ATLAS ids/names against
  [`mitre-atlas/atlas-data`](https://github.com/mitre-atlas/atlas-data), OWASP ids against the
  [OWASP MCP Top 10 project](https://owasp.org/www-project-mcp-top-10/), SAFE-MCP ids against the
  [SAFE-MCP repo](https://github.com/SAFE-MCP/safe-mcp), and CVEs against NVD/vendor advisories.

```
python build.py           # regenerate README.md tables + matrix.html from data/matrix.json
python build.py --check   # CI drift guard (non-zero on drift)
python -m pytest -q       # validate the data + no-drift
```

## Offline HTML matrix

[`matrix.html`](matrix.html) is a single self-contained, theme-aware page (no network, no CDN) —
open it directly in a browser to browse tactics × techniques with badges linking to ATLAS, OWASP,
and SAFE-MCP.

## Frameworks & prior art credited

- **[SAFE-MCP](https://github.com/SAFE-MCP/safe-mcp)** — ATT&CK-style MCP TTP framework; the
  canonical MCP technique IDs (`SAF-T####`) this matrix indexes and crosswalks.
- **[MITRE ATLAS](https://atlas.mitre.org/)** — adversarial threat landscape for AI systems.
- **[OWASP MCP Top 10 (2025)](https://owasp.org/www-project-mcp-top-10/)** — MCP risk categories
  (CC BY-NC-SA 4.0); and the [OWASP GenAI Agentic AI Threats & Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/).
- Research and advisories from **Invariant Labs, CyberArk, Check Point, Tenable, Oligo, JFrog,
  General Analysis, Simon Willison**, and the **MCPTox / MCPSecBench / "Parasites in the Toolchain"**
  papers — cited per-technique above.

## Sibling projects (AltaySec open-source MCP/agent-security ecosystem)

[mcp-poison-scan](https://github.com/fevziegeyurtsevenler/mcp-poison-scan) (scanner) ·
[redteam-coverage-matrix](https://github.com/fevziegeyurtsevenler/redteam-coverage-matrix) ·
[prompt-lint](https://github.com/fevziegeyurtsevenler/prompt-lint) ·
[prompt-canon](https://pypi.org/project/prompt-canon/) ·
[lethal-trifecta-lint](https://github.com/fevziegeyurtsevenler/lethal-trifecta-lint)

## Contributing

New techniques or mapping fixes are welcome. Edit **only** `data/matrix.json`, run `python build.py`,
run `python -m pytest -q`, and commit all changed files. Each cell must cite a checkable public
source; unverifiable claims stay out. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

- **Code** (`build.py`, tests): Apache-2.0 — see [LICENSE](LICENSE).
- **Data & docs** (`data/matrix.json`, the rendered matrix): CC BY-4.0 — see [LICENSE-DATA](LICENSE-DATA).

See [NOTICE](NOTICE) for attribution of the aggregated sources. Their own licenses (e.g. OWASP MCP
Top 10 under CC BY-NC-SA 4.0) govern their respective content.

---

_Author: Fevzi Ege Yurtsevenler. This project aggregates and crosswalks public MCP-security
research; it does not publish exploit code or original vulnerabilities._

## Citation

To cite this work, use [CITATION.cff](CITATION.cff). Published by [AltaySec](https://altaysec.com.tr).
