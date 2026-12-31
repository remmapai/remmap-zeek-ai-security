# remmap-zeek-ai-security

Passive, zero-telemetry Zeek (`zkg`) package for AI-agent protocol visibility, shadow-AI LLM egress monitoring, DNS exfiltration detection, network control-plane hardening, and cloud metadata/credential-leakage detection.

## Installation

Install directly with the Zeek Package Manager (`zkg`):

```bash
zkg install https://github.com/remmapai/remmap-zeek-ai-security
```

Or load locally in `local.zeek`:

```zeek
@load remmap-zeek-ai-security
```

Requires **Zeek >= 6.0.0** (verified in CI against official `zeek/zeek:7.0`).

## Detection Modules

| Module | Custom Log | Notices |
| --- | --- | --- |
| `scripts/mcp-a2a.zeek` | `remmap_ai_protocol.log` | `MCP_Unencrypted_HTTP`, `MCP_External_Endpoint`, `A2A_External_Discovery`, `A2A_Unencrypted_Task` |
| `scripts/llm-egress.zeek` | `remmap_llm_egress.log` | `Shadow_AI_Egress`, `Shadow_AI_Burst_Egress` |
| `scripts/dns-exfil.zeek` | — | `DNS_High_Entropy_Label`, `DNS_TXT_Tunnel_Burst`, `DNS_Subdomain_Cardinality_Spike`, `DNS_Unauthorized_DoH` |
| `scripts/net-infra.zeek` | — | `Net_Telnet_Management`, `Net_Plaintext_SNMP`, `Net_Unexpected_BGP_Peer` |
| `scripts/cloud-imds-exfil.zeek` | — | `Cloud_IMDSv1_Credential_Access`, `Cred_Plaintext_API_Key_HTTP` |
| `scripts/agent-security.zeek` | — | `MCP_Launch_Credentials`, `MCP_Remote_Browser_Control`, `MCP_Lethal_Trifecta`, `A2A_Email_Agent_Risk`, `A2A_Unverified_Agent_Identity`, `A2A_Review_Subagent_Privileges`, `MCP_Risky_Tool_Invocation` |

### Module Details

1. **MCP & A2A Protocol Visibility (`mcp-a2a.zeek`)**
   Detects Streamable HTTP MCP (`Mcp-Session-Id`, `MCP-Protocol-Version`, `/mcp`), SSE MCP (`/sse` + `text/event-stream`), observable JSON-RPC 2.0 methods (`tools/call`, `tasks/send`, `message/send`), and A2A Agent Card discovery (`/.well-known/agent.json`, `/a2a`).
2. **Shadow-AI LLM Egress (`llm-egress.zeek`)**
   Monitors TLS SNI and HTTP `Host` headers across 15+ LLM providers (OpenAI, Anthropic, Google Gemini/Vertex, xAI, Mistral, Cohere, Groq, OpenRouter, DeepSeek, Together, Fireworks, Replicate, Perplexity, HuggingFace, AWS Bedrock) with domain, provider, and gateway-subnet allowlists plus rolling-window burst detection.
3. **DNS Exfiltration & Unauthorized DoH (`dns-exfil.zeek`)**
   Computes pure-Zeek Shannon entropy on long leftmost subdomain labels, tracks TXT/NULL bursts and unique-subdomain cardinality spikes per `(orig_h, base_domain)`, and detects connections to unapproved DNS-over-HTTPS resolvers.
4. **Network Control-Plane & Legacy Management (`net-infra.zeek`)**
   Detects plaintext Telnet (`23/tcp`), unencrypted SNMPv1/v2c (`161/udp`, `162/udp`, with community strings strictly redacted), and unexpected BGP peer sessions (`179/tcp`).
5. **Cloud IMDSv1 & Plaintext Credential Leakage (`cloud-imds-exfil.zeek`)**
   Detects AWS IMDSv1 credential requests lacking `X-aws-ec2-metadata-token` (suppressing IMDSv2 by default), GCP/ECS metadata credential access, and plaintext API keys (`AKIA...`, `ghp_...`, `sk-...`, `xai-...`) in unencrypted HTTP headers or URIs while strictly redacting all secret values.

## Tuning & Allowlisting (`local.zeek`)

```zeek
@load remmap-zeek-ai-security

# Approve internal AI gateway and specific LLM providers
redef RemMap::allowed_llm_sources += { 10.20.0.10/32 };
redef RemMap::allowed_llm_providers += { "anthropic", "aws-bedrock" };
redef RemMap::allowed_llm_domains += { "api.openai.com" };

# Approve external MCP / A2A partners
redef RemMap::allowed_mcp_hosts += { "mcp.approved-partner.example" };
redef RemMap::allowed_a2a_hosts += { "agents.approved-partner.example" };

# Approve corporate DoH resolver and BGP router peers
redef RemMap::allowed_doh_resolvers += { "dns.quad9.net" };
redef RemMap::allowed_bgp_peers += { 10.0.0.1, 10.0.0.2 };

# Adjust DNS entropy / burst thresholds
redef RemMap::dns_entropy_min_label_len = 48;
redef RemMap::dns_entropy_threshold = 3.9;
redef RemMap::dns_txt_burst_threshold = 25;
```

## Running Tests

The test suite generates deterministic synthetic PCAPs using Python's standard library (no external dependencies) and verifies every detector, allowlist suppression, secret redaction, and benign baseline against `zeek`:

```bash
cd testing && ./run_tests.sh
```

## Using with flagship remmap 0.25.0

Flagship [remmap](https://github.com/remmapai/remmap) v0.25.0 (909 built-in rules across 11 modules, including AI optimization and Deterministic Workload Offloading, plus live rulepacks via `remmap rules sync`) audits the configurations behind the traffic this package observes, for example with `remmap network`, `remmap dns`, `remmap bgp`, and `remmap mcp`. Its findings can be written as SARIF, OCSF, ECS, CEF, or LEEF, and `remmap siem <platform>` prints local-only ingestion configs for Splunk, Elastic, Sentinel, Wazuh, QRadar, and Datadog. The Splunk, Elastic, Wazuh, and Sigma packs listed on [remmap.com/tools](https://remmap.com/tools) include detections for this package's notices.

## License

MIT License — RemMap (<contact@remmap.com>)

### 6. Agentic Offensive Framework (AOF) Behavioral Defense (`scripts/aof-behavioral.zeek`)

Detects autonomous offensive AI frameworks (ARTEX, CyberStrikeAI, PentAGI, HexStrike AI, Strix, Cairn, Hermes Agent, and rebranded forks) using durable behavioral tempo and exploit indicators:

- **`RemMap::AOF_Tool_Family_Burst`**: Single source IP cycling through `>= 3` normalized HTTP User-Agent tool families (`curl`, `python-http`, `go-scanner`, `cloud-cli`, `browser`, etc.) with `>= 15` requests inside a rolling 60-second window. Tunable via `RemMap::aof_min_tool_families`, `RemMap::aof_min_requests`, `RemMap::aof_window`, and suppressible for authorized pentest boxes via `RemMap::allowed_aof_scanners` / `RemMap::allowed_aof_scanner_addrs`.
- **`RemMap::AOF_AI_Platform_Exploit_Probe`**: HTTP exploitation probes targeting internet-facing **Ray** (`/api/jobs`), **Langflow** (`/api/v1/validate/code`), **LiteLLM** admin endpoints, **Dify** setup/activation, and **Flowise** RCE paths.
- **`RemMap::AOF_Framework_Artifact`**: Explicit AOF header/User-Agent/URI artifacts (`ARTEX_UA`, `HexStrike`, `CyberStrikeAI`, `PentAGI`, `/app/data/tasks/`, FastMCP offensive tool paths).

#### ARTEX and fork User-Agents

`RemMap::AOF_Framework_Artifact` also raises a high-severity notice for the User-Agents `artex-enrich/1.0`, `artex-agent`, `artex/1.0`, and `artx/1.0`, and for User-Agents containing `antifox` or `scopeweaver`. This check is case-insensitive and reads only the request's User-Agent header. These User-Agents are counted as the `artex` family by `RemMap::AOF_Tool_Family_Burst`; that existing burst notice remains useful because some newer ARTEX versions no longer send default User-Agents.

Sources:

- <https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/>
- <https://www.fortiguard.com/outbreak-alert/artex>
- <https://stopartex.com>

#### Additional ARTEX indicators

The AOF module raises **6 notice types** in total. Three additional notice types inspect each request User-Agent header independently, including requests that send more than one User-Agent:

| Notice | Indicator | Severity |
| --- | --- | --- |
| `RemMap::AOF_ARTEX_Assessment` | `ARTEX-Assessment/1.0` | Low |
| `RemMap::AOF_ARTEX_Browser_User_Agent` | `artex-i<digits>` inside a Mozilla browser User-Agent | Medium |
| `RemMap::AOF_ARTEX_Docker_User_Agent` | `artex-fc-http/1.0` or `artex-chain-dial/1.0` | High; critical on destination TCP ports 2375 and 2376 |

Treat `ARTEX-Assessment/1.0` as a claim to check, not proof of authorization. Verify the sender against approved testing records. Every match is a lead, not proof. Authorized tests and replayed indicators can cause false positives. These notices honor `RemMap::enable_aof_detection` and the existing AOF allowlists.

Zeek registers port 2375 for HTTP analysis. Port 2376 normally uses TLS, whose User-Agent cannot be seen on the network without decrypted telemetry.

Sources:

- <https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide>
- <https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/>
- <https://jamesbrine.com.au/intel/artex/>
- <https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3>

## Agent Security Detection

The full package loads `scripts/agent-security.zeek`, which detects RemMap MCP001, MCP032, MCP033, and A2A025–A2A029 findings carried in unencrypted HTTP requests or responses. It also observes corresponding runtime behavior: credentials in MCP URLs, remote Chrome DevTools access, combinations of private, untrusted, and outbound MCP tools, undelimited email in model requests, unsigned agent identity headers, and privileged tools offered to review-only agents. It detects MCP calls to `browser_run_code_unsafe` and `shell_send` (CVE-2026-162819 and CVE-2026-162835).

Encrypted HTTPS traffic is not inspected. Runtime email, identity, and review-agent signals are advisory indicators; exact configuration findings come from RemMap scans. Disable these detections with `RemMap::enable_agent_security_detection = F` or exempt sources with `RemMap::agent_security_exempt_subnets`.

## Agent Configuration, Traffic Isolation, and Browser Detections

These detections cover pullfrog Codex configuration changes, ARTEX cross-task traffic disclosure, and ARTEX shared-browser SSRF. Review the events before taking action.

| Detection | Advisory | Zeek notice |
| --- | --- | --- |
| Pullfrog Codex Configuration Change | [CVE-2026-162880](https://www.cve.org/CVERecord?id=CVE-2026-162880) | `RemMap::Pullfrog_Codex_Config_Write` |
| ARTEX Agent Traffic Reading | [CVE-2026-162817](https://www.cve.org/CVERecord?id=CVE-2026-162817) | `RemMap::ARTEX_Traffic_Tool_Access` |
| ARTEX Browser Access to Internal Destinations | [CVE-2026-162831](https://www.cve.org/CVERecord?id=CVE-2026-162831) | `RemMap::ARTEX_Browser_Internal_Access` |

Forward structured agent audit logs and set `service.name` to `pullfrog` or `artex` according to the originating agent. Normalize the following events at the collector:

- Pullfrog file creation or modification: set `event.action` to `creation`, `modification`, or `file_write`, and record `file.path`. Agent commands in `process.command_line` are also checked for references to both `.codex/config.toml` and `mcp_servers`.
- ARTEX traffic tools: set `event.action` to `traffic_search` or `traffic_get`, or set `event.action` to `tool_call` and `labels.agent_tool` to the tool name. MCP calls to these tools are also covered. Traffic-tool alerts are hunting leads; compare the calling task against the owner of the returned records.
- ARTEX internal access: record the destination in `destination.ip` or `url.domain`. For browser events, set `event.action` to `browser_navigation` or `browser_redirect` and record the final destination or redirect target host in `url.domain`.

Load the full package to enable `scripts/agent-advisories.zeek`. It also detects native HTTP metadata requests and redirects to internal destinations from clients observed using ARTEX identifiers. Zeek retains that association for ten minutes and inspects only unencrypted HTTP. Disable this module with `RemMap::enable_agent_advisory_detection = F`; excluded sources can be added to `RemMap::agent_advisory_exempt_subnets`.
