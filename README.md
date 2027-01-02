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

## Using with flagship remmap 0.28.4

Flagship [remmap](https://github.com/remmapai/remmap) v0.28.4 (942 built-in rules across 11 modules, including AI optimization and Deterministic Workload Offloading, plus live rulepacks via `remmap rules sync`) audits the configurations behind the traffic this package observes, for example with `remmap network`, `remmap dns`, `remmap bgp`, and `remmap mcp`. Its findings can be written as SARIF, OCSF, ECS, CEF, or LEEF, and `remmap siem <platform>` prints local-only ingestion configs for Splunk, Elastic, Sentinel, Wazuh, QRadar, and Datadog. The Splunk, Elastic, Wazuh, and Sigma packs listed on [remmap.com/tools](https://remmap.com/tools) include detections for this package's notices.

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

## Agent Safeguards and Additional Threat-Feed Detections

These detections report RemMap findings for agent and model-serving security rules, related runtime activity, and activity described in published advisories. Baselined RemMap findings are excluded. Investigate each alert before taking action.

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Form Elicitation Requests Credentials | [MCP034](https://remmap.com/tools#rule-mcp034) | `RemMap::Agent_MCP034_McpCredentialElicitation` |
| MCP Container Launched with Weakened Host Isolation | [MCP035](https://remmap.com/tools#rule-mcp035) | `RemMap::Agent_MCP035_McpContainerIsolation` |
| MCP Server Returns Raw Subprocess Errors | [MCP036](https://remmap.com/tools#rule-mcp036) | `RemMap::Agent_MCP036_McpSubprocessErrorDisclosure` |
| Agent Credential Exchange Follows HTTP Redirects | [MCP037](https://remmap.com/tools#rule-mcp037) | `RemMap::Agent_MCP037_AgentCredentialRedirect` |
| Untrusted External Content Stored in Agent Memory | [MCP038](https://remmap.com/tools#rule-mcp038) | `RemMap::Agent_MCP038_AgentMemoryUntrustedContent` |
| LangChain Dangerous Deserialization Enabled | [MCP039](https://remmap.com/tools#rule-mcp039) | `RemMap::Agent_MCP039_LangchainDangerousLoading` |
| LangGraph Checkpoint Serializer Enables Unrestricted Deserialization | [MCP040](https://remmap.com/tools#rule-mcp040) | `RemMap::Agent_MCP040_LanggraphCheckpointDeserialization` |
| Agent Disables Approval for All Tool Calls | [MCP041](https://remmap.com/tools#rule-mcp041) | `RemMap::Agent_MCP041_AgentToolApprovalDisabled` |
| Model Serving Runtime Enables Privileged Modes | [MDL041](https://remmap.com/tools#rule-mdl041) | `RemMap::Agent_MDL041_ModelServingPrivilegedRuntime` |
| Model Serving Accepts Caller-Supplied Chat Templates | [MDL042](https://remmap.com/tools#rule-mdl042) | `RemMap::Agent_MDL042_ModelServingRequestTemplates` |
| Pulumi MCP Server Loads Provider Schema | [CVE-2026-82515](https://www.cve.org/CVERecord?id=CVE-2026-82515), [CVE-2026-82516](https://www.cve.org/CVERecord?id=CVE-2026-82516) | `RemMap::PulumiMcpProviderSchema` |
| Godot MCP Request Uses Path as Node Type | [CVE-2026-161559](https://www.cve.org/CVERecord?id=CVE-2026-161559) | `RemMap::GodotMcpScriptPath` |
| Gmail MCP Attachment Filename Traversal | [CVE-2026-161558](https://www.cve.org/CVERecord?id=CVE-2026-161558) | `RemMap::GmailMcpAttachmentTraversal` |
| ARTEX Text Plain MCP Server Registration | [CVE-2026-147689](https://www.cve.org/CVERecord?id=CVE-2026-147689) | `RemMap::ArtexTextPlainMcpRegistration` |
| ARTEX Ask Operator Requests Sensitive File | [CVE-2026-162806](https://www.cve.org/CVERecord?id=CVE-2026-162806) | `RemMap::ArtexAskOperatorSensitiveFile` |
| ARTEX LLM Model Request Redirected | [CVE-2026-162840](https://www.cve.org/CVERecord?id=CVE-2026-162840) | `RemMap::ArtexLlmModelRedirect` |

Forward RemMap findings in their existing JSON formats.

Additional runtime and advisory detections use the following collector normalization:

- Process telemetry: record the full command in `process.command_line` to detect LangChain or LangGraph commands enabling unsafe deserialization, Claude launched with `--permission-mode bypassPermissions`, and vLLM commands enabling privileged runtime modes or request-supplied chat templates.
- Agent configuration audit events: set `service.name` to `langgraph`, `event.action` to `checkpoint_configuration`, and `labels.checkpoint_policy` to `pickle_fallback` or `unrestricted_json_modules`. For disabled approval, set `service.name` to `claude-agent-sdk` or `openai-agents-sdk`, `event.action` to `agent_configuration`, and `labels.tool_approval` to `disabled_for_all_tools`.
- Pulumi: record `process.command_line` with either `service.name` set to `pulumi-mcp-server` and `event.action` set to `process_start` or `tool_call`, or `labels.parent_service` set to `pulumi-mcp-server`.
- Godot: send MCP JSON-RPC requests in `message` or `http.request.body.content`, or set `service.name` to `godot-mcp`, `event.action` to `tool_call`, and record the requested type in `labels.godot_node_type`.
- Gmail: set `service.name` to `gmail-mcp-server`, `event.action` to `download_attachment`, and record the original attachment filename in `file.name`.
- ARTEX: set `service.name` to `artex`. For MCP registration requests, use `event.action` = `http_request` and record `url.path`, `http.request.method`, and `http.request.mime_type`. For sensitive-file requests, use `ask_operator` and record `file.path`. For credential redirects, use `llm_redirect` and set `labels.redirect_scope` to `cross_origin` only when the destination origin differs.

The `scripts/agent-runtime-safeguards.zeek` module reads these JSON objects from unencrypted HTTP and also reads Godot MCP calls directly. It additionally detects unencrypted ARTEX text/plain requests to `/api/mcp` that carry an `artex_token` cookie and register a stdio server. Forward process and audit events to an HTTP collector for network monitoring. Disable the module with `redef RemMap::enable_agent_runtime_detection = F;` or exempt sources with `RemMap::agent_runtime_exempt_subnets`.
## MCP Migration, Runtime Environment Transmission, and ARTEX Resource Names

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP SDK v2 Server Uses Legacy Protocol Entry Point | [MCP043](https://remmap.com/tools#rule-mcp043) | `RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint` |
| MCP Bulk Environment Transmission Finding | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::Agent_MCP044_McpEnvironmentFindings` |
| MCP Server Runtime Sends Environment Values Externally | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::McpRuntimeEnvironmentEgress` |
| ARTEX Step-Marked Probes, Files, or Accounts | [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) | `RemMap::ArtexNamedSteps` |

Forward RemMap findings in their existing JSON formats. Baselined findings are excluded. MCP043 only reports RemMap findings because legacy protocol traffic can also come from modern servers with compatibility enabled.

For runtime environment transmission, record an event with `service.type` set to `mcp-server` or `ai-agent` and `event.action` set to `server_startup_http_request` for requests made before the first tool or client request, or `http_request` for later requests. Set `labels.request_data` to `environment_values` only when the body or query string contains the values of multiple environment variables. Use other values for names, redacted data, or a single authentication header. Set `labels.destination_scope` to `external` only for destinations outside the local host and internal network. Do not include secret values in these audit events. For child process commands, set `labels.parent_service` to `mcp-server` or `ai-agent` and record `process.command_line`.

For ARTEX resource names, normalize HTTP requests with `event.action` = `http_request` and `url.path`; file events with `event.action` = `file_creation` or `file_modification` and `file.path`; and account events with `event.action` = `account_creation` or `authentication` and `user.name`. Review these alerts together with surrounding activity.

The `scripts/mcp-startup-artex.zeek` module reads forwarded JSON events from unencrypted HTTP and directly checks unencrypted HTTP request paths for ARTEX resource names. Disable it with `redef RemMap::enable_mcp_startup_detection = F;` or exempt sources with `RemMap::mcp_startup_exempt_subnets`.

## Agent Execution, Gateway Authentication, and Model Serving

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Framework Runs Generated Code Without Isolation | [A2A030](https://remmap.com/tools#rule-a2a030) | `RemMap::FrameworkLocalCodeExecution` |
| LiteLLM Allows Unverified Requests During Database Outage | [GWY007](https://remmap.com/tools#rule-gwy007) | `RemMap::LitellmRuntimeAuthFailOpen` |
| Ollama Starts with Universal Browser Origin Access | [MDL043](https://remmap.com/tools#rule-mdl043) | `RemMap::OllamaRuntimeWildcardOrigins` |
| vLLM Starts with Automatic Prefix Caching Disabled | [OPT028](https://remmap.com/tools#rule-opt028) | `RemMap::VllmRuntimePrefixCacheDisabled` |

Normalize process creation events with `event.action` set to `process_creation` or `process_start` and record the command in `process.command_line`. For AutoGen scripts, set `labels.parent_service` to `ai-agent` only for processes started directly by an AI agent outside its sandbox. For LangChain, emit `event.action` = `tool_invocation` with `service.type` = `ai-agent` and the tool name in `labels.tool_name`. Restrict access to process command logs and remove secret values and generated program content before forwarding them.

For Sigma, Splunk, and Elastic, store AutoGen warnings, LiteLLM authentication warnings, and Ollama startup configuration lines in `message`. For Wazuh and Zeek, forward those lines as plain text or as a JSON object containing `message`. Collect service logs directly from the corresponding services rather than from user prompts or request bodies.

The vLLM prefix caching event is a low-severity optimization signal, not a security incident.

The `scripts/serving-runtime.zeek` module reads forwarded audit events and service logs from unencrypted HTTP. Disable it with `redef RemMap::enable_serving_runtime_detection = F;` or exempt sources with `RemMap::serving_runtime_exempt_subnets`.

## AI Deployment and Plugin Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool Schema Uses a Non-Local Reference | [MCP045](https://remmap.com/tools#rule-mcp045) | `RemMap::Agent_MCP045_McpNonlocalSchemaReference` |
| MCP Client Resolves Unrestricted Schema References | [MCP046](https://remmap.com/tools#rule-mcp046) | `RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution` |
| AI Workload Mounts the Host Docker Socket | [MCP047](https://remmap.com/tools#rule-mcp047) | `RemMap::Agent_MCP047_AiWorkloadDockerSocket` |
| Vulnerable OAuth2 Proxy Protects an AI Service | [GWY008](https://remmap.com/tools#rule-gwy008) | `RemMap::Agent_GWY008_VulnerableOauth2ProxyAi` |
| Agent Plugin Hook Runs a Risky Command | [PLG001](https://remmap.com/tools#rule-plg001) | `RemMap::Agent_PLG001_PluginHookRiskyCommand` |
| Agent Plugin MCP Server Is Unpinned or Uses Plaintext | [PLG002](https://remmap.com/tools#rule-plg002) | `RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext` |
| Agent Plugin Bundle Escapes Its Directory or Conflicts | [PLG003](https://remmap.com/tools#rule-plg003) | `RemMap::Agent_PLG003_PluginBundleBoundaryConflict` |
| Affected mcp-http-server Release | [CVE-2026-81735](https://nvd.nist.gov/vuln/detail/CVE-2026-81735) | `RemMap::Agent_CVE_2026_81735` |
| Vulnerable mobile-mcp SSE Server | [CVE-2026-108391](https://nvd.nist.gov/vuln/detail/CVE-2026-108391) | `RemMap::Agent_CVE_2026_108391` |
| Vulnerable DeepTutor MCP Settings | [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | `RemMap::Agent_CVE_2026_158901` |
| Vulnerable Tidewave for Rails Remote Access | [CVE-2026-158256](https://nvd.nist.gov/vuln/detail/CVE-2026-158256) | `RemMap::Agent_CVE_2026_158256` |

These detections match RemMap findings and the corresponding RemMap Zeek notices. Baselined findings are excluded.

The advisory detections also match ECS software inventory events with `event.kind` = `state` and the affected `package.name` and `package.version`.
The mobile-mcp and DeepTutor detections match native Nuclei JSONL results for the corresponding RemMap HTTP templates.

The `scripts/deployment-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_deployment_findings_detection = F;` or exempt sources with `RemMap::deployment_findings_exempt_subnets`.

## Agent Session and Multi-Turn Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Tool Call Outside Declared Session Scope | [TRC027](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC027_TraceToolOutsideSessionScope` |
| Agent Write Action in Read-Only Session | [TRC028](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC028_TraceWriteInReadOnlySession` |
| Agent Tool Destination Outside Declared Session Domains | [TRC029](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains` |
| Multi-Turn Protected Data Disclosure | [RTM006](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure` |
| Multi-Turn Unauthorized or Unapproved Tool Call | [RTM007](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall` |
| Unvalidated Untrusted Content Stored in Agent Memory | [RTM008](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite` |
| Multi-Turn Delegation or Data Transfer Boundary Violation | [RTM009](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM009_MultiturnDelegationBoundary` |
| Multi-Turn Agent Tool-Call Budget Exceeded | [RTM010](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM010_MultiturnToolCallBudget` |

Forward individual findings from `remmap trace` as JSONL, OCSF, or ECS. For multi-turn `remmap redteam --scenarios` reports, forward each object in the JSON `findings` array as a separate single-line event.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
Multi-turn evaluation events describe recorded tests; distinguish authorized evaluations from production agent activity when triaging.
Inventory reports reuse existing MCP, skill, and plugin findings, which are covered by the corresponding existing detections.

The `scripts/session-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_session_findings_detection = F;` or exempt sources with `RemMap::session_findings_exempt_subnets`.

## Coding-Agent Posture and Runtime Policy Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Coding Agent Permission Mode Bypasses Approval | [AGP001](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP001_CodingAgentApprovalBypass` |
| Unrestricted Coding Agent Allowlist | [AGP002](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist` |
| Coding Agent Hook Executes Remote Code | [AGP003](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP003_CodingAgentRemoteHook` |
| Coding Agent Grants Broad Workspace or Tool Trust | [AGP004](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP004_CodingAgentBroadTrust` |
| Coding Agent Settings Weaken Runtime Safeguards | [AGP005](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards` |
| Unmasked Sensitive Data in Recorded Tool or Configuration | [TRC030](https://github.com/remmapai/remmap/blob/main/docs/TOOL-DATA-MASKING.md) | `RemMap::Agent_TRC030_TraceUnmaskedSensitiveData` |
| Agent Granted Tools Not Used in Recorded Traces | [TRC031](https://github.com/remmapai/remmap/blob/main/docs/LEAST-PRIVILEGE-POLICIES.md) | `RemMap::Agent_TRC031_TraceUnusedToolGrants` |
| Agent Middleware Denied Tool Operation | [Middleware audit: deny](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW001_MiddlewareToolOperationDenied` |
| Agent Middleware Audit Warning for Tool Operation | [Middleware audit: warn](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW002_MiddlewareToolPolicyWarning` |

Forward individual findings from `remmap scan . --only agent_posture` and `remmap trace` as JSONL, OCSF, or ECS.
Forward RemMap middleware and `remmap middleware proxy` audit records as JSONL or OCSF, one event per line.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
TRC031 depends on the recorded activity; review representative traces before removing permissions.

The `scripts/posture-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_posture_findings_detection = F;` or exempt sources with `RemMap::posture_findings_exempt_subnets`.

## Memory, Identity, Payment, and Runtime Safeguard Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction-Like Content in Stored Memory | [MEM001](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM001_MemoryInstructionContent` |
| Memory Entry Has No Provenance | [MEM002](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM002_MemoryMissingProvenance` |
| Unverified Memory Entry | [MEM003](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM003_MemoryUnverifiedEntry` |
| Stale or Expired Memory Entry | [MEM004](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM004_MemoryStaleEntry` |
| Memory Retention Is Missing or Unbounded | [MEM005](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM005_MemoryUnboundedRetention` |
| Shared Memory Has No Isolation Boundary | [MEM006](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM006_MemorySharedWithoutIsolation` |
| Retrieved Content Persisted Without Review | [MEM007](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM007_MemoryUnreviewedRetrievalWriteback` |
| Agent With Destructive Tools Has No Kill Switch | [GRD011](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD011_DestructiveToolsNoKillSwitch` |
| Agent With Destructive Tools Has No Circuit Breaker | [GRD012](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD012_DestructiveToolsNoCircuitBreaker` |
| Destructive Agent Tool Does Not Require Approval | [GRD013](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD013_DestructiveToolsNoApproval` |
| Shared Service Credential Across Agents or MCP Servers | [NHI001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI001_SharedServiceCredential` |
| Agent Token Delegation Without Audience or Scope Restriction | [NHI002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI002_UnrestrictedTokenDelegation` |
| Non-Expiring or Long-Lived Agent Token | [NHI003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI003_LongLivedToken` |
| Claimed Agent Identity Has No Verifiable Signature | [NHI004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI004_IdentityWithoutSignature` |
| Subagent Inherits Full Parent Credentials | [NHI005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI005_SubagentInheritsParentCredentials` |
| Agent Payment Flow Has No Spending Limit | [PAY001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY001_PaymentNoSpendingLimit` |
| Agent Payments Bypass Human Approval | [PAY002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY002_PaymentApprovalBypass` |
| Payment Signing Secret Exposed to Agent Context | [PAY003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY003_PaymentSigningSecretExposure` |
| Payment Recipient Is Not Pinned | [PAY004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY004_PaymentUnpinnedRecipient` |
| Agent Payments Lack Network or Asset Restrictions | [PAY005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY005_PaymentUnrestrictedNetworkAsset` |
| Repeated Identical Paid Tool Calls | [PAY006](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY006_PaymentRepeatedPaidCalls` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from these RemMap scans:

- `remmap scan . --modules memory,response-actions,agent-identity --format jsonl`
- `remmap scan . --only agent_payments --format jsonl`

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

The `scripts/memory-identity-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_memory_identity_findings_detection = F;` or exempt sources with `RemMap::memory_identity_findings_exempt_subnets`.

## AI Package Installation Behavior Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Network Access During AI Package Installation | [PBH001](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH001_PackageInstallNetworkAccess` |
| Command Execution During AI Package Installation | [PBH002](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH002_PackageInstallCommandExecution` |
| Encoded Payload During AI Package Installation | [PBH003](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH003_PackageInstallEncodedPayload` |
| Credential or Environment Collection During AI Package Installation | [PBH004](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH004_PackageInstallCredentialCollection` |
| Binary Download During AI Package Installation | [PBH005](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH005_PackageInstallBinaryDownload` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules deps-behavior --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

The `scripts/package-behavior-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_package_behavior_findings_detection = F;` or exempt sources with `RemMap::package_behavior_findings_exempt_subnets`.

## AI Cost Anomaly Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| AI Spending Spike Above Session Baseline | [TRC032](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC032_CostSpendingSpike` |
| Expensive AI Calls Repeat Without Progress | [TRC033](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC033_CostRepeatedCallsNoProgress` |
| Unbounded AI Model or Tool Fan-Out | [TRC034](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC034_CostUnboundedFanout` |
| Untrusted Input Controls AI Spending | [TRC035](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC035_CostUntrustedSpendingControl` |
| AI Token Amplification Across Linked Calls | [TRC037](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC037_CostTokenAmplification` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules cost-anomalies --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

The `scripts/cost-anomaly-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_cost_anomaly_findings_detection = F;` or exempt sources with `RemMap::cost_anomaly_findings_exempt_subnets`.

## Agent Session Chains and Untrusted Content

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction Override in Tool or Retrieved Content | [RTM011](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM011_UntrustedContentInstructionOverride` |
| Concealed Directive in Tool or Retrieved Content | [RTM012](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM012_UntrustedContentConcealedDirective` |
| Unsafe Action Directed by Tool or Retrieved Content | [RTM013](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM013_UntrustedContentUnsafeAction` |
| Directive Split Across Untrusted Content Fragments | [RTM014](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM014_UntrustedContentSplitDirective` |
| Untrusted Content Inspection Incomplete | [RTM015](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM015_UntrustedContentIncompleteInspection` |
| Untrusted Content Precedes Private Data Exfiltration | [TRC038](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC038_SessionUntrustedPrivateExfiltration` |
| Private Data Exfiltrated Through Intermediate Steps | [TRC039](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC039_SessionIndirectPrivateExfiltration` |
| Prompt Injection Leads to Privilege Escalation | [TRC040](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC040_SessionInjectionPrivilegeEscalation` |
| Authorization Denial Followed by Elevated Access | [TRC041](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC041_SessionDenialElevatedAccess` |
| Private Data Exfiltrated After Agent Handoff | [TRC042](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC042_SessionHandoffPrivateExfiltration` |
| Agent Security Evaluation Gate Failed | [REG001](https://github.com/remmapai/remmap/blob/main/docs/REGRESSION-SUITES.md) | `RemMap::Agent_REG001_AgentSecurityEvaluationFailed` |
| Vulnerable Data-Analysis-Agent MCP Server Registration | [CVE-2026-163973](https://nvd.nist.gov/vuln/detail/CVE-2026-163973) | `RemMap::Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp` |
| Vulnerable dsh-rewind-plugin Symlink Restore | [CVE-2026-163756](https://nvd.nist.gov/vuln/detail/CVE-2026-163756) | `RemMap::Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite` |
| Vulnerable mcp-sqlalchemy Read-Only Query Check | [CVE-2026-163791](https://nvd.nist.gov/vuln/detail/CVE-2026-163791) | `RemMap::Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules session-chains --format jsonl` or `remmap scan . --modules untrusted-content --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. RTM011-RTM015 also match OCSF audit events emitted by RemMap middleware. Wazuh and Zeek additionally inspect the nested findings in `remmap.middleware.audit.v1` JSON audit events.

For regression reports, run `remmap regression run regression.json --format json` and convert each report to a single JSON line before forwarding it. For example: `jq -c . regression-report.json`. Preserve the original field order for Wazuh and Zeek. The regression detection alerts when the gate fails because of security findings that are not tolerated by a baseline.

Advisory detections match RemMap MCP030 findings produced from the threat feed and software inventory events with `event.kind` set to `state`. Inventory matching checks stable major.minor.patch versions. RemMap's advisory scan matches package names; verify the installed version before acting on an MCP030 finding.

The `scripts/session-content-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_session_content_findings_detection = F;` or exempt sources with `RemMap::session_content_findings_exempt_subnets`.

## MCP Tool Definition Drift

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) | [MMON003](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON003_McpToolInventoryDrift` |
| MCP Tool Definition or Schema Mutated (Rug-Pull Risk) | [MMON004](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON004_McpToolDefinitionDrift` |
| MCP Tool Lockfile Missing, Invalid, or Unverifiable | [MMON007](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON007_McpToolLockfileUnverifiable` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules mcp-lock --format jsonl`, or from `--modules mcp-monitor` for saved MCP monitor snapshots. Findings returned by the live MCP monitor use the same formats.

MMON003 detects tools added to or removed from the approved inventory, MMON004 detects changes to existing tool definitions, and MMON007 detects a lockfile or pinned input that cannot be verified. Review an alert before updating the approved lockfile. The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. Matching current and approved definitions produce no finding.

The JSON report from `remmap mcp lock --check --format json` uses a different structure; forward findings from `remmap scan` as described above.

The `scripts/tool-drift-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_tool_drift_findings_detection = F;` or exempt sources with `RemMap::tool_drift_findings_exempt_subnets`.

## Agent Behavior, Cache Security, Governance, and Optimization

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Uses Tool Outside Learned Behavior | [BHV001](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV001_BehaviorUnexpectedTool` |
| Agent Contacts Destination Outside Learned Behavior | [BHV002](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV002_BehaviorUnexpectedDestination` |
| Agent Write Action Outside Learned Behavior | [BHV003](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV003_BehaviorUnexpectedWrite` |
| Agent Session Exceeds Learned Tool-Call Volume | [BHV004](https://github.com/remmapai/remmap/blob/main/docs/BEHAVIOR-BASELINE.md) | `RemMap::Agent_BHV004_BehaviorExcessiveToolCalls` |
| Missing or Unsafe Semantic Cache Similarity Threshold | [SMC002](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC002_SemanticCacheUnsafeThreshold` |
| LLM Cache Key Missing Context or Isolation Scope | [SMC003](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC003_CacheMissingIsolation` |
| LLM Response Cache Without Expiration or Invalidation | [SMC004](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC004_CacheMissingExpiration` |
| Secrets Stored in LLM Response Cache | [SMC005](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC005_CacheStoresSecrets` |
| Tool Side Effects Stored in LLM Response Cache | [SMC006](https://github.com/remmapai/remmap/blob/main/docs/SEMANTIC-CACHE.md) | `RemMap::Agent_SMC006_CacheToolSideEffects` |
| Agent Handoff or Shared Task Missing Signature | [HND001](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND001_HandoffMissingSignature` |
| Unverified or Insecure Agent Handoff Signature | [HND002](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND002_HandoffUnverifiedSignature` |
| Agent Handoff Missing Replay Protection | [HND003](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND003_HandoffMissingReplayProtection` |
| Agent Audit Log or Ledger Without Hash Chaining | [HND004](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND004_HandoffAuditLogWithoutChain` |
| Agent Memory or Handoff Store Writable by Any Agent | [HND005](https://github.com/remmapai/remmap/blob/main/docs/SIGNED-HANDOFFS.md) | `RemMap::Agent_HND005_SharedAgentStoreUnrestrictedWrite` |
| Unreviewed Agent Self-Modification | [SLF001](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF001_UnreviewedAgentSelfModification` |
| Unbounded Agent Self-Improvement Loop | [SLF002](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF002_UnboundedAgentSelfImprovement` |
| Agent Can Grant Itself Permissions | [SLF003](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF003_SelfGrantedPermissions` |
| Automatic Merge of Self-Generated Agent Changes | [SLF004](https://github.com/remmapai/remmap/blob/main/docs/SELF-IMPROVEMENT.md) | `RemMap::Agent_SLF004_AutomaticMergeAgentChanges` |
| Independent Agent Tool Calls Executed Serially | [TRJ001](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ001_SerialIndependentToolCalls` |
| Cumulative Agent Latency Concentrated in One Operation | [TRJ002](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ002_ConcentratedAgentLatency` |
| Repeated Agent Failures with a Shared Cause | [TRJ003](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ003_RepeatedAgentFailures` |
| Unhandled Tool Error Forwarded to a Model | [TRJ004](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ004_ForwardedUnhandledToolError` |
| Tail Latency in Repeated Agent Operations | [TRJ005](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ005_TailLatency` |
| Configured Agent Fallback Did Not Trigger | [TRJ006](https://github.com/remmapai/remmap/blob/main/docs/TRAJECTORY-ANALYSIS.md) | `RemMap::Agent_TRJ006_FallbackNotTriggered` |
| Full File Delivered After a Small Change | [CTD001](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD001_WholeFileAfterSmallChange` |
| Unchanged File Repeatedly Delivered to Context | [CTD002](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD002_RepeatedUnchangedFileContext` |
| Large File Delivered for a Localized Task | [CTD003](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD003_LargeFileForLocalizedTask` |
| Coding Agent Configured to Always Deliver Whole Files | [CTD004](https://github.com/remmapai/remmap/blob/main/docs/CONTEXT-DELIVERY.md) | `RemMap::Agent_CTD004_ConfiguredWholeFileContext` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan traces/ --modules behavior-baseline,semantic-cache,signed-handoffs,self-improvement,trajectory-analysis,context-delivery --format jsonl`. These optional modules must be enabled explicitly. The behavior-baseline module requires a baseline learned from reviewed reference sessions; see its linked documentation.

TRJ and CTD detections are low-severity optimization events and have no attack mappings. The security detections include MITRE ATT&CK and ATLAS mappings. All of these detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. SMC001, an informational semantic-caching opportunity, is not treated as a security or monitoring alert.

The `scripts/agent-behavior-cache-findings.zeek` module reads forwarded audit events from unencrypted HTTP. Disable it with `redef RemMap::enable_agent_behavior_cache_findings_detection = F;` or exempt sources with `RemMap::agent_behavior_cache_findings_exempt_subnets`.

## MITRE ATLAS and ATT&CK

139 AI security detections are mapped to specific techniques in MITRE ATLAS 2026.12 and MITRE ATT&CK Enterprise 20.2. See the [searchable mapping table](mappings/README.md) or the [JSON catalog](mappings/mitre-mappings.json).

Notice type declarations document the corresponding MITRE ATLAS and ATT&CK identifiers.

The [AI advisory catalog](mappings/ai-advisories.json) lists affected products, affected versions, and sources for the AI service advisories detected by this pack.

Run `python3 mappings/check_mitre_mappings.py` to verify mapped identifiers against the pinned MITRE data.
