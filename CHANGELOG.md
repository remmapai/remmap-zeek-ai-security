# Changelog

## [Unreleased]

### Added

- Added 28 detections for agent behavior baselines (BHV001-BHV004), LLM cache security (SMC002-SMC006), signed agent handoffs (HND001-HND005), self-improvement governance (SLF001-SLF004), trajectory performance (TRJ001-TRJ006), and coding-agent context delivery (CTD001-CTD004), with positive and negative fixtures.
- Added detections for MCP tool inventory changes, changed MCP tool definitions, and MCP tool lockfile verification failures (MMON003, MMON004, MMON007), with MITRE mappings and positive and negative fixtures.
- Added detections for agent session chains and untrusted content (RTM011-RTM015, TRC038-TRC042), failed agent security evaluation gates, and AI advisories (CVE-2026-163973, CVE-2026-163756, CVE-2026-163791), with MITRE mappings and positive and negative fixtures.
- Added detections for AI cost anomalies and uncontrolled spending (TRC032-TRC035, TRC037), with MITRE mappings and positive and negative fixtures.
- Added detections for AI package installation behavior (PBH001-PBH005), with MITRE mappings and positive and negative fixtures.
- Added detections for agent memory and RAG integrity (MEM001-MEM007), runtime safeguards (GRD011-GRD013), agent identity posture (NHI001-NHI005), and agent payment authorization (PAY001-PAY006), with MITRE mappings and positive and negative fixtures.
- Added detections for coding-agent settings posture (AGP001-AGP005), recorded sensitive data and unused tool grants (TRC030-TRC031), and denied or warned middleware tool operations, with MITRE mappings and positive and negative fixtures.
- Added detections for agent session boundary violations (TRC027-TRC029) and multi-turn agent evaluation findings (RTM006-RTM010), with MITRE mappings and positive and negative fixtures.
- Added MITRE ATLAS 2026.12 and additional MITRE ATT&CK Enterprise 20.2 mappings for AI security detections, with pinned identifier validation and an advisory catalog.
- Added detections for MCP schema references (MCP045, MCP046), Docker socket mounts in AI workloads (MCP047), vulnerable OAuth2 Proxy deployments (GWY008), and agent plugin bundles (PLG001-PLG003), with positive and negative fixtures.
- Added advisory detections for CVE-2026-81735, CVE-2026-108391, CVE-2026-158901, and CVE-2026-158256.
- Added runtime detections for agent framework code execution without isolation (A2A030), LiteLLM authentication fail-open events (GWY007), Ollama wildcard browser origins (MDL043), and disabled vLLM prefix caching (OPT028). Included positive and negative fixtures.

## [0.3.1] - 2026-12-31

### Added

- Added detections for RemMap MCP043 and MCP044 findings, MCP and AI agent runtime transmission of environment values (including at server startup), and ARTEX step-marked probes, files, and accounts. Included positive and negative fixtures.

## [0.3.0] - 2026-12-31

### Added

- Added detections and positive and negative fixtures for RemMap MCP034–MCP041, MDL041, and MDL042, including LangGraph checkpoint deserialization and disabled agent tool approval, and for Pulumi, Godot, Gmail MCP, and ARTEX advisories (CVE-2026-82515, CVE-2026-82516, CVE-2026-161559, CVE-2026-161558, CVE-2026-147689, CVE-2026-162806, and CVE-2026-162840).

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added three ARTEX notice types for the self-declared assessment User-Agent, run markers in browser User-Agents, and Docker-related User-Agents, with higher severity on Docker API ports 2375 and 2376. Added positive, negative, allowlist, and disable tests. AOF notice types: 3 → 6.

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. New module: scripts/agent-security.zeek; inspects unencrypted HTTP only.
- Added case-insensitive ARTEX, AntiFox, and ScopeWeaver detection to the User-Agent handler, raising the existing `RemMap::AOF_Framework_Artifact` notice, and counted these User-Agents in multi-tool burst detection. Restricted the existing ARTEX header markers to the User-Agent header. Added synthetic PCAP tests. No new notice types.
