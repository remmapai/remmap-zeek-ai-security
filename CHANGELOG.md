# Changelog

## Unreleased - 2026-12-31

### Added

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added three ARTEX notice types for the self-declared assessment User-Agent, run markers in browser User-Agents, and Docker-related User-Agents, with higher severity on Docker API ports 2375 and 2376. Added positive, negative, allowlist, and disable tests. AOF notice types: 3 → 6.

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. New module: scripts/agent-security.zeek; inspects unencrypted HTTP only.
- Added case-insensitive ARTEX, AntiFox, and ScopeWeaver detection to the User-Agent handler, raising the existing `RemMap::AOF_Framework_Artifact` notice, and counted these User-Agents in multi-tool burst detection. Restricted the existing ARTEX header markers to the User-Agent header. Added synthetic PCAP tests. No new notice types.
