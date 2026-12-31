# Changelog

## Unreleased - 2026-12-31

### Added

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. New module: scripts/agent-security.zeek; inspects unencrypted HTTP only.
- Added case-insensitive ARTEX, AntiFox, and ScopeWeaver detection to the User-Agent handler, raising the existing `RemMap::AOF_Framework_Artifact` notice, and counted these User-Agents in multi-tool burst detection. Restricted the existing ARTEX header markers to the User-Agent header. Added synthetic PCAP tests. No new notice types.
