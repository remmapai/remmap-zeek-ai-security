# Changelog

## Unreleased - 2026-12-31

### Added

- Added case-insensitive ARTEX, AntiFox, and ScopeWeaver detection to the User-Agent handler, raising the existing `RemMap::AOF_Framework_Artifact` notice, and counted these User-Agents in multi-tool burst detection. Restricted the existing ARTEX header markers to the User-Agent header. Added synthetic PCAP tests. No new notice types.
