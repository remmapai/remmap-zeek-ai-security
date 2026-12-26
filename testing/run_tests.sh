#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_SCRIPTS="${SCRIPT_DIR}/../scripts"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

python3 "${SCRIPT_DIR}/generate_pcaps.py"

run_case() {
  local name="$1"
  local pcap="$2"
  shift 2
  local work="${TMP_ROOT}/${name}"
  mkdir -p "${work}"
  (cd "${work}" && zeek -C -r "${SCRIPT_DIR}/pcaps/${pcap}" "${PKG_SCRIPTS}" "$@")
}

assert_contains() {
  local file="$1"
  local pattern="$2"
  local desc="$3"
  if [[ ! -f "${file}" ]] || ! grep -qF "${pattern}" "${file}"; then
    echo "FAIL [${desc}]: expected '${pattern}' in ${file}"
    [[ -f "${file}" ]] && cat "${file}"
    exit 1
  fi
  echo "PASS [${desc}]"
}

assert_not_contains() {
  local file="$1"
  local pattern="$2"
  local desc="$3"
  if [[ -f "${file}" ]] && grep -qF "${pattern}" "${file}"; then
    echo "FAIL [${desc}]: unexpected '${pattern}' in ${file}"
    cat "${file}"
    exit 1
  fi
  echo "PASS [${desc}]"
}

# 1. MCP + A2A detection
run_case "mcp_a2a" "mcp_a2a.pcap"
assert_contains "${TMP_ROOT}/mcp_a2a/remmap_ai_protocol.log" "streamable-http" "MCP streamable-http logged"
assert_contains "${TMP_ROOT}/mcp_a2a/remmap_ai_protocol.log" "tools/call" "MCP JSON-RPC method classified"
assert_contains "${TMP_ROOT}/mcp_a2a/remmap_ai_protocol.log" "agent-card" "A2A agent-card logged"
assert_contains "${TMP_ROOT}/mcp_a2a/notice.log" "RemMap::MCP_Unencrypted_HTTP" "MCP plaintext notice"
assert_contains "${TMP_ROOT}/mcp_a2a/notice.log" "RemMap::MCP_External_Endpoint" "MCP external endpoint notice"
assert_contains "${TMP_ROOT}/mcp_a2a/notice.log" "RemMap::A2A_External_Discovery" "A2A external discovery notice"
assert_contains "${TMP_ROOT}/mcp_a2a/notice.log" "RemMap::A2A_Unencrypted_Task" "A2A plaintext task notice"

# 2. Shadow-AI LLM egress + allowlist suppression
run_case "llm_egress" "llm_egress.pcap"
assert_contains "${TMP_ROOT}/llm_egress/remmap_llm_egress.log" "api.openai.com" "OpenAI SNI logged"
assert_contains "${TMP_ROOT}/llm_egress/remmap_llm_egress.log" "api.anthropic.com" "Anthropic SNI logged"
assert_contains "${TMP_ROOT}/llm_egress/notice.log" "RemMap::Shadow_AI_Egress" "Shadow AI notice raised"

run_case "llm_allowlist" "llm_egress.pcap" -e 'redef RemMap::allowed_llm_domains += { "api.openai.com", "api.anthropic.com" };'
assert_not_contains "${TMP_ROOT}/llm_allowlist/notice.log" "RemMap::Shadow_AI_Egress" "Allowlist suppresses Shadow AI notice"

# 3. DNS exfiltration, TXT burst, and unauthorized DoH
run_case "dns_exfil" "dns_exfil.pcap"
assert_contains "${TMP_ROOT}/dns_exfil/notice.log" "RemMap::DNS_High_Entropy_Label" "DNS high-entropy label notice"
assert_contains "${TMP_ROOT}/dns_exfil/notice.log" "RemMap::DNS_TXT_Tunnel_Burst" "DNS TXT burst notice"
assert_contains "${TMP_ROOT}/dns_exfil/notice.log" "RemMap::DNS_Unauthorized_DoH" "Unauthorized DoH notice"
assert_not_contains "${TMP_ROOT}/dns_exfil/notice.log" "www.example.com" "Benign DNS query not alerted"

run_case "doh_allowlist" "dns_exfil.pcap" -e 'redef RemMap::allowed_doh_resolvers += { "cloudflare-dns.com" };'
assert_not_contains "${TMP_ROOT}/doh_allowlist/notice.log" "RemMap::DNS_Unauthorized_DoH" "Allowlist suppresses DoH notice"

# 4. Network infrastructure control-plane (Telnet, SNMPv2c, BGP) + redaction
run_case "net_infra" "net_infra.pcap"
assert_contains "${TMP_ROOT}/net_infra/notice.log" "RemMap::Net_Telnet_Management" "Telnet management notice"
assert_contains "${TMP_ROOT}/net_infra/notice.log" "RemMap::Net_Plaintext_SNMP" "Plaintext SNMPv2c notice"
assert_contains "${TMP_ROOT}/net_infra/notice.log" "RemMap::Net_Unexpected_BGP_Peer" "Unexpected BGP peer notice"
assert_not_contains "${TMP_ROOT}/net_infra/notice.log" "secret-community-string" "SNMP community string redacted"

run_case "net_infra_allowlist" "net_infra.pcap" -e 'redef RemMap::allowed_bgp_peers += { 10.10.4.99, 10.10.4.1 };'
assert_not_contains "${TMP_ROOT}/net_infra_allowlist/notice.log" "RemMap::Net_Unexpected_BGP_Peer" "Allowlisted BGP peer suppressed"

# 5. Cloud IMDSv1 vs IMDSv2 + plaintext API key redaction
run_case "cloud_imds" "cloud_imds.pcap"
assert_contains "${TMP_ROOT}/cloud_imds/notice.log" "RemMap::Cloud_IMDSv1_Credential_Access" "AWS IMDSv1 notice"
assert_not_contains "${TMP_ROOT}/cloud_imds/notice.log" "10.10.5.11" "AWS IMDSv2 with session token suppressed"
assert_contains "${TMP_ROOT}/cloud_imds/notice.log" "RemMap::Cred_Plaintext_API_Key_HTTP" "Plaintext API key notice"
assert_not_contains "${TMP_ROOT}/cloud_imds/notice.log" "TestFakeSecretKeyValue1234567890ABCD" "API key value strictly redacted"

# 6. Benign baseline (zero false positives)
run_case "benign" "benign.pcap"
if [[ -f "${TMP_ROOT}/benign/notice.log" ]]; then
  echo "FAIL [Benign baseline]: unexpected notice.log generated"
  cat "${TMP_ROOT}/benign/notice.log"
  exit 1
fi
echo "PASS [Benign baseline zero false positives]"


# 7. Agentic Offensive Framework (AOF) behavioral tempo, AI-platform probes, artifacts & allowlist
run_case "aof_behavioral" "aof_behavioral.pcap"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "RemMap::AOF_Tool_Family_Burst" "AOF multi-tool family burst notice"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "10.10.6.10" "AOF burst source IP identified"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "RemMap::AOF_AI_Platform_Exploit_Probe" "AOF AI-platform exploit probe notice"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "ray-jobs-api" "Ray /api/jobs probe classified"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "langflow-validate-code" "Langflow /api/v1/validate/code probe classified"
assert_contains "${TMP_ROOT}/aof_behavioral/notice.log" "RemMap::AOF_Framework_Artifact" "AOF framework artifact notice"
assert_not_contains "${TMP_ROOT}/aof_behavioral/notice.log" "10.10.6.50" "Single-family browser burst does not false-positive"
assert_not_contains "${TMP_ROOT}/aof_behavioral/notice.log" "10.10.6.51" "Low-volume multi-UA traffic below threshold does not false-positive"

run_case "aof_allowlist" "aof_behavioral.pcap" -e 'redef RemMap::allowed_aof_scanners += { 10.10.6.0/24 };'
assert_not_contains "${TMP_ROOT}/aof_allowlist/notice.log" "RemMap::AOF_Tool_Family_Burst" "Allowlisted pentest subnet suppresses AOF burst"
assert_not_contains "${TMP_ROOT}/aof_allowlist/notice.log" "RemMap::AOF_AI_Platform_Exploit_Probe" "Allowlisted pentest subnet suppresses AOF platform probes"
assert_not_contains "${TMP_ROOT}/aof_allowlist/notice.log" "RemMap::AOF_Framework_Artifact" "Allowlisted pentest subnet suppresses AOF artifacts"

echo "ALL 33 ZEEK VERIFICATION ASSERTIONS PASSED"
