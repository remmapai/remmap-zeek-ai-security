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

# 8. ARTEX and fork User-Agents
run_case "aof_artex" "aof_artex.pcap"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (artex-enrich/1.0)" "ARTEX-family User-Agent artex-enrich/1.0"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (artex-agent)" "ARTEX-family User-Agent artex-agent"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (artex/1.0)" "ARTEX-family User-Agent artex/1.0"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (artx/1.0)" "ARTEX-family User-Agent artx/1.0"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (antifox)" "ARTEX-family User-Agent antifox"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (scopeweaver)" "ARTEX-family User-Agent scopeweaver"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (ARTEX-ENRICH/1.0)" "ARTEX-family User-Agent ARTEX-ENRICH/1.0"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (ArTex-Agent)" "ARTEX-family User-Agent ArTex-Agent"
assert_contains "${TMP_ROOT}/aof_artex/notice.log" "User-Agent (ANTIFOX/1.0)" "ARTEX-family User-Agent ANTIFOX/1.0"
assert_not_contains "${TMP_ROOT}/aof_artex/notice.log" "10.10.7.50" "Benign ARTEX-like text 1 does not alert"
assert_not_contains "${TMP_ROOT}/aof_artex/notice.log" "10.10.7.51" "Benign ARTEX-like text 2 does not alert"
assert_not_contains "${TMP_ROOT}/aof_artex/notice.log" "10.10.7.52" "Benign ARTEX-like text 3 does not alert"
assert_not_contains "${TMP_ROOT}/aof_artex/notice.log" "10.10.7.53" "Benign ARTEX-like text 4 does not alert"
run_case "aof_artex_allowlist" "aof_artex.pcap" -e 'redef RemMap::allowed_aof_scanners += { 10.10.7.0/24 };'
assert_not_contains "${TMP_ROOT}/aof_artex_allowlist/notice.log" "RemMap::AOF_Framework_Artifact" "Allowlisted subnet suppresses ARTEX User-Agent notices"

# 9. Agent security and threat-feed MCP tool calls
run_case "agent_security" "agent_security.pcap"
run_case "agent_security_findings" "agent_security_findings.pcap"
run_case "agent_security_responses" "agent_security_responses.pcap"
run_case "agent_security_benign" "agent_security_benign.pcap"
run_case "agent_security_exempt" "agent_security.pcap" -e 'redef RemMap::agent_security_exempt_subnets += { 10.10.8.0/24 };'
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::MCP_Launch_Credentials" "agent_security MCP_Launch_Credentials"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::MCP_Launch_Credentials" "agent_security_findings MCP_Launch_Credentials"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::MCP_Launch_Credentials" "agent_security_responses MCP_Launch_Credentials"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::MCP_Launch_Credentials" "agent_security_benign suppresses MCP_Launch_Credentials"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::MCP_Launch_Credentials" "agent_security_exempt suppresses MCP_Launch_Credentials"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::MCP_Remote_Browser_Control" "agent_security MCP_Remote_Browser_Control"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::MCP_Remote_Browser_Control" "agent_security_findings MCP_Remote_Browser_Control"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::MCP_Remote_Browser_Control" "agent_security_responses MCP_Remote_Browser_Control"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::MCP_Remote_Browser_Control" "agent_security_benign suppresses MCP_Remote_Browser_Control"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::MCP_Remote_Browser_Control" "agent_security_exempt suppresses MCP_Remote_Browser_Control"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::MCP_Lethal_Trifecta" "agent_security MCP_Lethal_Trifecta"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::MCP_Lethal_Trifecta" "agent_security_findings MCP_Lethal_Trifecta"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::MCP_Lethal_Trifecta" "agent_security_responses MCP_Lethal_Trifecta"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::MCP_Lethal_Trifecta" "agent_security_benign suppresses MCP_Lethal_Trifecta"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::MCP_Lethal_Trifecta" "agent_security_exempt suppresses MCP_Lethal_Trifecta"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::A2A_Email_Agent_Risk" "agent_security A2A_Email_Agent_Risk"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::A2A_Email_Agent_Risk" "agent_security_findings A2A_Email_Agent_Risk"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::A2A_Email_Agent_Risk" "agent_security_responses A2A_Email_Agent_Risk"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::A2A_Email_Agent_Risk" "agent_security_benign suppresses A2A_Email_Agent_Risk"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::A2A_Email_Agent_Risk" "agent_security_exempt suppresses A2A_Email_Agent_Risk"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::A2A_Unverified_Agent_Identity" "agent_security A2A_Unverified_Agent_Identity"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::A2A_Unverified_Agent_Identity" "agent_security_findings A2A_Unverified_Agent_Identity"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::A2A_Unverified_Agent_Identity" "agent_security_responses A2A_Unverified_Agent_Identity"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::A2A_Unverified_Agent_Identity" "agent_security_benign suppresses A2A_Unverified_Agent_Identity"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::A2A_Unverified_Agent_Identity" "agent_security_exempt suppresses A2A_Unverified_Agent_Identity"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::A2A_Review_Subagent_Privileges" "agent_security A2A_Review_Subagent_Privileges"
assert_contains "$TMP_ROOT/agent_security_findings/notice.log" "RemMap::A2A_Review_Subagent_Privileges" "agent_security_findings A2A_Review_Subagent_Privileges"
assert_contains "$TMP_ROOT/agent_security_responses/notice.log" "RemMap::A2A_Review_Subagent_Privileges" "agent_security_responses A2A_Review_Subagent_Privileges"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::A2A_Review_Subagent_Privileges" "agent_security_benign suppresses A2A_Review_Subagent_Privileges"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::A2A_Review_Subagent_Privileges" "agent_security_exempt suppresses A2A_Review_Subagent_Privileges"
assert_contains "$TMP_ROOT/agent_security/notice.log" "RemMap::MCP_Risky_Tool_Invocation" "agent_security MCP_Risky_Tool_Invocation"
assert_not_contains "$TMP_ROOT/agent_security_benign/notice.log" "RemMap::MCP_Risky_Tool_Invocation" "agent_security_benign suppresses MCP_Risky_Tool_Invocation"
assert_not_contains "$TMP_ROOT/agent_security_exempt/notice.log" "RemMap::MCP_Risky_Tool_Invocation" "agent_security_exempt suppresses MCP_Risky_Tool_Invocation"
if grep -F "RemMap::MCP_Launch_Credentials" "$TMP_ROOT/agent_security/notice.log" | grep -qF "abcd1234efgh5678"; then
  echo "FAIL: agent security credential notice exposed a credential"
  exit 1
fi


# Additional ARTEX User-Agent indicators
run_case "aof_artex_refresh" "aof_artex_refresh.pcap"
python3 - "$TMP_ROOT/aof_artex_refresh/notice.log" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = [('AOF_ARTEX_Assessment', 'Low severity:'), ('AOF_ARTEX_Assessment', 'verify authorization separately'), ('AOF_ARTEX_Browser_User_Agent', 'Medium severity:'), ('AOF_ARTEX_Browser_User_Agent', 'ARTEX-I42'), ('AOF_ARTEX_Docker_User_Agent', 'High severity:'), ('AOF_ARTEX_Docker_User_Agent', 'Critical severity:'), ('AOF_ARTEX_Docker_User_Agent', 'Critical severity:'), ('AOF_ARTEX_Docker_User_Agent', 'Critical severity:'), None, None, None, None, None, None, None, None, None]
failures = 0
for i, expected in enumerate(cases):
    src = f"10.10.8.{10 + i}"
    artex = [line for line in lines if f"from {src} to " in line and "RemMap::AOF_" in line]
    if expected:
        ok = any(f"RemMap::{expected[0]}" in line and expected[1] in line for line in artex)
        ok = ok and not any("RemMap::AOF_Framework_Artifact" in line for line in artex)
    else:
        ok = not artex
    if not ok:
        failures += 1
        print(f"FAIL [ARTEX refresh {src}]: expected {expected}, got {artex}")
    else:
        print(f"PASS [ARTEX refresh {src}]")
if any("from 10.10.8.80 to " in line for line in lines):
    failures += 1
    print("FAIL [ARTEX refresh response header]")
else:
    print("PASS [ARTEX refresh response header]")
if failures:
    sys.exit(1)
PY

run_case "aof_artex_refresh_allowlist" "aof_artex_refresh.pcap" -e 'redef RemMap::allowed_aof_scanners += { 10.10.8.0/24 };'
assert_not_contains "$TMP_ROOT/aof_artex_refresh_allowlist/notice.log" "RemMap::AOF_ARTEX_" "Allowlisted subnet suppresses additional ARTEX notices"

run_case "aof_artex_refresh_disabled" "aof_artex_refresh.pcap" -e 'redef RemMap::enable_aof_detection = F;'
assert_not_contains "$TMP_ROOT/aof_artex_refresh_disabled/notice.log" "RemMap::AOF_ARTEX_" "Disabling AOF detection suppresses additional ARTEX notices"

echo "ALL 20 ADDITIONAL ARTEX ZEEK VERIFICATION ASSERTIONS PASSED"


# Agent security advisory detections
run_case "agent_advisories" "agent_advisories.pcap"
python3 - "$TMP_ROOT/agent_advisories/notice.log" "$SCRIPT_DIR/agent_advisories.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = sorted({c["notice"] for c in cases})
failures = 0
for i, case in enumerate(cases):
    marker = f"advisory source 192.0.2.{10+i})"
    observed = {n for n in notices for line in lines if marker in line and f"RemMap::{n}" in line}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent advisory {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent advisory {i+1}: expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "agent_advisories_disabled" "agent_advisories.pcap" -e 'redef RemMap::enable_agent_advisory_detection = F;'
run_case "agent_advisories_exempt" "agent_advisories.pcap" -e 'redef RemMap::agent_advisory_exempt_subnets += { 192.0.2.0/24 };'
for advisory_case in agent_advisories_disabled agent_advisories_exempt; do
  for advisory_notice in Pullfrog_Codex_Config_Write ARTEX_Traffic_Tool_Access ARTEX_Browser_Internal_Access; do
    assert_not_contains "$TMP_ROOT/$advisory_case/notice.log" "RemMap::$advisory_notice" "$advisory_case suppresses $advisory_notice"
  done
done


# Agent runtime safeguards and additional threat-feed detections
run_case "agent_runtime_safeguards" "agent_runtime_safeguards.pcap"
python3 - "$TMP_ROOT/agent_runtime_safeguards/notice.log" "$SCRIPT_DIR/agent_runtime_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "agent_runtime_disabled" "agent_runtime_safeguards.pcap" -e 'redef RemMap::enable_agent_runtime_detection = F;'
run_case "agent_runtime_exempt" "agent_runtime_safeguards.pcap" -e 'redef RemMap::agent_runtime_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in agent_runtime_disabled agent_runtime_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "mcp_startup_safeguards" "mcp_startup_safeguards.pcap"
python3 - "$TMP_ROOT/mcp_startup_safeguards/notice.log" "$SCRIPT_DIR/mcp_startup_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "mcp_startup_disabled" "mcp_startup_safeguards.pcap" -e 'redef RemMap::enable_mcp_startup_detection = F;'
run_case "mcp_startup_exempt" "mcp_startup_safeguards.pcap" -e 'redef RemMap::mcp_startup_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in mcp_startup_disabled mcp_startup_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "serving_runtime_safeguards" "serving_runtime_safeguards.pcap"
python3 - "$TMP_ROOT/serving_runtime_safeguards/notice.log" "$SCRIPT_DIR/serving_runtime_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "serving_runtime_disabled" "serving_runtime_safeguards.pcap" -e 'redef RemMap::enable_serving_runtime_detection = F;'
run_case "serving_runtime_exempt" "serving_runtime_safeguards.pcap" -e 'redef RemMap::serving_runtime_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in serving_runtime_disabled serving_runtime_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "deployment_findings_safeguards" "deployment_findings_safeguards.pcap"
python3 - "$TMP_ROOT/deployment_findings_safeguards/notice.log" "$SCRIPT_DIR/deployment_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "deployment_findings_disabled" "deployment_findings_safeguards.pcap" -e 'redef RemMap::enable_deployment_findings_detection = F;'
run_case "deployment_findings_exempt" "deployment_findings_safeguards.pcap" -e 'redef RemMap::deployment_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in deployment_findings_disabled deployment_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done

python3 "$(dirname "$0")/../mappings/check_mitre_mappings.py"


# Agent runtime safeguards and additional threat-feed detections
run_case "session_findings_safeguards" "session_findings_safeguards.pcap"
python3 - "$TMP_ROOT/session_findings_safeguards/notice.log" "$SCRIPT_DIR/session_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "session_findings_disabled" "session_findings_safeguards.pcap" -e 'redef RemMap::enable_session_findings_detection = F;'
run_case "session_findings_exempt" "session_findings_safeguards.pcap" -e 'redef RemMap::session_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in session_findings_disabled session_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "posture_findings_safeguards" "posture_findings_safeguards.pcap"
python3 - "$TMP_ROOT/posture_findings_safeguards/notice.log" "$SCRIPT_DIR/posture_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "posture_findings_disabled" "posture_findings_safeguards.pcap" -e 'redef RemMap::enable_posture_findings_detection = F;'
run_case "posture_findings_exempt" "posture_findings_safeguards.pcap" -e 'redef RemMap::posture_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in posture_findings_disabled posture_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "memory_identity_findings_safeguards" "memory_identity_findings_safeguards.pcap"
python3 - "$TMP_ROOT/memory_identity_findings_safeguards/notice.log" "$SCRIPT_DIR/memory_identity_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "memory_identity_findings_disabled" "memory_identity_findings_safeguards.pcap" -e 'redef RemMap::enable_memory_identity_findings_detection = F;'
run_case "memory_identity_findings_exempt" "memory_identity_findings_safeguards.pcap" -e 'redef RemMap::memory_identity_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in memory_identity_findings_disabled memory_identity_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "package_behavior_findings_safeguards" "package_behavior_findings_safeguards.pcap"
python3 - "$TMP_ROOT/package_behavior_findings_safeguards/notice.log" "$SCRIPT_DIR/package_behavior_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "package_behavior_findings_disabled" "package_behavior_findings_safeguards.pcap" -e 'redef RemMap::enable_package_behavior_findings_detection = F;'
run_case "package_behavior_findings_exempt" "package_behavior_findings_safeguards.pcap" -e 'redef RemMap::package_behavior_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in package_behavior_findings_disabled package_behavior_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "cost_anomaly_findings_safeguards" "cost_anomaly_findings_safeguards.pcap"
python3 - "$TMP_ROOT/cost_anomaly_findings_safeguards/notice.log" "$SCRIPT_DIR/cost_anomaly_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "cost_anomaly_findings_disabled" "cost_anomaly_findings_safeguards.pcap" -e 'redef RemMap::enable_cost_anomaly_findings_detection = F;'
run_case "cost_anomaly_findings_exempt" "cost_anomaly_findings_safeguards.pcap" -e 'redef RemMap::cost_anomaly_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in cost_anomaly_findings_disabled cost_anomaly_findings_exempt; do
  assert_not_contains "$TMP_ROOT/$runtime_case/notice.log" "(runtime source " "$runtime_case suppresses agent runtime notices"
done


# Agent runtime safeguards and additional threat-feed detections
run_case "session_content_findings_safeguards" "session_content_findings_safeguards.pcap"
python3 - "$TMP_ROOT/session_content_findings_safeguards/notice.log" "$SCRIPT_DIR/session_content_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "session_content_findings_disabled" "session_content_findings_safeguards.pcap" -e 'redef RemMap::enable_session_content_findings_detection = F;'
run_case "session_content_findings_exempt" "session_content_findings_safeguards.pcap" -e 'redef RemMap::session_content_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in session_content_findings_disabled session_content_findings_exempt; do
  # Other enabled modules may still report findings embedded in regression reports.
  python3 - "$TMP_ROOT/$runtime_case/notice.log" "$SCRIPT_DIR/session_content_findings_safeguards.json" "$runtime_case" <<'PYCHECK'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
notices = {"RemMap::" + c["notice"] for c in json.loads(Path(sys.argv[2]).read_text())}
lines = path.read_text().splitlines() if path.exists() else []
leaked = [line for line in lines if any("\t" + notice + "\t" in line for notice in notices)]
if leaked:
    print("FAIL [" + sys.argv[3] + " suppresses session and content notices]")
    print("\n".join(leaked))
    sys.exit(1)
print("PASS [" + sys.argv[3] + " suppresses session and content notices]")
PYCHECK
done


# MCP tool definition drift
run_case "tool_drift_findings_safeguards" "tool_drift_findings_safeguards.pcap"
python3 - "$TMP_ROOT/tool_drift_findings_safeguards/notice.log" "$SCRIPT_DIR/tool_drift_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = {case["notice"]} if case["expected"] else set()
    if case.get("expected_other_notice"):
        expected = {case["expected_other_notice"]}
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "tool_drift_findings_disabled" "tool_drift_findings_safeguards.pcap" -e 'redef RemMap::enable_tool_drift_findings_detection = F;'
run_case "tool_drift_findings_exempt" "tool_drift_findings_safeguards.pcap" -e 'redef RemMap::tool_drift_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in tool_drift_findings_disabled tool_drift_findings_exempt; do
  # Other enabled modules may still report findings embedded in regression reports.
  python3 - "$TMP_ROOT/$runtime_case/notice.log" "$SCRIPT_DIR/tool_drift_findings_safeguards.json" "$runtime_case" <<'PYCHECK'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
notices = {"RemMap::" + c["notice"] for c in json.loads(Path(sys.argv[2]).read_text())}
lines = path.read_text().splitlines() if path.exists() else []
leaked = [line for line in lines if any("\t" + notice + "\t" in line for notice in notices)]
if leaked:
    print("FAIL [" + sys.argv[3] + " suppresses tool drift notices]")
    print("\n".join(leaked))
    sys.exit(1)
print("PASS [" + sys.argv[3] + " suppresses tool drift notices]")
PYCHECK
done


# Agent behavior, cache security, handoffs, governance, and optimization
run_case "agent_behavior_cache_findings_safeguards" "agent_behavior_cache_findings_safeguards.pcap"
python3 - "$TMP_ROOT/agent_behavior_cache_findings_safeguards/notice.log" "$SCRIPT_DIR/agent_behavior_cache_findings_safeguards.json" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines() if path.exists() else []
cases = json.loads(Path(sys.argv[2]).read_text())
notices = {c["notice"] for c in cases}
failures = 0
networks = ("192.0.2", "198.51.100", "203.0.113")
for i, case in enumerate(cases):
    marker = f"runtime source {networks[i // 240]}.{10 + i % 240})"
    observed = {n for n in notices for line in lines if marker in line and re.search(r"\bRemMap::" + re.escape(n) + r"\b", line)}
    expected = set(case["expected_notices"])
    assert (case["notice"] in expected) == case["expected"]
    if observed == expected:
        print(f"PASS [agent runtime {i+1}: {case['notice']} expected={case['expected']}]")
    else:
        failures += 1
        print(f"FAIL [agent runtime {i+1}: {case['notice']} expected {sorted(expected)}, got {sorted(observed)}]")
if failures:
    sys.exit(1)
PY

run_case "agent_behavior_cache_findings_disabled" "agent_behavior_cache_findings_safeguards.pcap" -e 'redef RemMap::enable_agent_behavior_cache_findings_detection = F;'
run_case "agent_behavior_cache_findings_exempt" "agent_behavior_cache_findings_safeguards.pcap" -e 'redef RemMap::agent_behavior_cache_findings_exempt_subnets += { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 };'
for runtime_case in agent_behavior_cache_findings_disabled agent_behavior_cache_findings_exempt; do
  # Other enabled modules may still report findings embedded in regression reports.
  python3 - "$TMP_ROOT/$runtime_case/notice.log" "$SCRIPT_DIR/agent_behavior_cache_findings_safeguards.json" "$runtime_case" <<'PYCHECK'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
notices = {"RemMap::" + c["notice"] for c in json.loads(Path(sys.argv[2]).read_text())}
lines = path.read_text().splitlines() if path.exists() else []
leaked = [line for line in lines if any("\t" + notice + "\t" in line for notice in notices)]
if leaked:
    print("FAIL [" + sys.argv[3] + " suppresses agent behavior and optimization notices]")
    print("\n".join(leaked))
    sys.exit(1)
print("PASS [" + sys.argv[3] + " suppresses agent behavior and optimization notices]")
PYCHECK
done

echo "ALL 1514 ZEEK VERIFICATION ASSERTIONS PASSED"
