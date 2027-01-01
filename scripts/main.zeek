##! RemMap Zeek AI & Modern Network Security Monitoring Package.
##! Shared configuration, internal-network helpers, and Notice types.

@load base/frameworks/notice
@load base/frameworks/logging
@load base/utils/site

module RemMap;

export {
    ## Subnets treated as internal / RFC1918 in addition to Site::local_nets.
    const internal_subnets: set[subnet] = {
        10.0.0.0/8,
        172.16.0.0/12,
        192.168.0.0/16,
        100.64.0.0/10,
        127.0.0.0/8,
        [fc00::]/7,
        [fe80::]/10,
        [::1]/128,
    } &redef;

    ## Notice types raised across all six RemMap detection modules.
    redef enum Notice::Type += {
        ## MCP traffic observed over unencrypted plaintext HTTP.
        ## MITRE ATLAS: AML.T0132. MITRE ATT&CK: T1040.
        MCP_Unencrypted_HTTP,
        ## Internal host communicating with an external, unapproved MCP endpoint.
        ## MITRE ATLAS: AML.T0118.001, AML.T0025. MITRE ATT&CK: T1071.001.
        MCP_External_Endpoint,
        ## Internal host discovering an external A2A Agent Card (/.well-known/agent.json).
        ## MITRE ATLAS: AML.T0084, AML.T0118.001. MITRE ATT&CK: T1199.
        A2A_External_Discovery,
        ## A2A task or message request sent over unencrypted plaintext HTTP.
        ## MITRE ATLAS: AML.T0132, AML.T0118.001. MITRE ATT&CK: T1040.
        A2A_Unencrypted_Task,
        ## Unapproved egress to an external LLM / AI API provider.
        ## MITRE ATLAS: AML.T0025. MITRE ATT&CK: T1567.
        Shadow_AI_Egress,
        ## Burst of unapproved LLM / AI API sessions from a single source IP.
        ## MITRE ATLAS: AML.T0025. MITRE ATT&CK: T1567.
        Shadow_AI_Burst_Egress,
        ## DNS query with an unusually long, high-entropy subdomain label.
        DNS_High_Entropy_Label,
        ## Burst of DNS TXT or NULL queries from a source IP to a single base domain.
        DNS_TXT_Tunnel_Burst,
        ## Spike in unique DNS subdomains queried by a source IP for a single base domain.
        DNS_Subdomain_Cardinality_Spike,
        ## Connection to a known DNS-over-HTTPS (DoH) resolver not on the allowlist.
        DNS_Unauthorized_DoH,
        ## Plaintext Telnet management session established on TCP/23.
        Net_Telnet_Management,
        ## Unencrypted SNMPv1 or SNMPv2c traffic observed on UDP/161 or UDP/162.
        Net_Plaintext_SNMP,
        ## BGP session established on TCP/179 involving an unexpected peer.
        Net_Unexpected_BGP_Peer,
        ## Cloud metadata credential access (AWS IMDSv1, GCP metadata, or ECS credentials).
        Cloud_IMDSv1_Credential_Access,
        ## Plaintext API key or access token observed in unencrypted HTTP traffic.
        Cred_Plaintext_API_Key_HTTP,
        ## Rapid HTTP burst from a single source cycling through multiple distinct tool/User-Agent families (AOF behavioral tempo).
        ## MITRE ATLAS: AML.T0116, AML.T0006.002. MITRE ATT&CK: T1595.
        AOF_Tool_Family_Burst,
        ## HTTP exploitation probe targeting internet-facing AI platforms (Ray, Langflow, LiteLLM, Dify, Flowise).
        ## MITRE ATLAS: AML.T0049, AML.T0116. MITRE ATT&CK: T1595.002, T1190.
        AOF_AI_Platform_Exploit_Probe,
        ## Explicit Agentic Offensive Framework (ARTEX, HexStrike, CyberStrikeAI, PentAGI, Strix) artifact in HTTP headers or URI.
        ## MITRE ATLAS: AML.T0116, AML.T0006.002. MITRE ATT&CK: T1595.
        AOF_Framework_Artifact,
        ## Low severity: self-declared ARTEX assessment label; not proof of authorization.
        ## MITRE ATLAS: AML.T0116, AML.T0006.002. MITRE ATT&CK: T1595.
        AOF_ARTEX_Assessment,
        ## Medium severity: ARTEX run marker inside a browser User-Agent.
        ## MITRE ATLAS: AML.T0116, AML.T0006.002. MITRE ATT&CK: T1595.
        AOF_ARTEX_Browser_User_Agent,
        ## High severity: ARTEX User-Agent observed contacting Docker APIs.
        ## MITRE ATLAS: AML.T0116, AML.T0006.002. MITRE ATT&CK: T1595.
        AOF_ARTEX_Docker_User_Agent,
    };

    ## Returns T when the given address belongs to Site::local_nets or internal_subnets.
    global is_internal_addr: function(a: addr): bool;
}

function is_internal_addr(a: addr): bool
    {
    if ( a in internal_subnets )
        return T;
    if ( Site::is_local_addr(a) )
        return T;
    return F;
    }
