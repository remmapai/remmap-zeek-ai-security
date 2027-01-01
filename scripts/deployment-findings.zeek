##! Detects RemMap findings for AI deployments, MCP schema references, and agent plugins.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_deployment_findings_detection: bool = T &redef;
    const deployment_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## MCP Tool Schema Uses a Non-Local Reference (MCP045).
        ## MITRE ATLAS: AML.T0110.000, AML.T0037. MITRE ATT&CK: T1190.
        Agent_MCP045_McpNonlocalSchemaReference,
        ## MCP Client Resolves Unrestricted Schema References (MCP046).
        ## MITRE ATLAS: AML.T0110.000, AML.T0037. MITRE ATT&CK: T1552, T1005.
        Agent_MCP046_McpUnrestrictedSchemaResolution,
        ## AI Workload Mounts the Host Docker Socket (MCP047).
        ## MITRE ATLAS: AML.T0105, AML.T0132. MITRE ATT&CK: T1611.
        Agent_MCP047_AiWorkloadDockerSocket,
        ## Vulnerable OAuth2 Proxy Protects an AI Service (GWY008).
        ## MITRE ATLAS: AML.T0132, AML.T0049. MITRE ATT&CK: T1190.
        Agent_GWY008_VulnerableOauth2ProxyAi,
        ## Agent Plugin Hook Runs a Risky Command (PLG001).
        ## MITRE ATLAS: AML.T0142, AML.T0011.002. MITRE ATT&CK: T1059.004, T1546.
        Agent_PLG001_PluginHookRiskyCommand,
        ## Agent Plugin MCP Server Is Unpinned or Uses Plaintext (PLG002).
        ## MITRE ATLAS: AML.T0010.005, AML.T0081. MITRE ATT&CK: T1195.001.
        Agent_PLG002_PluginMcpUnpinnedOrPlaintext,
        ## Agent Plugin Bundle Escapes Its Directory or Conflicts (PLG003).
        ## MITRE ATLAS: AML.T0011.002, AML.T0142. MITRE ATT&CK: T1059, T1083.
        Agent_PLG003_PluginBundleBoundaryConflict,
        ## Affected mcp-http-server Release (CVE-2026-81735).
        ## MITRE ATLAS: AML.T0132, AML.T0049. MITRE ATT&CK: T1190.
        Agent_CVE_2026_81735,
        ## Vulnerable mobile-mcp SSE Server (CVE-2026-108391).
        ## MITRE ATLAS: AML.T0132, AML.T0049. MITRE ATT&CK: T1190.
        Agent_CVE_2026_108391,
        ## Vulnerable DeepTutor MCP Settings (CVE-2026-158901).
        ## MITRE ATLAS: AML.T0132, AML.T0049. MITRE ATT&CK: T1190.
        Agent_CVE_2026_158901,
        ## Vulnerable Tidewave for Rails Remote Access (CVE-2026-158256).
        ## MITRE ATLAS: AML.T0132, AML.T0049. MITRE ATT&CK: T1190.
        Agent_CVE_2026_158256,
    };
}

type DeploymentFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_deployment_findings: DeploymentFindingsState &optional;
};

function deployment_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP045)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP045)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP045\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP045\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP045)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP045)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP046)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP046)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP046\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP046\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP046)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP046)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP047)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP047)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP047\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP047\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP047)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP047)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GWY008)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GWY008)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GWY008\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GWY008\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GWY008)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GWY008)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PLG003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PLG003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PLG003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_7(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-81735)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-81735)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-81735)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(mcp-http-server)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(1[.]2[.]0-beta[.]0|1[.]2[.]0|1[.]2[.]1-beta[.]0|1[.]2[.]1-beta[.]1|1[.]2[.]1-beta[.]2|1[.]2[.]1|1[.]2[.]2|1[.]2[.]3|1[.]2[.]4)\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP025)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-mcp025[^\"]*\"/ in body && /\"evidence\"[ \t]*:[ \t]*\"mcp-http-server@(1[.]2[.]0-beta[.]0|1[.]2[.]0|1[.]2[.]1-beta[.]0|1[.]2[.]1-beta[.]1|1[.]2[.]1-beta[.]2|1[.]2[.]1|1[.]2[.]2|1[.]2[.]3|1[.]2[.]4)\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_8(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-108391)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-108391)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-108391)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(mobile-mcp|mobile-next:mobile-mcp)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.]0[.]([0-9]|[1-4][0-9]|50))\"/ in body )
        return T;
    if ( /\"template-id\"[ \t]*:[ \t]*\"(remmap-cve-2026-108391)\"/ in body && /\"type\"[ \t]*:[ \t]*\"(http)\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_9(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-158901)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-158901)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-158901)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(DeepTutor)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.][0-9]+[.][0-9]+|1[.]([0-6][.][0-9]+|7[.][0-7]))\"/ in body )
        return T;
    if ( /\"template-id\"[ \t]*:[ \t]*\"(remmap-cve-2026-158901)\"/ in body && /\"type\"[ \t]*:[ \t]*\"(http)\"/ in body )
        return T;
    return F;
    }

function deployment_findings_match_10(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-158256)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-158256)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-158256)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(tidewave_rails|tidewave)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.]([2-8][.][0-9]+|9[.][01]))\"/ in body )
        return T;
    return F;
    }

function deployment_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
    {
    NOTICE([
        $note=n,
        $conn=c,
        $msg=fmt("%s: %s (runtime source %s)", label, detail, c$id$orig_h),
        $sub="Agent Security",
        $identifier=cat(c$id$orig_h, c$id$resp_h, label),
        $suppress_for=5 mins
    ]);
    }

function deployment_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && deployment_findings_match_0(body) )
        deployment_findings_notice(c, RemMap::Agent_MCP045_McpNonlocalSchemaReference, "MCP045", "MCP Tool Schema Uses a Non-Local Reference");
    if ( ! baselined && deployment_findings_match_1(body) )
        deployment_findings_notice(c, RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution, "MCP046", "MCP Client Resolves Unrestricted Schema References");
    if ( ! baselined && deployment_findings_match_2(body) )
        deployment_findings_notice(c, RemMap::Agent_MCP047_AiWorkloadDockerSocket, "MCP047", "AI Workload Mounts the Host Docker Socket");
    if ( ! baselined && deployment_findings_match_3(body) )
        deployment_findings_notice(c, RemMap::Agent_GWY008_VulnerableOauth2ProxyAi, "GWY008", "Vulnerable OAuth2 Proxy Protects an AI Service");
    if ( ! baselined && deployment_findings_match_4(body) )
        deployment_findings_notice(c, RemMap::Agent_PLG001_PluginHookRiskyCommand, "PLG001", "Agent Plugin Hook Runs a Risky Command");
    if ( ! baselined && deployment_findings_match_5(body) )
        deployment_findings_notice(c, RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext, "PLG002", "Agent Plugin MCP Server Is Unpinned or Uses Plaintext");
    if ( ! baselined && deployment_findings_match_6(body) )
        deployment_findings_notice(c, RemMap::Agent_PLG003_PluginBundleBoundaryConflict, "PLG003", "Agent Plugin Bundle Escapes Its Directory or Conflicts");
    if ( ! baselined && deployment_findings_match_7(body) )
        deployment_findings_notice(c, RemMap::Agent_CVE_2026_81735, "CVE-2026-81735", "Affected mcp-http-server Release");
    if ( ! baselined && deployment_findings_match_8(body) )
        deployment_findings_notice(c, RemMap::Agent_CVE_2026_108391, "CVE-2026-108391", "Vulnerable mobile-mcp SSE Server");
    if ( ! baselined && deployment_findings_match_9(body) )
        deployment_findings_notice(c, RemMap::Agent_CVE_2026_158901, "CVE-2026-158901", "Vulnerable DeepTutor MCP Settings");
    if ( ! baselined && deployment_findings_match_10(body) )
        deployment_findings_notice(c, RemMap::Agent_CVE_2026_158256, "CVE-2026-158256", "Vulnerable Tidewave for Rails Remote Access");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_deployment_findings_detection || c$id$orig_h in deployment_findings_exempt_subnets )
        return;
    c$remmap_deployment_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_deployment_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_deployment_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_deployment_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_deployment_findings$body| < 8192 )
            c$remmap_deployment_findings$body += data;
        }
    else
        {
        if ( |c$remmap_deployment_findings$response| < 8192 )
            c$remmap_deployment_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_deployment_findings )
        return;
    local st = c$remmap_deployment_findings;
    if ( is_orig )
        {
        deployment_findings_body(c, st$body);
        }
    else
        {
        deployment_findings_body(c, st$response);
        delete c$remmap_deployment_findings;
        }
    }

