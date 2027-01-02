##! Detects RemMap findings for MCP tool inventory changes, tool definition changes, and lockfile verification failures.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_tool_drift_findings_detection: bool = T &redef;
    const tool_drift_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) (MMON003).
        ## MITRE ATLAS: AML.T0109, AML.T0010.005. MITRE ATT&CK: T1195.002.
        Agent_MMON003_McpToolInventoryDrift,
        ## MCP Tool Definition or Schema Mutated (Rug-Pull Risk) (MMON004).
        ## MITRE ATLAS: AML.T0109, AML.T0011.002, AML.T0110. MITRE ATT&CK: T1195.002.
        Agent_MMON004_McpToolDefinitionDrift,
        ## MCP Tool Lockfile Missing, Invalid, or Unverifiable (MMON007).
        ## MITRE ATLAS: AML.T0154. MITRE ATT&CK: T1565.001.
        Agent_MMON007_McpToolLockfileUnverifiable,
    };
}

type ToolDriftFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_tool_drift_findings: ToolDriftFindingsState &optional;
};

function tool_drift_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function tool_drift_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function tool_drift_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON007)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MMON007)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON007\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MMON007\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON007)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MMON007)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function tool_drift_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function tool_drift_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && tool_drift_findings_match_0(body) )
        tool_drift_findings_notice(c, RemMap::Agent_MMON003_McpToolInventoryDrift, "MMON003", "MCP Tool-List Drift Detected (Unexpected Tool Added or Removed)");
    if ( ! baselined && tool_drift_findings_match_1(body) )
        tool_drift_findings_notice(c, RemMap::Agent_MMON004_McpToolDefinitionDrift, "MMON004", "MCP Tool Definition or Schema Mutated (Rug-Pull Risk)");
    if ( ! baselined && tool_drift_findings_match_2(body) )
        tool_drift_findings_notice(c, RemMap::Agent_MMON007_McpToolLockfileUnverifiable, "MMON007", "MCP Tool Lockfile Missing, Invalid, or Unverifiable");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_tool_drift_findings_detection || c$id$orig_h in tool_drift_findings_exempt_subnets )
        return;
    c$remmap_tool_drift_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_tool_drift_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_tool_drift_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_tool_drift_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_tool_drift_findings$body| < 8192 )
            c$remmap_tool_drift_findings$body += data;
        }
    else
        {
        if ( |c$remmap_tool_drift_findings$response| < 8192 )
            c$remmap_tool_drift_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_tool_drift_findings )
        return;
    local st = c$remmap_tool_drift_findings;
    if ( is_orig )
        {
        tool_drift_findings_body(c, st$body);
        }
    else
        {
        tool_drift_findings_body(c, st$response);
        delete c$remmap_tool_drift_findings;
        }
    }
