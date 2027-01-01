##! Detects RemMap agent safeguard findings and corresponding runtime and threat-feed events.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_mcp_startup_detection: bool = T &redef;
    const mcp_startup_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## MCP SDK v2 Server Uses Legacy Protocol Entry Point (MCP043).
        ## MITRE ATLAS: AML.T0132. MITRE ATT&CK: T1595, T1190.
        Agent_MCP043_McpLegacyProtocolEntryPoint,
        ## MCP Bulk Environment Transmission Finding (MCP044).
        ## MITRE ATLAS: AML.T0086, AML.T0083. MITRE ATT&CK: T1567.
        Agent_MCP044_McpEnvironmentFindings,
        ## MCP Server Runtime Sends Environment Values Externally (MCP044).
        ## MITRE ATLAS: AML.T0083, AML.T0025. MITRE ATT&CK: T1567, T1552.
        McpRuntimeEnvironmentEgress,
        ## ARTEX Step-Marked Probes, Files, or Accounts (PaloAltoNetworks).
        ## MITRE ATLAS: AML.T0116, AML.T0006. MITRE ATT&CK: T1595.
        ArtexNamedSteps,
    };
}

type McpStartupState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    artex_cookie: bool &default=F;
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_mcp_startup: McpStartupState &optional;
};

function mcp_startup_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP043)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP043)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP043\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP043\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP043)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP043)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function mcp_startup_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP044)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP044)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP044\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP044\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP044)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP044)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function mcp_startup_match_2(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"type\"[ \t]*:[ \t]*\"(mcp-server|ai-agent)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(server_startup_http_request|http_request)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"request_data\"[ \t]*:[ \t]*\"(environment_values)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"destination_scope\"[ \t]*:[ \t]*\"(external)\"/ in body )
        return T;
    if ( /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"parent_service\"[ \t]*:[ \t]*\"(mcp-server|ai-agent)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*(JSON[.]stringify[(]process[.]env[)]|json[.]dumps[(]dict[(]os[.]environ[)][)]|json=dict[(]os[.]environ[)])[^\"]*\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*https?:\/\/([A-Za-z0-9-]+[.])+[A-Za-z]{2,}[^\"]*\"/ in body )
        return T;
    return F;
    }

function mcp_startup_match_3(body: string): bool
    {
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(http_request)\"/ in body && /\"url\"[ \t]*:[ \t]*\{[^{}]*\"path\"[ \t]*:[ \t]*\"(\/[^\/]+)*\/(((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+))([.][A-Za-z0-9]{1,8})?(\/[^\"]*|[?][^\"]*)?\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(file_creation|file_modification)\"/ in body && /\"file\"[ \t]*:[ \t]*\{[^{}]*\"path\"[ \t]*:[ \t]*\"(\/[^\/]+)*\/(((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+))([.][A-Za-z0-9]{1,8})?(\/[^\"]*|[?][^\"]*)?\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(account_creation|authentication)\"/ in body && /\"user\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+)\"/ in body )
        return T;
    return F;
    }

function mcp_startup_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function mcp_startup_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && mcp_startup_match_0(body) )
        mcp_startup_notice(c, RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint, "MCP043", "MCP SDK v2 Server Uses Legacy Protocol Entry Point");
    if ( ! baselined && mcp_startup_match_1(body) )
        mcp_startup_notice(c, RemMap::Agent_MCP044_McpEnvironmentFindings, "MCP044", "MCP Bulk Environment Transmission Finding");
    if ( mcp_startup_match_2(body) )
        mcp_startup_notice(c, RemMap::McpRuntimeEnvironmentEgress, "MCP044", "MCP Server Runtime Sends Environment Values Externally");
    if ( mcp_startup_match_3(body) )
        mcp_startup_notice(c, RemMap::ArtexNamedSteps, "ARTEX", "ARTEX Step-Marked Probes, Files, or Accounts");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_mcp_startup_detection || c$id$orig_h in mcp_startup_exempt_subnets )
        return;
    c$remmap_mcp_startup = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_mcp_startup )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_mcp_startup$content_type = to_lower(value);
    else if ( low == "cookie" && /artex_token=/ in value )
        c$remmap_mcp_startup$artex_cookie = T;
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_mcp_startup )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_mcp_startup$body| < 8192 )
            c$remmap_mcp_startup$body += data;
        }
    else
        {
        if ( |c$remmap_mcp_startup$response| < 8192 )
            c$remmap_mcp_startup$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_mcp_startup )
        return;
    local st = c$remmap_mcp_startup;
    if ( is_orig )
        {
        mcp_startup_body(c, st$body);
        }
    else
        {
        mcp_startup_body(c, st$response);
        delete c$remmap_mcp_startup;
        }
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_mcp_startup_detection || c$id$orig_h in mcp_startup_exempt_subnets )
        return;
    local path = split_string(unescaped_URI, /\?/)[0];
    if ( /^(\/[^\/]+)*\/(((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+))([.][A-Za-z0-9]{1,8})?(\/.*|[?].*)?$/ in path )
        mcp_startup_notice(c, RemMap::ArtexNamedSteps, "ARTEX", "ARTEX Step-Marked Probes, Files, or Accounts");
    }
