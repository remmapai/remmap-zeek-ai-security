##! Agent security detections for RemMap findings and observable MCP, A2A,
##! browser-control, and model requests. Only unencrypted HTTP is inspected.

@load base/protocols/http
@load ./main

module RemMap;

export {
    ## Enable agent security and threat-feed MCP tool call detections.
    const enable_agent_security_detection: bool = T &redef;

    ## Sources exempt from agent security detections.
    const agent_security_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## MCP Credentials in Configuration or Launch Arguments.
        ## MITRE ATLAS: AML.T0083, AML.T0055. MITRE ATT&CK: T1552.001.
        MCP_Launch_Credentials,
        ## MCP Remote Browser Control.
        ## MITRE ATLAS: AML.T0053, AML.T0156. MITRE ATT&CK: T1021.
        MCP_Remote_Browser_Control,
        ## MCP Lethal Trifecta.
        ## MITRE ATLAS: AML.T0086, AML.T0051.001. MITRE ATT&CK: T1567.
        MCP_Lethal_Trifecta,
        ## Email-to-Agent Pipeline Security Risks.
        ## MITRE ATLAS: AML.T0051.001, AML.T0052.000. MITRE ATT&CK: T1190.
        A2A_Email_Agent_Risk,
        ## Unverified AI Agent Identity Grants.
        ## MITRE ATLAS: AML.T0073, AML.T0012. MITRE ATT&CK: T1556, T1078.
        A2A_Unverified_Agent_Identity,
        ## Overprivileged Review-Only Subagent.
        ## MITRE ATLAS: AML.T0053, AML.T0081. MITRE ATT&CK: T1059, T1098.
        A2A_Review_Subagent_Privileges,
        ## Risky Agent Tool Calls Reported in Threat Feed.
        ## MITRE ATLAS: AML.T0053, AML.T0102. MITRE ATT&CK: T1059.
        MCP_Risky_Tool_Invocation,
    };
}

type AgentSecurityRequest: record {
    uri: string &default="";
    body: string &default="";
    response: string &default="";
    identity: bool &default=F;
    signature: bool &default=F;
    signature_input: bool &default=F;
    mcp_header: bool &default=F;
};

type AgentCapabilityState: record {
    started: time;
    saw_private: bool &default=F;
    saw_untrusted: bool &default=F;
    saw_outbound: bool &default=F;
    alerted: bool &default=F;
};

redef record connection += {
    remmap_agent_security: AgentSecurityRequest &optional;
};

global agent_capability_tracker: table[addr] of AgentCapabilityState &create_expire=10 mins;

const agent_remmap_marker = /https:\/\/remmap\.com\/tools#rule-|\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"|\"scanner_vendor\"[ \t]*:[ \t]*\"RemMap\"|\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"remmap(\.watch)?\"/;
const agent_mcp_uri = /^\/(v[0-9]+\/)?(mcp|sse)(\/|\?|$)/;
const agent_a2a_uri = /^\/(v[0-9]+\/)?a2a(\/|\?|$)/;
const agent_uri_credentials = /[?&](token|access_token|api_key|apikey|api-key|auth_token|refresh_token|client_secret|password|secret)=[A-Za-z0-9._~-]{8,}/;
const agent_cdp_uri = /^\/devtools\/(browser|page)\/[A-Za-z0-9_-]+/;
const agent_tool_call = /\"method\"[ \t]*:[ \t]*\"tools\/call\"/;
const agent_jsonrpc = /\"jsonrpc\"/;
const agent_risky_tool = /\"name\"[ \t]*:[ \t]*\"(browser_run_code_unsafe|shell_send)\"/;
const agent_tool_name = /\"params\"[ \t]*:[ \t]*\{[ \t]*\"name\"[ \t]*:[ \t]*\"[A-Za-z0-9_-]+\"/;
const agent_private_tool = /\"(read_file|read_text_file|read_multiple_files|read_email|read_emails|get_email|gmail_read_email|query_database|read_database|get_secret|get_secrets)\"/;
const agent_untrusted_tool = /\"(read_email|read_emails|get_email|gmail_read_email|fetch|web_fetch|fetch_url|browser_navigate|web_search|get_issue)\"/;
const agent_outbound_tool = /\"(http_post|http_put|http_request|send_webhook|send_email|forward_email|reply_to_email|gmail_send_email|slack_post_message|bash|execute_command)\"/;
const agent_llm_uri = /^\/((v[0-9]+\/(chat\/completions|responses|messages))|api\/chat)(\?|$)/;
const agent_email_from = /From:[ ]+[^\r\n]*@/;
const agent_email_subject = /Subject:[ ]+/;
const agent_untrusted_delimiter = /(untrusted_content|untrusted-content|untrusted_email|<untrusted)/;
const agent_review_role = /(review-only subagent|review-only agent|read-only reviewer|read-only review agent)/;
const agent_review_privileged = /\"name\"[ \t]*:[ \t]*\"(Bash|bash|shell|execute_command|WebFetch|web_fetch|Task)\"/;
const agent_tools_key = /\"tools\"[ \t]*:/;
const agent_finding_mcp_launch_credentials = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(MCP001)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(MCP001)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP001)\"/;
const agent_finding_mcp_remote_browser_control = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(MCP032)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(MCP032)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP032)\"/;
const agent_finding_mcp_lethal_trifecta = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(MCP033)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(MCP033)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP033)\"/;
const agent_finding_email_to_agent = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(A2A025|A2A026|A2A027)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(A2A025|A2A026|A2A027)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(A2A025|A2A026|A2A027)\"/;
const agent_finding_unverified_agent_identity = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(A2A028)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(A2A028)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(A2A028)\"/;
const agent_finding_review_subagent_privileges = /\"(rule_id|ruleId)\"[ \t]*:[ \t]*\"(A2A029)\"|\"(analytic|finding_info)\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"(A2A029)\"|\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(A2A029)\"/;

function agent_security_notice(c: connection, note_type: Notice::Type, label: string, detail: string)
    {
    NOTICE([
        $note=note_type,
        $conn=c,
        $msg=fmt("%s: %s (%s -> %s)", label, detail, c$id$orig_h, c$id$resp_h),
        $sub="Agent Security",
        $identifier=cat(c$id$orig_h, c$id$resp_h, label),
        $suppress_for=5 mins,
    ]);
    }

function agent_security_report(c: connection, body: string)
    {
    if ( agent_remmap_marker !in body )
        return;
    if ( agent_finding_mcp_launch_credentials in body )
        agent_security_notice(c, RemMap::MCP_Launch_Credentials, "MCP001", "RemMap finding observed in unencrypted HTTP");
    if ( agent_finding_mcp_remote_browser_control in body )
        agent_security_notice(c, RemMap::MCP_Remote_Browser_Control, "MCP032", "RemMap finding observed in unencrypted HTTP");
    if ( agent_finding_mcp_lethal_trifecta in body )
        agent_security_notice(c, RemMap::MCP_Lethal_Trifecta, "MCP033", "RemMap finding observed in unencrypted HTTP");
    if ( agent_finding_email_to_agent in body )
        agent_security_notice(c, RemMap::A2A_Email_Agent_Risk, "A2A025, A2A026, A2A027", "RemMap finding observed in unencrypted HTTP");
    if ( agent_finding_unverified_agent_identity in body )
        agent_security_notice(c, RemMap::A2A_Unverified_Agent_Identity, "A2A028", "RemMap finding observed in unencrypted HTTP");
    if ( agent_finding_review_subagent_privileges in body )
        agent_security_notice(c, RemMap::A2A_Review_Subagent_Privileges, "A2A029", "RemMap finding observed in unencrypted HTTP");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_agent_security_detection || c$id$orig_h in agent_security_exempt_subnets )
        return;
    c$remmap_agent_security = [$uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_agent_security )
        return;
    local low = to_lower(name);
    if ( low == "signature-agent" || /^x-agent-/ in low )
        c$remmap_agent_security$identity = T;
    else if ( low == "signature" && value != "" )
        c$remmap_agent_security$signature = T;
    else if ( low == "signature-input" && value != "" )
        c$remmap_agent_security$signature_input = T;
    else if ( low == "mcp-protocol-version" || low == "mcp-session-id" )
        c$remmap_agent_security$mcp_header = T;
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_agent_security )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_agent_security$body| < 8192 )
            c$remmap_agent_security$body += data;
        }
    else
        {
        if ( |c$remmap_agent_security$response| < 8192 )
            c$remmap_agent_security$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_agent_security )
        return;
    if ( ! is_orig )
        {
        agent_security_report(c, c$remmap_agent_security$response);
        delete c$remmap_agent_security;
        return;
        }

    local st = c$remmap_agent_security;
    local body = st$body;
    agent_security_report(c, body);

    local is_mcp = st$mcp_header || agent_mcp_uri in st$uri;
    local is_a2a = agent_a2a_uri in st$uri;
    if ( is_mcp && agent_uri_credentials in to_lower(st$uri) )
        agent_security_notice(c, RemMap::MCP_Launch_Credentials, "MCP001", "MCP request URL contains a credential");

    if ( agent_cdp_uri in st$uri && c$id$resp_h !in 127.0.0.0/8 )
        agent_security_notice(c, RemMap::MCP_Remote_Browser_Control, "MCP032", "Non-loopback Chrome DevTools endpoint accessed");

    if ( (is_mcp || is_a2a) && st$identity && ! (st$signature && st$signature_input) )
        agent_security_notice(c, RemMap::A2A_Unverified_Agent_Identity, "A2A028", "MCP or A2A request asserts an agent identity without signature headers");

    if ( is_mcp && agent_tool_call in body )
        {
        local name = find_last(body, agent_tool_name);
        if ( name != "" )
            {
            local src = c$id$orig_h;
            local now = network_time();
            if ( src !in agent_capability_tracker || (now - agent_capability_tracker[src]$started) > 10 mins )
                agent_capability_tracker[src] = [$started=now];
            local cap = agent_capability_tracker[src];
            if ( agent_private_tool in name )
                cap$saw_private = T;
            if ( agent_untrusted_tool in name )
                cap$saw_untrusted = T;
            if ( agent_outbound_tool in name )
                cap$saw_outbound = T;
            if ( cap$saw_private && cap$saw_untrusted && cap$saw_outbound && ! cap$alerted )
                {
                agent_security_notice(c, RemMap::MCP_Lethal_Trifecta, "MCP033", "Client used private-data, untrusted-content, and outbound MCP tools within ten minutes");
                cap$alerted = T;
                }
            agent_capability_tracker[src] = cap;
            }
        }

    if ( is_mcp && agent_tool_call in body && agent_jsonrpc in body && agent_risky_tool in body )
        agent_security_notice(c, RemMap::MCP_Risky_Tool_Invocation, "CVE-2026-162819 and CVE-2026-162835", "Risky MCP tool invocation");

    if ( agent_llm_uri in st$uri )
        {
        if ( agent_email_from in body && agent_email_subject in body && agent_untrusted_delimiter !in body )
            agent_security_notice(c, RemMap::A2A_Email_Agent_Risk, "A2A025", "Model request contains email headers without an untrusted-content delimiter");
        if ( agent_review_role in to_lower(body) && agent_tools_key in body && agent_review_privileged in body )
            agent_security_notice(c, RemMap::A2A_Review_Subagent_Privileges, "A2A029", "Review-only model request offers privileged tools");
        }
    }
