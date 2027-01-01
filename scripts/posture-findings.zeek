##! Detects RemMap findings for coding-agent posture and runtime tool policies.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_posture_findings_detection: bool = T &redef;
    const posture_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Coding Agent Permission Mode Bypasses Approval (AGP001).
        ## MITRE ATLAS: AML.T0081, AML.T0050. MITRE ATT&CK: T1059.
        Agent_AGP001_CodingAgentApprovalBypass,
        ## Unrestricted Coding Agent Allowlist (AGP002).
        ## MITRE ATLAS: AML.T0081, AML.T0053. MITRE ATT&CK: T1059.
        Agent_AGP002_CodingAgentUnrestrictedAllowlist,
        ## Coding Agent Hook Executes Remote Code (AGP003).
        ## MITRE ATLAS: AML.T0081, AML.T0142. MITRE ATT&CK: T1546.
        Agent_AGP003_CodingAgentRemoteHook,
        ## Coding Agent Grants Broad Workspace or Tool Trust (AGP004).
        ## MITRE ATLAS: AML.T0010.005, AML.T0081. MITRE ATT&CK: T1195.002.
        Agent_AGP004_CodingAgentBroadTrust,
        ## Coding Agent Settings Weaken Runtime Safeguards (AGP005).
        ## MITRE ATLAS: AML.T0081, AML.T0154. MITRE ATT&CK: T1685.
        Agent_AGP005_CodingAgentWeakenedSafeguards,
        ## Unmasked Sensitive Data in Recorded Tool or Configuration (TRC030).
        ## MITRE ATLAS: AML.T0055, AML.T0086. MITRE ATT&CK: T1552.001.
        Agent_TRC030_TraceUnmaskedSensitiveData,
        ## Agent Granted Tools Not Used in Recorded Traces (TRC031).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1078.
        Agent_TRC031_TraceUnusedToolGrants,
        ## Agent Middleware Denied Tool Operation (MW001).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1059.
        Agent_MW001_MiddlewareToolOperationDenied,
        ## Agent Middleware Audit Warning for Tool Operation (MW002).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1059.
        Agent_MW002_MiddlewareToolPolicyWarning,
    };
}

type PostureFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_posture_findings: PostureFindingsState &optional;
};

function posture_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(AGP005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"AGP005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(AGP005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC030)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC030)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC030\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC030\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC030)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC030)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC031)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC031)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC031\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC031\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC031)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC031)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_7(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"verdict\"[ \t]*:[ \t]*\"deny\"/ in body )
        return T;
    if ( /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body && /\"middleware\"[ \t]*:[ \t]*\{[^{}]*\"verdict\"[ \t]*:[ \t]*\"(deny)\"/ in body )
        return T;
    return F;
    }

function posture_findings_match_8(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"verdict\"[ \t]*:[ \t]*\"warn\"/ in body )
        return T;
    if ( /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body && /\"middleware\"[ \t]*:[ \t]*\{[^{}]*\"verdict\"[ \t]*:[ \t]*\"(warn)\"/ in body )
        return T;
    return F;
    }

function posture_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function posture_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && posture_findings_match_0(body) )
        posture_findings_notice(c, RemMap::Agent_AGP001_CodingAgentApprovalBypass, "AGP001", "Coding Agent Permission Mode Bypasses Approval");
    if ( ! baselined && posture_findings_match_1(body) )
        posture_findings_notice(c, RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist, "AGP002", "Unrestricted Coding Agent Allowlist");
    if ( ! baselined && posture_findings_match_2(body) )
        posture_findings_notice(c, RemMap::Agent_AGP003_CodingAgentRemoteHook, "AGP003", "Coding Agent Hook Executes Remote Code");
    if ( ! baselined && posture_findings_match_3(body) )
        posture_findings_notice(c, RemMap::Agent_AGP004_CodingAgentBroadTrust, "AGP004", "Coding Agent Grants Broad Workspace or Tool Trust");
    if ( ! baselined && posture_findings_match_4(body) )
        posture_findings_notice(c, RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards, "AGP005", "Coding Agent Settings Weaken Runtime Safeguards");
    if ( ! baselined && posture_findings_match_5(body) )
        posture_findings_notice(c, RemMap::Agent_TRC030_TraceUnmaskedSensitiveData, "TRC030", "Unmasked Sensitive Data in Recorded Tool or Configuration");
    if ( ! baselined && posture_findings_match_6(body) )
        posture_findings_notice(c, RemMap::Agent_TRC031_TraceUnusedToolGrants, "TRC031", "Agent Granted Tools Not Used in Recorded Traces");
    if ( ! baselined && posture_findings_match_7(body) )
        posture_findings_notice(c, RemMap::Agent_MW001_MiddlewareToolOperationDenied, "MW001", "Agent Middleware Denied Tool Operation");
    if ( ! baselined && posture_findings_match_8(body) )
        posture_findings_notice(c, RemMap::Agent_MW002_MiddlewareToolPolicyWarning, "MW002", "Agent Middleware Audit Warning for Tool Operation");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_posture_findings_detection || c$id$orig_h in posture_findings_exempt_subnets )
        return;
    c$remmap_posture_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_posture_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_posture_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_posture_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_posture_findings$body| < 8192 )
            c$remmap_posture_findings$body += data;
        }
    else
        {
        if ( |c$remmap_posture_findings$response| < 8192 )
            c$remmap_posture_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_posture_findings )
        return;
    local st = c$remmap_posture_findings;
    if ( is_orig )
        {
        posture_findings_body(c, st$body);
        }
    else
        {
        posture_findings_body(c, st$response);
        delete c$remmap_posture_findings;
        }
    }

