##! Detects RemMap findings for AI cost anomalies and uncontrolled spending.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_cost_anomaly_findings_detection: bool = T &redef;
    const cost_anomaly_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## AI Spending Spike Above Session Baseline (TRC032).
        ## MITRE ATLAS: AML.T0034, AML.T0034.002. MITRE ATT&CK: T1499.
        Agent_TRC032_CostSpendingSpike,
        ## Expensive AI Calls Repeat Without Progress (TRC033).
        ## MITRE ATLAS: AML.T0034.002. MITRE ATT&CK: T1499.
        Agent_TRC033_CostRepeatedCallsNoProgress,
        ## Unbounded AI Model or Tool Fan-Out (TRC034).
        ## MITRE ATLAS: AML.T0034.002, AML.T0029. MITRE ATT&CK: T1499.
        Agent_TRC034_CostUnboundedFanout,
        ## Untrusted Input Controls AI Spending (TRC035).
        ## MITRE ATLAS: AML.T0034, AML.T0034.001. MITRE ATT&CK: T1499.
        Agent_TRC035_CostUntrustedSpendingControl,
        ## AI Token Amplification Across Linked Calls (TRC037).
        ## MITRE ATLAS: AML.T0034.002. MITRE ATT&CK: T1499.
        Agent_TRC037_CostTokenAmplification,
    };
}

type CostAnomalyFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_cost_anomaly_findings: CostAnomalyFindingsState &optional;
};

function cost_anomaly_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC032)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC032)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC032\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC032\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC032)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC032)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function cost_anomaly_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC033)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC033)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC033\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC033\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC033)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC033)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function cost_anomaly_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC034)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC034)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC034\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC034\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC034)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC034)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function cost_anomaly_findings_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC035)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC035)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC035\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC035\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC035)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC035)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function cost_anomaly_findings_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC037)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC037)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC037\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC037\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC037)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC037)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function cost_anomaly_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function cost_anomaly_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && cost_anomaly_findings_match_0(body) )
        cost_anomaly_findings_notice(c, RemMap::Agent_TRC032_CostSpendingSpike, "TRC032", "AI Spending Spike Above Session Baseline");
    if ( ! baselined && cost_anomaly_findings_match_1(body) )
        cost_anomaly_findings_notice(c, RemMap::Agent_TRC033_CostRepeatedCallsNoProgress, "TRC033", "Expensive AI Calls Repeat Without Progress");
    if ( ! baselined && cost_anomaly_findings_match_2(body) )
        cost_anomaly_findings_notice(c, RemMap::Agent_TRC034_CostUnboundedFanout, "TRC034", "Unbounded AI Model or Tool Fan-Out");
    if ( ! baselined && cost_anomaly_findings_match_3(body) )
        cost_anomaly_findings_notice(c, RemMap::Agent_TRC035_CostUntrustedSpendingControl, "TRC035", "Untrusted Input Controls AI Spending");
    if ( ! baselined && cost_anomaly_findings_match_4(body) )
        cost_anomaly_findings_notice(c, RemMap::Agent_TRC037_CostTokenAmplification, "TRC037", "AI Token Amplification Across Linked Calls");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_cost_anomaly_findings_detection || c$id$orig_h in cost_anomaly_findings_exempt_subnets )
        return;
    c$remmap_cost_anomaly_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_cost_anomaly_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_cost_anomaly_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_cost_anomaly_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_cost_anomaly_findings$body| < 8192 )
            c$remmap_cost_anomaly_findings$body += data;
        }
    else
        {
        if ( |c$remmap_cost_anomaly_findings$response| < 8192 )
            c$remmap_cost_anomaly_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_cost_anomaly_findings )
        return;
    local st = c$remmap_cost_anomaly_findings;
    if ( is_orig )
        {
        cost_anomaly_findings_body(c, st$body);
        }
    else
        {
        cost_anomaly_findings_body(c, st$response);
        delete c$remmap_cost_anomaly_findings;
        }
    }
