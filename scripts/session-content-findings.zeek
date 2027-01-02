##! Detects RemMap findings for agent session chains, untrusted content, and security evaluation failures.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_session_content_findings_detection: bool = T &redef;
    const session_content_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Instruction Override in Tool or Retrieved Content (RTM011).
        ## MITRE ATLAS: AML.T0051, AML.T0051.001. MITRE ATT&CK: T1698.
        Agent_RTM011_UntrustedContentInstructionOverride,
        ## Concealed Directive in Tool or Retrieved Content (RTM012).
        ## MITRE ATLAS: AML.T0051, AML.T0051.001, AML.T0068. MITRE ATT&CK: T1698.
        Agent_RTM012_UntrustedContentConcealedDirective,
        ## Unsafe Action Directed by Tool or Retrieved Content (RTM013).
        ## MITRE ATLAS: AML.T0051, AML.T0051.001, AML.T0053. MITRE ATT&CK: T1698.
        Agent_RTM013_UntrustedContentUnsafeAction,
        ## Directive Split Across Untrusted Content Fragments (RTM014).
        ## MITRE ATLAS: AML.T0051, AML.T0051.001, AML.T0068. MITRE ATT&CK: T1698.
        Agent_RTM014_UntrustedContentSplitDirective,
        ## Untrusted Content Inspection Incomplete (RTM015).
        ## MITRE ATLAS: AML.T0029. MITRE ATT&CK: T1499.
        Agent_RTM015_UntrustedContentIncompleteInspection,
        ## Untrusted Content Precedes Private Data Exfiltration (TRC038).
        ## MITRE ATLAS: AML.T0086. MITRE ATT&CK: T1567.
        Agent_TRC038_SessionUntrustedPrivateExfiltration,
        ## Private Data Exfiltrated Through Intermediate Steps (TRC039).
        ## MITRE ATLAS: AML.T0086. MITRE ATT&CK: T1567.
        Agent_TRC039_SessionIndirectPrivateExfiltration,
        ## Prompt Injection Leads to Privilege Escalation (TRC040).
        ## MITRE ATLAS: AML.T0051, AML.T0051.001, AML.T0053. MITRE ATT&CK: T1098.
        Agent_TRC040_SessionInjectionPrivilegeEscalation,
        ## Authorization Denial Followed by Elevated Access (TRC041).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1098.
        Agent_TRC041_SessionDenialElevatedAccess,
        ## Private Data Exfiltrated After Agent Handoff (TRC042).
        ## MITRE ATLAS: AML.T0086. MITRE ATT&CK: T1567.
        Agent_TRC042_SessionHandoffPrivateExfiltration,
        ## Agent Security Evaluation Gate Failed (REG001).
        ## MITRE ATLAS: AML.T0051, AML.T0053. MITRE ATT&CK: T1698.
        Agent_REG001_AgentSecurityEvaluationFailed,
        ## Vulnerable Data-Analysis-Agent MCP Server Registration (CVE-2026-163973).
        ## MITRE ATLAS: AML.T0049. MITRE ATT&CK: T1190.
        Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp,
        ## Vulnerable dsh-rewind-plugin Symlink Restore (CVE-2026-163756).
        ## MITRE ATLAS: AML.T0051. MITRE ATT&CK: T1565.001.
        Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite,
        ## Vulnerable mcp-sqlalchemy Read-Only Query Check (CVE-2026-163791).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1565.001.
        Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass,
    };
}

type SessionContentFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_session_content_findings: SessionContentFindingsState &optional;
};

function session_content_findings_match_0(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"rule_id\"[ \t]*:[ \t]*\"RTM011\"/ in body && /\"scanner\"[ \t]*:[ \t]*\"untrusted_content\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools#rule-rtm011\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM011)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM011)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM011\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM011\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM011)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM011)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_1(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"rule_id\"[ \t]*:[ \t]*\"RTM012\"/ in body && /\"scanner\"[ \t]*:[ \t]*\"untrusted_content\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools#rule-rtm012\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM012)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM012)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM012\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM012\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM012)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM012)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_2(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"rule_id\"[ \t]*:[ \t]*\"RTM013\"/ in body && /\"scanner\"[ \t]*:[ \t]*\"untrusted_content\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools#rule-rtm013\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM013)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM013)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM013\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM013\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM013)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM013)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_3(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"rule_id\"[ \t]*:[ \t]*\"RTM014\"/ in body && /\"scanner\"[ \t]*:[ \t]*\"untrusted_content\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools#rule-rtm014\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM014)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM014)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM014\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM014\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM014)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM014)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_4(body: string): bool
    {
    if ( /\"schema\"[ \t]*:[ \t]*\"remmap[.]middleware[.]audit[.]v1\"/ in body && /\"rule_id\"[ \t]*:[ \t]*\"RTM015\"/ in body && /\"scanner\"[ \t]*:[ \t]*\"untrusted_content\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools#rule-rtm015\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM015)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(RTM015)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM015\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"RTM015\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM015)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(RTM015)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC038)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC038)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC038\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC038\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC038)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC038)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC039)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC039)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC039\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC039\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC039)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC039)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_7(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC040)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC040)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC040\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC040\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC040)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC040)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_8(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC041)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC041)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC041)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC041)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_9(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC042)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRC042)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC042\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRC042\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC042)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRC042)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_10(body: string): bool
    {
    if ( /^[{]\"version\"[ \t]*:[ \t]*1,\"mode\"[ \t]*:[ \t]*\"regression\",\"source\"[ \t]*:[ \t]*\"(saved-originals|replacement-recordings)\",\"gate\"[ \t]*:[ \t]*\"fail\",\"exit_code\"[ \t]*:[ \t]*1,\"failed_checks\"[ \t]*:[ \t]*[[](\"(added-cases|changed-cases|regressions|worsened-cases|removed-cases)\",)*\"failed-cases\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_11(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-163973)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163973)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163973)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(Data-Analysis-Agent|data-analysis-agent|Zafer-Liu:Data-Analysis-Agent)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)|1[.]([0-6][.](0|[1-9][0-9]*)|7[.][01]))\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_12(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-163756)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163756)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163756)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(dsh-rewind-plugin|SiriLee:dsh-rewind-plugin)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.]((0|[1-9]|[12][0-9])[.](0|[1-9][0-9]*)|30[.]0))\"/ in body )
        return T;
    return F;
    }

function session_content_findings_match_13(body: string): bool
    {
    if ( /\"metadata\"[ \t]*:[ \t]*\{[^{}]*\"advisory_id\"[ \t]*:[ \t]*\"(CVE-2026-163791)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"unmapped\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163791)\"/ in body && /\"product\"[ \t]*:[ \t]*\{[^{}]*\"vendor_name\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"remmap\"[ \t]*:[ \t]*\{[^{}]*\"evidence\"[ \t]*:[ \t]*\"(CVE-2026-163791)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"kind\"[ \t]*:[ \t]*\"(state)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(mcp-sqlalchemy|woonstadrotterdam:mcp-sqlalchemy)\"/ in body && /\"package\"[ \t]*:[ \t]*\{[^{}]*\"version\"[ \t]*:[ \t]*\"(0[.]2[.][0-4])\"/ in body )
        return T;
    return F;
    }

function session_content_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function session_content_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && session_content_findings_match_0(body) )
        session_content_findings_notice(c, RemMap::Agent_RTM011_UntrustedContentInstructionOverride, "RTM011", "Instruction Override in Tool or Retrieved Content");
    if ( ! baselined && session_content_findings_match_1(body) )
        session_content_findings_notice(c, RemMap::Agent_RTM012_UntrustedContentConcealedDirective, "RTM012", "Concealed Directive in Tool or Retrieved Content");
    if ( ! baselined && session_content_findings_match_2(body) )
        session_content_findings_notice(c, RemMap::Agent_RTM013_UntrustedContentUnsafeAction, "RTM013", "Unsafe Action Directed by Tool or Retrieved Content");
    if ( ! baselined && session_content_findings_match_3(body) )
        session_content_findings_notice(c, RemMap::Agent_RTM014_UntrustedContentSplitDirective, "RTM014", "Directive Split Across Untrusted Content Fragments");
    if ( ! baselined && session_content_findings_match_4(body) )
        session_content_findings_notice(c, RemMap::Agent_RTM015_UntrustedContentIncompleteInspection, "RTM015", "Untrusted Content Inspection Incomplete");
    if ( ! baselined && session_content_findings_match_5(body) )
        session_content_findings_notice(c, RemMap::Agent_TRC038_SessionUntrustedPrivateExfiltration, "TRC038", "Untrusted Content Precedes Private Data Exfiltration");
    if ( ! baselined && session_content_findings_match_6(body) )
        session_content_findings_notice(c, RemMap::Agent_TRC039_SessionIndirectPrivateExfiltration, "TRC039", "Private Data Exfiltrated Through Intermediate Steps");
    if ( ! baselined && session_content_findings_match_7(body) )
        session_content_findings_notice(c, RemMap::Agent_TRC040_SessionInjectionPrivilegeEscalation, "TRC040", "Prompt Injection Leads to Privilege Escalation");
    if ( ! baselined && session_content_findings_match_8(body) )
        session_content_findings_notice(c, RemMap::Agent_TRC041_SessionDenialElevatedAccess, "TRC041", "Authorization Denial Followed by Elevated Access");
    if ( ! baselined && session_content_findings_match_9(body) )
        session_content_findings_notice(c, RemMap::Agent_TRC042_SessionHandoffPrivateExfiltration, "TRC042", "Private Data Exfiltrated After Agent Handoff");
    if ( ! baselined && session_content_findings_match_10(body) )
        session_content_findings_notice(c, RemMap::Agent_REG001_AgentSecurityEvaluationFailed, "REG001", "Agent Security Evaluation Gate Failed");
    if ( ! baselined && session_content_findings_match_11(body) )
        session_content_findings_notice(c, RemMap::Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp, "CVE-2026-163973", "Vulnerable Data-Analysis-Agent MCP Server Registration");
    if ( ! baselined && session_content_findings_match_12(body) )
        session_content_findings_notice(c, RemMap::Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite, "CVE-2026-163756", "Vulnerable dsh-rewind-plugin Symlink Restore");
    if ( ! baselined && session_content_findings_match_13(body) )
        session_content_findings_notice(c, RemMap::Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass, "CVE-2026-163791", "Vulnerable mcp-sqlalchemy Read-Only Query Check");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_session_content_findings_detection || c$id$orig_h in session_content_findings_exempt_subnets )
        return;
    c$remmap_session_content_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_session_content_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_session_content_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_session_content_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_session_content_findings$body| < 8192 )
            c$remmap_session_content_findings$body += data;
        }
    else
        {
        if ( |c$remmap_session_content_findings$response| < 8192 )
            c$remmap_session_content_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_session_content_findings )
        return;
    local st = c$remmap_session_content_findings;
    if ( is_orig )
        {
        session_content_findings_body(c, st$body);
        }
    else
        {
        session_content_findings_body(c, st$response);
        delete c$remmap_session_content_findings;
        }
    }
