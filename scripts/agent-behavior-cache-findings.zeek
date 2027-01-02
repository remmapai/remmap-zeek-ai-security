##! Detects RemMap findings for agent behavior deviations, LLM cache security, agent handoffs, self-improvement governance, and agent performance.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_agent_behavior_cache_findings_detection: bool = T &redef;
    const agent_behavior_cache_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Agent Uses Tool Outside Learned Behavior (BHV001).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1059.
        Agent_BHV001_BehaviorUnexpectedTool,
        ## Agent Contacts Destination Outside Learned Behavior (BHV002).
        ## MITRE ATLAS: AML.T0086. MITRE ATT&CK: T1567.
        Agent_BHV002_BehaviorUnexpectedDestination,
        ## Agent Write Action Outside Learned Behavior (BHV003).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1565.001.
        Agent_BHV003_BehaviorUnexpectedWrite,
        ## Agent Session Exceeds Learned Tool-Call Volume (BHV004).
        ## MITRE ATLAS: AML.T0034.002. MITRE ATT&CK: T1499.
        Agent_BHV004_BehaviorExcessiveToolCalls,
        ## Missing or Unsafe Semantic Cache Similarity Threshold (SMC002).
        ## MITRE ATLAS: AML.T0080. MITRE ATT&CK: T1565.001.
        Agent_SMC002_SemanticCacheUnsafeThreshold,
        ## LLM Cache Key Missing Context or Isolation Scope (SMC003).
        ## MITRE ATLAS: AML.T0085.002. MITRE ATT&CK: T1213.
        Agent_SMC003_CacheMissingIsolation,
        ## LLM Response Cache Without Expiration or Invalidation (SMC004).
        ## MITRE ATLAS: AML.T0080. MITRE ATT&CK: T1565.001.
        Agent_SMC004_CacheMissingExpiration,
        ## Secrets Stored in LLM Response Cache (SMC005).
        ## MITRE ATLAS: AML.T0055. MITRE ATT&CK: T1552.
        Agent_SMC005_CacheStoresSecrets,
        ## Tool Side Effects Stored in LLM Response Cache (SMC006).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1059.
        Agent_SMC006_CacheToolSideEffects,
        ## Agent Handoff or Shared Task Missing Signature (HND001).
        ## MITRE ATLAS: AML.T0118.001. MITRE ATT&CK: T1565.002.
        Agent_HND001_HandoffMissingSignature,
        ## Unverified or Insecure Agent Handoff Signature (HND002).
        ## MITRE ATLAS: AML.T0118.001. MITRE ATT&CK: T1565.002.
        Agent_HND002_HandoffUnverifiedSignature,
        ## Agent Handoff Missing Replay Protection (HND003).
        ## MITRE ATLAS: AML.T0118.001. MITRE ATT&CK: T1565.002.
        Agent_HND003_HandoffMissingReplayProtection,
        ## Agent Audit Log or Ledger Without Hash Chaining (HND004).
        ## MITRE ATLAS: AML.T0138, AML.T0154. MITRE ATT&CK: T1070.
        Agent_HND004_HandoffAuditLogWithoutChain,
        ## Agent Memory or Handoff Store Writable by Any Agent (HND005).
        ## MITRE ATLAS: AML.T0080.000, AML.T0118.000. MITRE ATT&CK: T1565.001.
        Agent_HND005_SharedAgentStoreUnrestrictedWrite,
        ## Unreviewed Agent Self-Modification (SLF001).
        ## MITRE ATLAS: AML.T0081. MITRE ATT&CK: T1195.002.
        Agent_SLF001_UnreviewedAgentSelfModification,
        ## Unbounded Agent Self-Improvement Loop (SLF002).
        ## MITRE ATLAS: AML.T0034.002. MITRE ATT&CK: T1499.
        Agent_SLF002_UnboundedAgentSelfImprovement,
        ## Agent Can Grant Itself Permissions (SLF003).
        ## MITRE ATLAS: AML.T0081, AML.T0155. MITRE ATT&CK: T1098.
        Agent_SLF003_SelfGrantedPermissions,
        ## Automatic Merge of Self-Generated Agent Changes (SLF004).
        ## MITRE ATLAS: AML.T0081, AML.T0119. MITRE ATT&CK: T1195.002.
        Agent_SLF004_AutomaticMergeAgentChanges,
        ## Independent Agent Tool Calls Executed Serially (TRJ001).
        Agent_TRJ001_SerialIndependentToolCalls,
        ## Cumulative Agent Latency Concentrated in One Operation (TRJ002).
        Agent_TRJ002_ConcentratedAgentLatency,
        ## Repeated Agent Failures with a Shared Cause (TRJ003).
        Agent_TRJ003_RepeatedAgentFailures,
        ## Unhandled Tool Error Forwarded to a Model (TRJ004).
        Agent_TRJ004_ForwardedUnhandledToolError,
        ## Tail Latency in Repeated Agent Operations (TRJ005).
        Agent_TRJ005_TailLatency,
        ## Configured Agent Fallback Did Not Trigger (TRJ006).
        Agent_TRJ006_FallbackNotTriggered,
        ## Full File Delivered After a Small Change (CTD001).
        Agent_CTD001_WholeFileAfterSmallChange,
        ## Unchanged File Repeatedly Delivered to Context (CTD002).
        Agent_CTD002_RepeatedUnchangedFileContext,
        ## Large File Delivered for a Localized Task (CTD003).
        Agent_CTD003_LargeFileForLocalizedTask,
        ## Coding Agent Configured to Always Deliver Whole Files (CTD004).
        Agent_CTD004_ConfiguredWholeFileContext,
    };
}

type AgentBehaviorCacheFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_agent_behavior_cache_findings: AgentBehaviorCacheFindingsState &optional;
};

function agent_behavior_cache_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(BHV004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"BHV004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(BHV004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_7(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_8(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC006)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SMC006)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SMC006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC006)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SMC006)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_9(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_10(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_11(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_12(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_13(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(HND005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"HND005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(HND005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_14(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_15(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_16(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_17(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(SLF004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"SLF004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(SLF004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_18(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_19(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_20(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_21(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_22(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_23(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ006)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(TRJ006)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"TRJ006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ006)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(TRJ006)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_24(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_25(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_26(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_match_27(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(CTD004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"CTD004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(CTD004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_behavior_cache_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function agent_behavior_cache_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && agent_behavior_cache_findings_match_0(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_BHV001_BehaviorUnexpectedTool, "BHV001", "Agent Uses Tool Outside Learned Behavior");
    if ( ! baselined && agent_behavior_cache_findings_match_1(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_BHV002_BehaviorUnexpectedDestination, "BHV002", "Agent Contacts Destination Outside Learned Behavior");
    if ( ! baselined && agent_behavior_cache_findings_match_2(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_BHV003_BehaviorUnexpectedWrite, "BHV003", "Agent Write Action Outside Learned Behavior");
    if ( ! baselined && agent_behavior_cache_findings_match_3(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_BHV004_BehaviorExcessiveToolCalls, "BHV004", "Agent Session Exceeds Learned Tool-Call Volume");
    if ( ! baselined && agent_behavior_cache_findings_match_4(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SMC002_SemanticCacheUnsafeThreshold, "SMC002", "Missing or Unsafe Semantic Cache Similarity Threshold");
    if ( ! baselined && agent_behavior_cache_findings_match_5(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SMC003_CacheMissingIsolation, "SMC003", "LLM Cache Key Missing Context or Isolation Scope");
    if ( ! baselined && agent_behavior_cache_findings_match_6(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SMC004_CacheMissingExpiration, "SMC004", "LLM Response Cache Without Expiration or Invalidation");
    if ( ! baselined && agent_behavior_cache_findings_match_7(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SMC005_CacheStoresSecrets, "SMC005", "Secrets Stored in LLM Response Cache");
    if ( ! baselined && agent_behavior_cache_findings_match_8(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SMC006_CacheToolSideEffects, "SMC006", "Tool Side Effects Stored in LLM Response Cache");
    if ( ! baselined && agent_behavior_cache_findings_match_9(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_HND001_HandoffMissingSignature, "HND001", "Agent Handoff or Shared Task Missing Signature");
    if ( ! baselined && agent_behavior_cache_findings_match_10(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_HND002_HandoffUnverifiedSignature, "HND002", "Unverified or Insecure Agent Handoff Signature");
    if ( ! baselined && agent_behavior_cache_findings_match_11(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_HND003_HandoffMissingReplayProtection, "HND003", "Agent Handoff Missing Replay Protection");
    if ( ! baselined && agent_behavior_cache_findings_match_12(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_HND004_HandoffAuditLogWithoutChain, "HND004", "Agent Audit Log or Ledger Without Hash Chaining");
    if ( ! baselined && agent_behavior_cache_findings_match_13(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_HND005_SharedAgentStoreUnrestrictedWrite, "HND005", "Agent Memory or Handoff Store Writable by Any Agent");
    if ( ! baselined && agent_behavior_cache_findings_match_14(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SLF001_UnreviewedAgentSelfModification, "SLF001", "Unreviewed Agent Self-Modification");
    if ( ! baselined && agent_behavior_cache_findings_match_15(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SLF002_UnboundedAgentSelfImprovement, "SLF002", "Unbounded Agent Self-Improvement Loop");
    if ( ! baselined && agent_behavior_cache_findings_match_16(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SLF003_SelfGrantedPermissions, "SLF003", "Agent Can Grant Itself Permissions");
    if ( ! baselined && agent_behavior_cache_findings_match_17(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_SLF004_AutomaticMergeAgentChanges, "SLF004", "Automatic Merge of Self-Generated Agent Changes");
    if ( ! baselined && agent_behavior_cache_findings_match_18(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ001_SerialIndependentToolCalls, "TRJ001", "Independent Agent Tool Calls Executed Serially");
    if ( ! baselined && agent_behavior_cache_findings_match_19(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ002_ConcentratedAgentLatency, "TRJ002", "Cumulative Agent Latency Concentrated in One Operation");
    if ( ! baselined && agent_behavior_cache_findings_match_20(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ003_RepeatedAgentFailures, "TRJ003", "Repeated Agent Failures with a Shared Cause");
    if ( ! baselined && agent_behavior_cache_findings_match_21(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ004_ForwardedUnhandledToolError, "TRJ004", "Unhandled Tool Error Forwarded to a Model");
    if ( ! baselined && agent_behavior_cache_findings_match_22(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ005_TailLatency, "TRJ005", "Tail Latency in Repeated Agent Operations");
    if ( ! baselined && agent_behavior_cache_findings_match_23(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_TRJ006_FallbackNotTriggered, "TRJ006", "Configured Agent Fallback Did Not Trigger");
    if ( ! baselined && agent_behavior_cache_findings_match_24(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_CTD001_WholeFileAfterSmallChange, "CTD001", "Full File Delivered After a Small Change");
    if ( ! baselined && agent_behavior_cache_findings_match_25(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_CTD002_RepeatedUnchangedFileContext, "CTD002", "Unchanged File Repeatedly Delivered to Context");
    if ( ! baselined && agent_behavior_cache_findings_match_26(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_CTD003_LargeFileForLocalizedTask, "CTD003", "Large File Delivered for a Localized Task");
    if ( ! baselined && agent_behavior_cache_findings_match_27(body) )
        agent_behavior_cache_findings_notice(c, RemMap::Agent_CTD004_ConfiguredWholeFileContext, "CTD004", "Coding Agent Configured to Always Deliver Whole Files");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_agent_behavior_cache_findings_detection || c$id$orig_h in agent_behavior_cache_findings_exempt_subnets )
        return;
    c$remmap_agent_behavior_cache_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_agent_behavior_cache_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_agent_behavior_cache_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_agent_behavior_cache_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_agent_behavior_cache_findings$body| < 8192 )
            c$remmap_agent_behavior_cache_findings$body += data;
        }
    else
        {
        if ( |c$remmap_agent_behavior_cache_findings$response| < 8192 )
            c$remmap_agent_behavior_cache_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_agent_behavior_cache_findings )
        return;
    local st = c$remmap_agent_behavior_cache_findings;
    if ( is_orig )
        {
        agent_behavior_cache_findings_body(c, st$body);
        }
    else
        {
        agent_behavior_cache_findings_body(c, st$response);
        delete c$remmap_agent_behavior_cache_findings;
        }
    }
