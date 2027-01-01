##! Detects RemMap findings for agent memory, payment authorization, identity, and runtime safeguards.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_memory_identity_findings_detection: bool = T &redef;
    const memory_identity_findings_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Instruction-Like Content in Stored Memory (MEM001).
        ## MITRE ATLAS: AML.T0080.000, AML.T0051. MITRE ATT&CK: T1565.001.
        Agent_MEM001_MemoryInstructionContent,
        ## Memory Entry Has No Provenance (MEM002).
        ## MITRE ATLAS: AML.T0080.000. MITRE ATT&CK: T1565.001.
        Agent_MEM002_MemoryMissingProvenance,
        ## Unverified Memory Entry (MEM003).
        ## MITRE ATLAS: AML.T0080.000, AML.T0070. MITRE ATT&CK: T1565.001.
        Agent_MEM003_MemoryUnverifiedEntry,
        ## Stale or Expired Memory Entry (MEM004).
        ## MITRE ATLAS: AML.T0080.000. MITRE ATT&CK: T1565.001.
        Agent_MEM004_MemoryStaleEntry,
        ## Memory Retention Is Missing or Unbounded (MEM005).
        ## MITRE ATLAS: AML.T0085.002. MITRE ATT&CK: T1005.
        Agent_MEM005_MemoryUnboundedRetention,
        ## Shared Memory Has No Isolation Boundary (MEM006).
        ## MITRE ATLAS: AML.T0085.002, AML.T0085.000. MITRE ATT&CK: T1005.
        Agent_MEM006_MemorySharedWithoutIsolation,
        ## Retrieved Content Persisted Without Review (MEM007).
        ## MITRE ATLAS: AML.T0070, AML.T0080.000. MITRE ATT&CK: T1565.001.
        Agent_MEM007_MemoryUnreviewedRetrievalWriteback,
        ## Agent With Destructive Tools Has No Kill Switch (GRD011).
        ## MITRE ATLAS: AML.T0053, AML.T0081. MITRE ATT&CK: T1059.
        Agent_GRD011_DestructiveToolsNoKillSwitch,
        ## Agent With Destructive Tools Has No Circuit Breaker (GRD012).
        ## MITRE ATLAS: AML.T0034.002, AML.T0053. MITRE ATT&CK: T1499.
        Agent_GRD012_DestructiveToolsNoCircuitBreaker,
        ## Destructive Agent Tool Does Not Require Approval (GRD013).
        ## MITRE ATLAS: AML.T0053, AML.T0101. MITRE ATT&CK: T1059.
        Agent_GRD013_DestructiveToolsNoApproval,
        ## Shared Service Credential Across Agents or MCP Servers (NHI001).
        ## MITRE ATLAS: AML.T0012, AML.T0083. MITRE ATT&CK: T1078.
        Agent_NHI001_SharedServiceCredential,
        ## Agent Token Delegation Without Audience or Scope Restriction (NHI002).
        ## MITRE ATLAS: AML.T0091.000. MITRE ATT&CK: T1550.001.
        Agent_NHI002_UnrestrictedTokenDelegation,
        ## Non-Expiring or Long-Lived Agent Token (NHI003).
        ## MITRE ATLAS: AML.T0091.000, AML.T0055. MITRE ATT&CK: T1550.001.
        Agent_NHI003_LongLivedToken,
        ## Claimed Agent Identity Has No Verifiable Signature (NHI004).
        ## MITRE ATLAS: AML.T0073. MITRE ATT&CK: T1036.
        Agent_NHI004_IdentityWithoutSignature,
        ## Subagent Inherits Full Parent Credentials (NHI005).
        ## MITRE ATLAS: AML.T0083, AML.T0012. MITRE ATT&CK: T1078.
        Agent_NHI005_SubagentInheritsParentCredentials,
        ## Agent Payment Flow Has No Spending Limit (PAY001).
        ## MITRE ATLAS: AML.T0053, AML.T0034.002. MITRE ATT&CK: T1657.
        Agent_PAY001_PaymentNoSpendingLimit,
        ## Agent Payments Bypass Human Approval (PAY002).
        ## MITRE ATLAS: AML.T0053, AML.T0081. MITRE ATT&CK: T1657.
        Agent_PAY002_PaymentApprovalBypass,
        ## Payment Signing Secret Exposed to Agent Context (PAY003).
        ## MITRE ATLAS: AML.T0055, AML.T0083. MITRE ATT&CK: T1552.
        Agent_PAY003_PaymentSigningSecretExposure,
        ## Payment Recipient Is Not Pinned (PAY004).
        ## MITRE ATLAS: AML.T0053, AML.T0051. MITRE ATT&CK: T1657.
        Agent_PAY004_PaymentUnpinnedRecipient,
        ## Agent Payments Lack Network or Asset Restrictions (PAY005).
        ## MITRE ATLAS: AML.T0053. MITRE ATT&CK: T1657.
        Agent_PAY005_PaymentUnrestrictedNetworkAsset,
        ## Repeated Identical Paid Tool Calls (PAY006).
        ## MITRE ATLAS: AML.T0034.002, AML.T0053. MITRE ATT&CK: T1499.
        Agent_PAY006_PaymentRepeatedPaidCalls,
    };
}

type MemoryIdentityFindingsState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_memory_identity_findings: MemoryIdentityFindingsState &optional;
};

function memory_identity_findings_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM006)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM006)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM006)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM006)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM007)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MEM007)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM007\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MEM007\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM007)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MEM007)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_7(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD011)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD011)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD011\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD011\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD011)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD011)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_8(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD012)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD012)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD012\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD012\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD012)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD012)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_9(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD013)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(GRD013)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD013\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"GRD013\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD013)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(GRD013)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_10(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_11(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_12(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_13(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_14(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(NHI005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"NHI005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(NHI005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_15(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY001)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY001)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY001\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY001)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY001)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_16(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY002)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY002)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY002\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY002)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY002)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_17(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY003)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY003)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY003\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY003)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY003)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_18(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY004)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY004)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY004\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY004)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY004)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_19(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY005)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY005)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY005\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY005)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY005)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_match_20(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY006)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(PAY006)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"PAY006\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY006)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(PAY006)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function memory_identity_findings_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function memory_identity_findings_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && memory_identity_findings_match_0(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM001_MemoryInstructionContent, "MEM001", "Instruction-Like Content in Stored Memory");
    if ( ! baselined && memory_identity_findings_match_1(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM002_MemoryMissingProvenance, "MEM002", "Memory Entry Has No Provenance");
    if ( ! baselined && memory_identity_findings_match_2(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM003_MemoryUnverifiedEntry, "MEM003", "Unverified Memory Entry");
    if ( ! baselined && memory_identity_findings_match_3(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM004_MemoryStaleEntry, "MEM004", "Stale or Expired Memory Entry");
    if ( ! baselined && memory_identity_findings_match_4(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM005_MemoryUnboundedRetention, "MEM005", "Memory Retention Is Missing or Unbounded");
    if ( ! baselined && memory_identity_findings_match_5(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM006_MemorySharedWithoutIsolation, "MEM006", "Shared Memory Has No Isolation Boundary");
    if ( ! baselined && memory_identity_findings_match_6(body) )
        memory_identity_findings_notice(c, RemMap::Agent_MEM007_MemoryUnreviewedRetrievalWriteback, "MEM007", "Retrieved Content Persisted Without Review");
    if ( ! baselined && memory_identity_findings_match_7(body) )
        memory_identity_findings_notice(c, RemMap::Agent_GRD011_DestructiveToolsNoKillSwitch, "GRD011", "Agent With Destructive Tools Has No Kill Switch");
    if ( ! baselined && memory_identity_findings_match_8(body) )
        memory_identity_findings_notice(c, RemMap::Agent_GRD012_DestructiveToolsNoCircuitBreaker, "GRD012", "Agent With Destructive Tools Has No Circuit Breaker");
    if ( ! baselined && memory_identity_findings_match_9(body) )
        memory_identity_findings_notice(c, RemMap::Agent_GRD013_DestructiveToolsNoApproval, "GRD013", "Destructive Agent Tool Does Not Require Approval");
    if ( ! baselined && memory_identity_findings_match_10(body) )
        memory_identity_findings_notice(c, RemMap::Agent_NHI001_SharedServiceCredential, "NHI001", "Shared Service Credential Across Agents or MCP Servers");
    if ( ! baselined && memory_identity_findings_match_11(body) )
        memory_identity_findings_notice(c, RemMap::Agent_NHI002_UnrestrictedTokenDelegation, "NHI002", "Agent Token Delegation Without Audience or Scope Restriction");
    if ( ! baselined && memory_identity_findings_match_12(body) )
        memory_identity_findings_notice(c, RemMap::Agent_NHI003_LongLivedToken, "NHI003", "Non-Expiring or Long-Lived Agent Token");
    if ( ! baselined && memory_identity_findings_match_13(body) )
        memory_identity_findings_notice(c, RemMap::Agent_NHI004_IdentityWithoutSignature, "NHI004", "Claimed Agent Identity Has No Verifiable Signature");
    if ( ! baselined && memory_identity_findings_match_14(body) )
        memory_identity_findings_notice(c, RemMap::Agent_NHI005_SubagentInheritsParentCredentials, "NHI005", "Subagent Inherits Full Parent Credentials");
    if ( ! baselined && memory_identity_findings_match_15(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY001_PaymentNoSpendingLimit, "PAY001", "Agent Payment Flow Has No Spending Limit");
    if ( ! baselined && memory_identity_findings_match_16(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY002_PaymentApprovalBypass, "PAY002", "Agent Payments Bypass Human Approval");
    if ( ! baselined && memory_identity_findings_match_17(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY003_PaymentSigningSecretExposure, "PAY003", "Payment Signing Secret Exposed to Agent Context");
    if ( ! baselined && memory_identity_findings_match_18(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY004_PaymentUnpinnedRecipient, "PAY004", "Payment Recipient Is Not Pinned");
    if ( ! baselined && memory_identity_findings_match_19(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY005_PaymentUnrestrictedNetworkAsset, "PAY005", "Agent Payments Lack Network or Asset Restrictions");
    if ( ! baselined && memory_identity_findings_match_20(body) )
        memory_identity_findings_notice(c, RemMap::Agent_PAY006_PaymentRepeatedPaidCalls, "PAY006", "Repeated Identical Paid Tool Calls");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_memory_identity_findings_detection || c$id$orig_h in memory_identity_findings_exempt_subnets )
        return;
    c$remmap_memory_identity_findings = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_memory_identity_findings )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_memory_identity_findings$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_memory_identity_findings )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_memory_identity_findings$body| < 8192 )
            c$remmap_memory_identity_findings$body += data;
        }
    else
        {
        if ( |c$remmap_memory_identity_findings$response| < 8192 )
            c$remmap_memory_identity_findings$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_memory_identity_findings )
        return;
    local st = c$remmap_memory_identity_findings;
    if ( is_orig )
        {
        memory_identity_findings_body(c, st$body);
        }
    else
        {
        memory_identity_findings_body(c, st$response);
        delete c$remmap_memory_identity_findings;
        }
    }
