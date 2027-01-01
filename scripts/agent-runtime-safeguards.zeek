##! Detects RemMap agent safeguard findings and corresponding runtime and threat-feed events.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_agent_runtime_detection: bool = T &redef;
    const agent_runtime_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## MCP Form Elicitation Requests Credentials (MCP034).
        ## MITRE ATLAS: AML.T0098, AML.T0052. MITRE ATT&CK: T1552, T1528.
        Agent_MCP034_McpCredentialElicitation,
        ## MCP Container Launched with Weakened Host Isolation (MCP035).
        ## MITRE ATLAS: AML.T0105, AML.T0132. MITRE ATT&CK: T1059, T1611.
        Agent_MCP035_McpContainerIsolation,
        ## MCP Server Returns Raw Subprocess Errors (MCP036).
        ## MITRE ATLAS: AML.T0098, AML.T0055. MITRE ATT&CK: T1552.
        Agent_MCP036_McpSubprocessErrorDisclosure,
        ## Agent Credential Exchange Follows HTTP Redirects (MCP037).
        ## MITRE ATLAS: AML.T0025. MITRE ATT&CK: T1552, T1550.001.
        Agent_MCP037_AgentCredentialRedirect,
        ## Untrusted External Content Stored in Agent Memory (MCP038).
        ## MITRE ATLAS: AML.T0080.000, AML.T0051.001. MITRE ATT&CK: T1195.002, T1565.001.
        Agent_MCP038_AgentMemoryUntrustedContent,
        ## LangChain Dangerous Deserialization Enabled (MCP039).
        ## MITRE ATLAS: AML.T0011.000, AML.T0148. MITRE ATT&CK: T1059, T1204.002.
        Agent_MCP039_LangchainDangerousLoading,
        ## LangGraph Checkpoint Serializer Enables Unrestricted Deserialization (MCP040).
        ## MITRE ATLAS: AML.T0011.000, AML.T0148. MITRE ATT&CK: T1059, T1203.
        Agent_MCP040_LanggraphCheckpointDeserialization,
        ## Agent Disables Approval for All Tool Calls (MCP041).
        ## MITRE ATLAS: AML.T0081, AML.T0053. MITRE ATT&CK: T1059, T1685.
        Agent_MCP041_AgentToolApprovalDisabled,
        ## Model Serving Runtime Enables Privileged Modes (MDL041).
        ## MITRE ATLAS: AML.T0132, AML.T0050. MITRE ATT&CK: T1059, T1190.
        Agent_MDL041_ModelServingPrivilegedRuntime,
        ## Model Serving Accepts Caller-Supplied Chat Templates (MDL042).
        ## MITRE ATLAS: AML.T0051.000, AML.T0049. MITRE ATT&CK: T1190.
        Agent_MDL042_ModelServingRequestTemplates,
        ## Pulumi MCP Server Loads Provider Schema (CVE-2026-82515).
        ## MITRE ATLAS: AML.T0010.005, AML.T0011.002. MITRE ATT&CK: T1059, T1195.001.
        PulumiMcpProviderSchema,
        ## Godot MCP Request Uses Path as Node Type (CVE-2026-161559).
        ## MITRE ATLAS: AML.T0050, AML.T0053. MITRE ATT&CK: T1059.
        GodotMcpScriptPath,
        ## Gmail MCP Attachment Filename Traversal (CVE-2026-161558).
        ## MITRE ATLAS: AML.T0053, AML.T0037. MITRE ATT&CK: T1059, T1083.
        GmailMcpAttachmentTraversal,
        ## ARTEX Text Plain MCP Server Registration (CVE-2026-147689).
        ## MITRE ATLAS: AML.T0081, AML.T0010.005. MITRE ATT&CK: T1190, T1195.001.
        ArtexTextPlainMcpRegistration,
        ## ARTEX Ask Operator Requests Sensitive File (CVE-2026-162806).
        ## MITRE ATLAS: AML.T0037, AML.T0053. MITRE ATT&CK: T1552, T1005.
        ArtexAskOperatorSensitiveFile,
        ## ARTEX LLM Model Request Redirected (CVE-2026-162840).
        ## MITRE ATLAS: AML.T0040. MITRE ATT&CK: T1552, T1557.
        ArtexLlmModelRedirect,
    };
}

type AgentRuntimeState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    artex_cookie: bool &default=F;
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_agent_runtime: AgentRuntimeState &optional;
};

function agent_runtime_match_0(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP034)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP034)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP034\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP034\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP034)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP034)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_1(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP035)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP035)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP035\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP035\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP035)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP035)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_2(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP036)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP036)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP036\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP036\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP036)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP036)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_3(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP037)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP037)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP037\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP037\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP037)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP037)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_4(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP038)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP038)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP038\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP038\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP038)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP038)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_5(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP039)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP039)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP039\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP039\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP039)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP039)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*langchain[^\"]*\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*allow_dangerous_deserialization=True[^\"]*\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_6(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP040)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP040)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP040\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP040\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP040)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP040)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*JsonPlusSerializer[^\"]*pickle_fallback=True[^\"]*\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*JsonPlusSerializer[^\"]*allowed_json_modules=True[^\"]*\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(langgraph)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(checkpoint_configuration)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"checkpoint_policy\"[ \t]*:[ \t]*\"(pickle_fallback|unrestricted_json_modules)\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_7(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP041)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MCP041)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MCP041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP041)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MCP041)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"(claude|[^\"]*\/claude) [^\"]*--permission-mode(=| )bypassPermissions( [^\"]*)?\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(claude-agent-sdk|openai-agents-sdk)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(agent_configuration)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"tool_approval\"[ \t]*:[ \t]*\"(disabled_for_all_tools)\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_8(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MDL041)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MDL041)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MDL041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MDL041\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MDL041)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MDL041)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*VLLM_ALLOW_RUNTIME_LORA_UPDATING=(true|True|TRUE|1|yes|Yes|YES)( [^\"]*)?\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*VLLM_SERVER_DEV_MODE=(true|True|TRUE|1|yes|Yes|YES)( [^\"]*)?\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*VLLM_ALLOW_INSECURE_SERIALIZATION=(true|True|TRUE|1|yes|Yes|YES)( [^\"]*)?\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_9(body: string): bool
    {
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MDL042)\"/ in body && /\"help_uri\"[ \t]*:[ \t]*\"https:\/\/remmap[.]com\/tools\#rule-[^\"]*\"/ in body )
        return T;
    if ( /\"rule_id\"[ \t]*:[ \t]*\"(MDL042)\"/ in body && /\"scanner_vendor\"[ \t]*:[ \t]*\"(RemMap)\"/ in body )
        return T;
    if ( /\"analytic\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MDL042\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"finding_info\"[ \t]*:[ \t]*\{[^{}]*\"uid\"[ \t]*:[ \t]*\"MDL042\"/ in body && /\"vendor_name\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MDL042)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"module\"[ \t]*:[ \t]*\"(remmap|remmap[.]watch)\"/ in body )
        return T;
    if ( /\"rule\"[ \t]*:[ \t]*\{[^{}]*\"id\"[ \t]*:[ \t]*\"(MDL042)\"/ in body && /\"vendor\"[ \t]*:[ \t]*\"RemMap\"/ in body )
        return T;
    if ( /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]* --trust[-_]request[-_]chat[-_]template(=(true|True|1))?( [^\"]*)?\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_10(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(pulumi-mcp-server)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(process_start|tool_call)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*package get-schema[^\"]*\"/ in body )
        return T;
    if ( /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"parent_service\"[ \t]*:[ \t]*\"(pulumi-mcp-server)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"pulumi package get-schema [^\"]*\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_11(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(godot-mcp)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(tool_call)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"godot_node_type\"[ \t]*:[ \t]*\"[^\"]*[\/.:][^\"]*\"/ in body )
        return T;
    if ( /\"jsonrpc\"[ \t]*:[ \t]*\"2[.]0\"/ in body && /\"method\"[ \t]*:[ \t]*\"tools\/call\"/ in body && /\"name\"[ \t]*:[ \t]*\"(add_node|create_scene)\"/ in body && /\"(nodeType|rootNodeType)\"[ \t]*:[ \t]*\"[^\"]*[\/.:][^\"]*\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_12(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(gmail-mcp-server)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(download_attachment)\"/ in body && /\"file\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"[^\"]*[\/\\][^\"]*\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_13(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(http_request)\"/ in body && /\"url\"[ \t]*:[ \t]*\{[^{}]*\"path\"[ \t]*:[ \t]*\"(\/api\/mcp)\"/ in body && /\"request\"[ \t]*:[ \t]*\{[^{}]*\"method\"[ \t]*:[ \t]*\"(POST)\"/ in body && /\"request\"[ \t]*:[ \t]*\{[^{}]*\"mime_type\"[ \t]*:[ \t]*\"(text\/plain)\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_14(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(ask_operator)\"/ in body && /\"file\"[ \t]*:[ \t]*\{[^{}]*\"path\"[ \t]*:[ \t]*\"([^\"]*\/)?(proc\/([0-9]+|self)\/environ|jwt[.]key)|\/proc\/([0-9]+|self)\/environ\"/ in body )
        return T;
    return F;
    }

function agent_runtime_match_15(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(llm_redirect)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"redirect_scope\"[ \t]*:[ \t]*\"(cross_origin)\"/ in body )
        return T;
    return F;
    }

function agent_runtime_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function agent_runtime_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( ! baselined && agent_runtime_match_0(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP034_McpCredentialElicitation, "MCP034", "MCP Form Elicitation Requests Credentials");
    if ( ! baselined && agent_runtime_match_1(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP035_McpContainerIsolation, "MCP035", "MCP Container Launched with Weakened Host Isolation");
    if ( ! baselined && agent_runtime_match_2(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP036_McpSubprocessErrorDisclosure, "MCP036", "MCP Server Returns Raw Subprocess Errors");
    if ( ! baselined && agent_runtime_match_3(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP037_AgentCredentialRedirect, "MCP037", "Agent Credential Exchange Follows HTTP Redirects");
    if ( ! baselined && agent_runtime_match_4(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP038_AgentMemoryUntrustedContent, "MCP038", "Untrusted External Content Stored in Agent Memory");
    if ( ! baselined && agent_runtime_match_5(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP039_LangchainDangerousLoading, "MCP039", "LangChain Dangerous Deserialization Enabled");
    if ( ! baselined && agent_runtime_match_6(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP040_LanggraphCheckpointDeserialization, "MCP040", "LangGraph Checkpoint Serializer Enables Unrestricted Deserialization");
    if ( ! baselined && agent_runtime_match_7(body) )
        agent_runtime_notice(c, RemMap::Agent_MCP041_AgentToolApprovalDisabled, "MCP041", "Agent Disables Approval for All Tool Calls");
    if ( ! baselined && agent_runtime_match_8(body) )
        agent_runtime_notice(c, RemMap::Agent_MDL041_ModelServingPrivilegedRuntime, "MDL041", "Model Serving Runtime Enables Privileged Modes");
    if ( ! baselined && agent_runtime_match_9(body) )
        agent_runtime_notice(c, RemMap::Agent_MDL042_ModelServingRequestTemplates, "MDL042", "Model Serving Accepts Caller-Supplied Chat Templates");
    if ( agent_runtime_match_10(body) )
        agent_runtime_notice(c, RemMap::PulumiMcpProviderSchema, "CVE-2026-82515", "Pulumi MCP Server Loads Provider Schema");
    if ( agent_runtime_match_11(body) )
        agent_runtime_notice(c, RemMap::GodotMcpScriptPath, "CVE-2026-161559", "Godot MCP Request Uses Path as Node Type");
    if ( agent_runtime_match_12(body) )
        agent_runtime_notice(c, RemMap::GmailMcpAttachmentTraversal, "CVE-2026-161558", "Gmail MCP Attachment Filename Traversal");
    if ( agent_runtime_match_13(body) )
        agent_runtime_notice(c, RemMap::ArtexTextPlainMcpRegistration, "CVE-2026-147689", "ARTEX Text Plain MCP Server Registration");
    if ( agent_runtime_match_14(body) )
        agent_runtime_notice(c, RemMap::ArtexAskOperatorSensitiveFile, "CVE-2026-162806", "ARTEX Ask Operator Requests Sensitive File");
    if ( agent_runtime_match_15(body) )
        agent_runtime_notice(c, RemMap::ArtexLlmModelRedirect, "CVE-2026-162840", "ARTEX LLM Model Request Redirected");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_agent_runtime_detection || c$id$orig_h in agent_runtime_exempt_subnets )
        return;
    c$remmap_agent_runtime = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_agent_runtime )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_agent_runtime$content_type = to_lower(value);
    else if ( low == "cookie" && /artex_token=/ in value )
        c$remmap_agent_runtime$artex_cookie = T;
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_agent_runtime )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_agent_runtime$body| < 8192 )
            c$remmap_agent_runtime$body += data;
        }
    else
        {
        if ( |c$remmap_agent_runtime$response| < 8192 )
            c$remmap_agent_runtime$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_agent_runtime )
        return;
    local st = c$remmap_agent_runtime;
    if ( is_orig )
        {
        agent_runtime_body(c, st$body);
        if ( st$method == "POST" && /^\/api\/mcp([?].*)?$/ in st$uri && /^text\/plain([;].*)?$/ in st$content_type && st$artex_cookie && /\"transport\"[ \t]*:[ \t]*\"stdio\"/ in st$body )
            {
            agent_runtime_notice(c, RemMap::ArtexTextPlainMcpRegistration, "CVE-2026-147689", "ARTEX Text Plain MCP Server Registration");
            }
        }
    else
        {
        agent_runtime_body(c, st$response);
        delete c$remmap_agent_runtime;
        }
    }
