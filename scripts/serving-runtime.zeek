##! Detects agent execution, LLM gateway authentication, and model serving runtime events.
##! Inspects unencrypted HTTP requests and responses, including forwarded JSON audit events.

@load base/protocols/http
@load ./main

module RemMap;

export {
    const enable_serving_runtime_detection: bool = T &redef;
    const serving_runtime_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Agent Framework Runs Generated Code Without Isolation (A2A030).
        ## MITRE ATLAS: AML.T0050, AML.T0102. MITRE ATT&CK: T1059, T1059.004.
        FrameworkLocalCodeExecution,
        ## LiteLLM Allows Unverified Requests During Database Outage (GWY007).
        ## MITRE ATLAS: AML.T0132, AML.T0040. MITRE ATT&CK: T1190.
        LitellmRuntimeAuthFailOpen,
        ## Ollama Starts with Universal Browser Origin Access (MDL043).
        ## MITRE ATLAS: AML.T0132, AML.T0040. MITRE ATT&CK: T1190.
        OllamaRuntimeWildcardOrigins,
        ## vLLM Starts with Automatic Prefix Caching Disabled (OPT028).
        VllmRuntimePrefixCacheDisabled,
    };
}

type ServingRuntimeState: record {
    method: string &default="";
    uri: string &default="";
    content_type: string &default="";
    body: string &default="";
    response: string &default="";
};

redef record connection += {
    remmap_serving_runtime: ServingRuntimeState &optional;
};

function serving_runtime_match_0(body: string): bool
    {
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(process_creation|process_start)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"(([^ ]*[\/])?python(3([.][0-9]{1,2})?)?([.]exe)?) -c[^\"]*_run_name = sys[.]argv[^ ]*[^\"]*\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*_source = sys[.]stdin[.]buffer[.]read[(][)][.]decode[(]'utf-8'[)][^\"]*\"/ in body )
        return T;
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(process_creation|process_start)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"parent_service\"[ \t]*:[ \t]*\"(ai-agent)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"(([^ ]*[\/])?python(3([.][0-9]{1,2})?)?([.]exe)?) ([^ ]*[\/])?tmp_code_[0-9a-f]{64}([.]py|[.]sh|[.]bash)\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"type\"[ \t]*:[ \t]*\"(ai-agent)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(tool_invocation)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"tool_name\"[ \t]*:[ \t]*\"(Python_REPL|python_repl_ast)\"/ in body )
        return T;
    if ( /Using LocalCommandLineCodeExecutor may execute code on the local machine which can be unsafe[.]/ in body )
        return T;
    return F;
    }

function serving_runtime_match_1(body: string): bool
    {
    if ( /Auth: DB unavailable [^\"]*fallback token [(]allow_requests_on_db_unavailable=True[)]/ in body )
        return T;
    return F;
    }

function serving_runtime_match_2(body: string): bool
    {
    if ( /server config/ in body && /OLLAMA_ORIGINS[^A-Za-z0-9 ]{0,8}\[([A-Za-z0-9:\/._*%+@~-]+ )*((https?:\/\/[*]([:][*])?)|[*])( |[^A-Za-z0-9:\/._*%+@~-])/ in body )
        return T;
    return F;
    }

function serving_runtime_match_3(body: string): bool
    {
    if ( /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(process_creation|process_start)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"(([^ ]*\/)?vllm([.]exe)? serve|([^ ]*\/)?python(3([.][0-9]{1,2})?)? -m vllm[.]entrypoints[.]openai[.]api_server|docker run( [^ ]+)* (docker[.]io\/)?vllm\/vllm-openai([:][^ ]+|@sha256:[0-9a-f]+)?)( [^\"]*)?\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"([^\"]* )--no[-_]enable[-_]prefix[-_]caching(=(true|True|1))?( [^\"]*)?\"/ in body )
        return T;
    return F;
    }

function serving_runtime_notice(c: connection, n: Notice::Type, label: string, detail: string)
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

function serving_runtime_body(c: connection, body: string)
    {
    local baselined = /\"baselined\"[ \t]*:[ \t]*true/ in body;
    if ( serving_runtime_match_0(body) )
        serving_runtime_notice(c, RemMap::FrameworkLocalCodeExecution, "A2A030", "Agent Framework Runs Generated Code Without Isolation");
    if ( serving_runtime_match_1(body) )
        serving_runtime_notice(c, RemMap::LitellmRuntimeAuthFailOpen, "GWY007", "LiteLLM Allows Unverified Requests During Database Outage");
    if ( serving_runtime_match_2(body) )
        serving_runtime_notice(c, RemMap::OllamaRuntimeWildcardOrigins, "MDL043", "Ollama Starts with Universal Browser Origin Access");
    if ( serving_runtime_match_3(body) )
        serving_runtime_notice(c, RemMap::VllmRuntimePrefixCacheDisabled, "OPT028", "vLLM Starts with Automatic Prefix Caching Disabled");
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_serving_runtime_detection || c$id$orig_h in serving_runtime_exempt_subnets )
        return;
    c$remmap_serving_runtime = [$method=method, $uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_serving_runtime )
        return;
    local low = to_lower(name);
    if ( low == "content-type" )
        c$remmap_serving_runtime$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_serving_runtime )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_serving_runtime$body| < 8192 )
            c$remmap_serving_runtime$body += data;
        }
    else
        {
        if ( |c$remmap_serving_runtime$response| < 8192 )
            c$remmap_serving_runtime$response += data;
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_serving_runtime )
        return;
    local st = c$remmap_serving_runtime;
    if ( is_orig )
        {
        serving_runtime_body(c, st$body);
        }
    else
        {
        serving_runtime_body(c, st$response);
        delete c$remmap_serving_runtime;
        }
    }

