##! Probes for AI assistant files, MCP servers and model endpoints, and attack tools served or called over MCP
##! (behaviors hunt 10)
##!
##! SANS ISC (diary 33150, July 13, 2026) found scanners asking a small web host for the files AI coding assistants
##! keep in a home folder, for an MCP server (a JSON-RPC initialize POSTed to /mcp) and for a model list (/v1/models,
##! /api/tags). RedAmon's AI surface module and Decepticon's ai_surface_scan send the same probes. A request says
##! someone looked; the notices that matter most are the ones raised by the answer: the file was served, or the MCP
##! or model server answered a client that sent no credentials.
##!
##! The last two notices are about MCP itself. Many frameworks hand attack tools to a model through an MCP server and
##! each has rules for its own name. These match the protocol (modelcontextprotocol.io), so a renamed fork still
##! matches: a tools/list answer that offers a scanner and an exploitation or credential tool, and a tools/call for
##! one. The tool names follow MCP Kali Server (client.py at 00154c05) and HexStrike AI (hexstrike_mcp.py at d689933f).
##! A tool word counts at the start of a name or after a separator, so hydrate_cache is not hydra.
##!
##! Plain HTTP only: a server behind TLS needs decrypted traffic, and an MCP server on stdio never reaches the network.
##! Cluster: every notice needs one connection only.

@load base/protocols/http
@load ./main

module AgenticBehaviors;

export {
    redef enum Notice::Type += {
        ## An outside address asked a web server for an AI assistant's credential or MCP configuration file. ATT&CK: T1595.003.
        AI_Assistant_File_Requested,
        ## A web server answered such a request with the file. ATT&CK: T1552.001.
        AI_Assistant_File_Served,
        ## An MCP server answered an initialize from outside that sent no Authorization header. ATT&CK: T1595.002.
        MCP_Server_Open_To_Outside,
        ## A model server gave its model list to an outside address that sent no API key. ATT&CK: T1595.002.
        Model_Server_Open_To_Outside,
        ## An MCP server listed a scanner and an exploitation or credential tool in one tools/list answer. ATT&CK: T1071.001.
        MCP_Attack_Tools_Listed,
        ## An MCP client called an attack tool with tools/call. ATT&CK: T1059, T1071.001.
        MCP_Attack_Tool_Called,
    };

    ## The files, at the web root only: deeper paths are ordinary in a code browser such as Gitea or GitLab.
    const assistant_file_uri: pattern =
        /\/\.(claude\/(\.credentials|settings(\.local)?|mcp)|config\/claude\/\.credentials|cursor\/mcp(_config)?|vscode\/mcp|mcp(\/config)?)\.json(\?.*)?/ &redef;
    ## The key Claude Code keeps its OAuth tokens under, and the key an MCP client configuration starts with (servers in VS Code).
    const assistant_file_body: pattern = /\x22(claudeAiOauth|mcpServers|servers)\x22[ \t\r\n]*:[ \t\r\n]*\{/ &redef;

    const ollama_tags_uri: pattern = /\/api\/tags\/?(\?.*)?/ &redef;
    const model_list_uri: pattern = /\/v1\/models\/?(\?.*)?/ &redef;
    ## Request headers that carry a key or a token.
    const credential_headers: set[string] = { "AUTHORIZATION", "API-KEY", "X-API-KEY" } &redef;

    const mcp_initialize: pattern = /\x22method\x22[ \t\r\n]*:[ \t\r\n]*\x22initialize\x22/ &redef;
    const mcp_tools_call: pattern = /\x22method\x22[ \t\r\n]*:[ \t\r\n]*\x22tools\/call\x22/ &redef;

    ## Tool names: the tool word at the start of the name or after a character that is not a letter, and not followed
    ## by a lower-case letter.
    const mcp_scanner_tool: pattern =
        /\x22name\x22[ \t\r\n]*:[ \t\r\n]*\x22([^\x22]*[^A-Za-z\x22])?(?i:nmap|masscan|rustscan|nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan)([^a-z\x22][^\x22]*)?\x22/ &redef;
    ## The tool a tools/call names: the name right after "params": {, as MCP clients write it, so a name inside the
    ## arguments does not count. Web scanners and exploitation tools only: a network team's own nmap tool is ordinary.
    const mcp_called_tool: pattern =
        /\x22params\x22[ \t\r\n]*:[ \t\r\n]*\{([ \t\r\n]*\x22_meta\x22[ \t\r\n]*:[ \t\r\n]*\{[^{}]*\}[ \t\r\n]*,)?[ \t\r\n]*\x22name\x22[ \t\r\n]*:[ \t\r\n]*\x22([^\x22]*[^A-Za-z\x22])?(?i:nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan|sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)([^a-z\x22][^\x22]*)?\x22/ &redef;
    const mcp_exploit_tool: pattern =
        /\x22name\x22[ \t\r\n]*:[ \t\r\n]*\x22([^\x22]*[^A-Za-z\x22])?(?i:sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)([^a-z\x22][^\x22]*)?\x22/ &redef;
}

type AIProbeState: record {
    file_request: bool &default=F;
    tags_request: bool &default=F;
    models_request: bool &default=F;
    has_credentials: bool &default=F;
    initialize: bool &default=F;
    # What the answer to a tools/list has shown so far: a list can span several pieces of the body.
    tool_schema: bool &default=F;
    scanner_tool: bool &default=F;
    exploit_tool: bool &default=F;
};

## The request a connection is answering now.
global ai_probe_state: table[string] of AIProbeState &create_expire=5min;

function from_outside(c: connection): bool
    {
    return ! Site::is_local_addr(c$id$orig_h);
    }

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    {
    local st: AIProbeState;
    if ( from_outside(c) )
        {
        if ( assistant_file_uri == unescaped_URI )
            {
            st$file_request = T;
            raise(c, AI_Assistant_File_Requested, fmt("%s asked %s for an AI assistant file", c$id$orig_h, c$id$resp_h),
                  unescaped_URI, cat(c$id$orig_h, c$id$resp_h, "ai-file-request"));
            }
        if ( method == "GET" )
            {
            st$tags_request = ollama_tags_uri == unescaped_URI;
            st$models_request = model_list_uri == unescaped_URI;
            }
        }
    ai_probe_state[c$uid] = st;
    }

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list)
    {
    if ( ! is_orig || c$uid !in ai_probe_state )
        return;
    for ( i in hlist )
        if ( hlist[i]$name in credential_headers )
            ai_probe_state[c$uid]$has_credentials = T;
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( c$uid !in ai_probe_state )
        return;
    local st = ai_probe_state[c$uid];

    if ( is_orig )
        {
        if ( /\x22jsonrpc\x22/ !in data )
            return;
        if ( mcp_initialize in data && /\x22protocolVersion\x22/ in data )
            st$initialize = T;
        if ( mcp_tools_call in data && mcp_called_tool in data )
            raise(c, MCP_Attack_Tool_Called, fmt("%s called an attack tool on the MCP server %s:%s", c$id$orig_h, c$id$resp_h, c$id$resp_p),
                  "", cat(c$id$orig_h, c$id$resp_h, c$id$resp_p, "mcp-tool-call"));
        return;
        }

    if ( /\x22inputSchema\x22/ in data )
        st$tool_schema = T;
    if ( mcp_scanner_tool in data )
        st$scanner_tool = T;
    if ( mcp_exploit_tool in data )
        st$exploit_tool = T;
    if ( st$tool_schema && st$scanner_tool && st$exploit_tool )
        {
        st$tool_schema = F;
        raise(c, MCP_Attack_Tools_Listed, fmt("MCP server %s:%s listed attack tools to %s", c$id$resp_h, c$id$resp_p, c$id$orig_h),
              "", cat(c$id$resp_h, c$id$resp_p, "mcp-tools-listed"));
        }

    if ( ! c?$http || ! c$http?$status_code || c$http$status_code != 200 )
        return;

    if ( st$file_request && assistant_file_body in data )
        {
        st$file_request = F;
        raise(c, AI_Assistant_File_Served, fmt("%s served an AI assistant file to %s", c$id$resp_h, c$id$orig_h),
              c$http?$uri ? c$http$uri : "", cat(c$id$orig_h, c$id$resp_h, "ai-file-served"));
        }
    if ( st$initialize && ! st$has_credentials && from_outside(c) && /\x22serverInfo\x22/ in data )
        {
        st$initialize = F;
        raise(c, MCP_Server_Open_To_Outside,
              fmt("MCP server %s:%s answered an initialize from %s that sent no Authorization header", c$id$resp_h, c$id$resp_p, c$id$orig_h),
              "", cat(c$id$resp_h, c$id$resp_p, "mcp-open"));
        }
    if ( ( st$tags_request && /\x22models\x22/ in data && /\x22digest\x22/ in data ) ||
         ( st$models_request && ! st$has_credentials && /\x22object\x22[ \t\r\n]*:[ \t\r\n]*\x22list\x22/ in data && /\x22data\x22/ in data ) )
        {
        st$tags_request = F;
        st$models_request = F;
        raise(c, Model_Server_Open_To_Outside,
              fmt("model server %s:%s gave its model list to %s, which sent no API key", c$id$resp_h, c$id$resp_p, c$id$orig_h),
              c$http?$uri ? c$http$uri : "", cat(c$id$resp_h, c$id$resp_p, "model-open"));
        }
    }
