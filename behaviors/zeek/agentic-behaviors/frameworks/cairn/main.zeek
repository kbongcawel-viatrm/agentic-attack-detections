# Copied from frameworks/cairn/zeek/cairn/main.zeek by tools/build_zeek_package.py. Edit that file, not this one.
##! Agentic attack detections: Cairn
##! https://github.com/ThreatDefence/agentic-attack-detections
##!
##! Raises a notice when a server answers with a Cairn console page or Cairn server data, including renamed builds
##! that change the title. See frameworks/cairn/source-code-signals.md for where each signal comes from in the code
##! (oritera/Cairn at 8e7e0ea).
##!
##! The Cairn server is plain HTTP on port 8000 by default. Consoles behind a TLS proxy need decrypted traffic.
##!
##! Load with:  @load /path/to/frameworks/cairn/zeek/cairn

@load base/frameworks/notice
@load base/protocols/http

module Cairn;

export {
    redef enum Notice::Type += {
        ## A server answered with a Cairn console page, under its own title or a renamed one. ATT&CK: T1071.001.
        Console_Page,
        ## A server answered with the Cairn OpenAPI description or its project list. ATT&CK: T1071.001.
        Server_Exposed,
    };

    ## Text the console page keeps when the title is changed: the CSS animation reasonBeaconPulse
    ## (cairn/src/cairn/server/static/index.html:50,175) next to the graph library, and the Chinese name 衍迹 in the
    ## title of a build that is not in the public code (source-code-signals.md).
    const console_text: pattern =
        /reasonBeaconPulse/ &redef;
    const console_graph: pattern = /cytoscape/ &redef;
    const console_title_cn: pattern = /<title>\xe8\xa1\x8d\xe8\xbf\xb9/ &redef;

    ## The vendored scripts the page loads (index.html:15-16). They count only when uvicorn served the page.
    const console_scripts: pattern = /\/static\/vendor\/cytoscape-elk\.js/ &redef;
    const console_scripts_also: pattern = /\/static\/vendor\/alpine\.min\.js/ &redef;
    const server_header: pattern = /uvicorn/ &redef;

    ## The OpenAPI description and the keys GET /projects returns (server/models.py:50,58-59).
    const openapi_text: pattern = /Fact-graph based collaborative exploration protocol/ &redef;
    const project_keys: pattern = /\x22unclaimed_intent_count\x22/ &redef;
    const project_keys_also: pattern = /\x22working_intent_count\x22/ &redef;

    ## How long to suppress repeat notices for the same server.
    const suppress_for: interval = 1hr &redef;
}

## Connections whose current response came from uvicorn.
global uvicorn_responses: set[string] &create_expire=5min;

function raise(c: connection, note: Notice::Type, msg: string)
    {
    local where = cat(c$id$resp_h, ":", c$id$resp_p);
    NOTICE([$note=note, $msg=msg, $sub=where, $conn=c,
            $identifier=cat(c$id$orig_h, c$id$resp_h, c$id$resp_p, note),
            $suppress_for=suppress_for]);
    }

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list)
    {
    if ( is_orig )
        return;

    delete uvicorn_responses[c$uid];
    for ( i in hlist )
        if ( hlist[i]$name == "SERVER" && server_header in hlist[i]$value )
            add uvicorn_responses[c$uid];
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( is_orig )
        return;

    if ( ( console_text in data && console_graph in data ) || console_title_cn in data ||
         ( c$uid in uvicorn_responses && console_scripts in data && console_scripts_also in data ) )
        raise(c, Console_Page, fmt("Cairn console page served by %s:%s", c$id$resp_h, c$id$resp_p));

    else if ( openapi_text in data || ( project_keys in data && project_keys_also in data ) )
        raise(c, Server_Exposed, fmt("Cairn server data served by %s:%s", c$id$resp_h, c$id$resp_p));
    }
