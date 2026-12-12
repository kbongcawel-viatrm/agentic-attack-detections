# Copied from frameworks/hermes/zeek/hermes/main.zeek by tools/build_zeek_package.py. Edit that file, not this one.
##! Agentic attack detections: Hermes Agent
##! https://github.com/ThreatDefence/agentic-attack-detections
##!
##! Raises a notice when a server answers with a Hermes Agent dashboard, its sign-in page or the Hermes WebUI.
##! See frameworks/hermes/source-code-signals.md for where each signal comes from in the code.
##!
##! Hermes Agent is a general-purpose agent: an exposed dashboard is an exposed agent, not an attack console.
##! The dashboard is plain HTTP on port 9119 by default. Consoles behind a TLS proxy need decrypted traffic.
##!
##! Load with:  @load /path/to/frameworks/hermes/zeek/hermes

@load base/frameworks/notice
@load base/protocols/http

module Hermes;

export {
    redef enum Notice::Type += {
        ## A server answered with a Hermes Agent dashboard, sign-in page or WebUI. ATT&CK: T1071.001.
        Console_Page,
    };

    ## The dashboard title, and the ending every sign-in and notice page title shares, in English and Chinese:
    ## "Sign in — Hermes Agent" (NousResearch/hermes-agent at 231f45b0, hermes_cli/dashboard_auth/login_page.py:26).
    const console_text: pattern =
        /<title>Hermes Agent - Dashboard<\/title>/ |
        /\xe2\x80\x94 Hermes Agent<\/title>/ &redef;

    ## The Server header of the Hermes WebUI on 8878 that Hunt.io found.
    const server_header: pattern = /HermesWebUI/ &redef;

    ## How long to suppress repeat notices for the same server.
    const suppress_for: interval = 1hr &redef;
}

function raise(c: connection, msg: string)
    {
    local where = cat(c$id$resp_h, ":", c$id$resp_p);
    NOTICE([$note=Console_Page, $msg=msg, $sub=where, $conn=c,
            $identifier=cat(c$id$orig_h, c$id$resp_h, c$id$resp_p),
            $suppress_for=suppress_for]);
    }

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list)
    {
    if ( is_orig )
        return;

    for ( i in hlist )
        if ( hlist[i]$name == "SERVER" && server_header in hlist[i]$value )
            raise(c, fmt("Hermes WebUI served by %s:%s", c$id$resp_h, c$id$resp_p));
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! is_orig && console_text in data )
        raise(c, fmt("Hermes Agent console page served by %s:%s", c$id$resp_h, c$id$resp_p));
    }
