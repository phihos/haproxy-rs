"""For the load scripts: what a reference proxy needs to answer agent checks with "up"."""

LUA = 'core.register_service("up", "tcp", function(applet) applet:send("up\\n") end)\n'


def sections(work, port):
    """Global lines and a frontend which answers on `port`; writes the script into `work`."""
    with open(work + "/agent.lua", "w") as f:
        f.write(LUA)
    return (f"  lua-load {work}/agent.lua\n",
            f"frontend agent\n  mode tcp\n  bind 127.0.0.1:{port} backlog 4096\n"
            "  tcp-request content use-service lua.up\n")
