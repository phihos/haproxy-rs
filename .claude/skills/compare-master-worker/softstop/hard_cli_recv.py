# the client waits, the command waits for its line
s = connect_cli()
s.sendall(b"rd\n")
holds.append(s)
