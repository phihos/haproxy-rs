s = connect_cli()
s.sendall(b"show env HOME\n")
holds.append(s)
