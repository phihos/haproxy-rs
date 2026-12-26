# the client reads to the end and closes: a CLI connection lasts until it does
s = connect_cli()
s.sendall(b"slow\n")
read_and_close(s)
