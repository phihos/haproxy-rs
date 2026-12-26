s = connect_cli()
s.sendall(b"disable server be/s1\n")
read_and_close(s)
