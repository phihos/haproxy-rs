"""Starts a proxy against the scripted name server and asks its stats socket."""
import atexit, os, socket, subprocess, time


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Proxy:
    def __init__(self, binary, directory, config, args=()):
        os.makedirs(directory, exist_ok=True)
        self.socket = os.path.join(directory, "cli.sock")
        path = os.path.join(directory, "haproxy.cfg")
        with open(path, "w") as out:
            out.write(config.replace("@cli@", self.socket))
        self.stderr = os.path.join(directory, "stderr")
        self.process = subprocess.Popen(
            [os.path.abspath(binary), "-f", path, "-db", *args],
            stdout=open(os.path.join(directory, "stdout"), "w"),
            stderr=open(self.stderr, "w"))
        atexit.register(self.stop)  # also where the script dies
        for _ in range(200):
            if os.path.exists(self.socket) or self.process.poll() is not None:
                break
            time.sleep(0.02)

    def cli(self, command):
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(5)
            s.connect(self.socket)
            s.sendall(command.encode() + b"\n")
            out = b""
            while True:
                more = s.recv(65536)
                if not more:
                    break
                out += more
            s.close()
            return out.decode("latin1")
        except OSError as e:
            return "cli: %s\n" % e

    def errors(self):
        return open(self.stderr, errors="replace").read()

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
