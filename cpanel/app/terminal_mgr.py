import os
import pty
import select
import signal
import termios
import struct
import fcntl
import threading
import json
from flask import session


def _bridge_pty_to_ws(ws, fd, child_pid, cleanup_fn=None):
    """Relay bidirectional I/O and resize events between a forked PTY and WebSocket."""
    def read_pty():
        try:
            while True:
                r, _, _ = select.select([fd], [], [])
                if r:
                    out = os.read(fd, 1024 * 20)
                    if not out:
                        break
                    ws.send(out.decode('utf-8', 'replace'))
        except Exception:
            pass
        finally:
            try:
                ws.close()
            except Exception:
                pass

    t = threading.Thread(target=read_pty, daemon=True)
    t.start()

    try:
        while True:
            data = ws.receive()
            if data is None:
                break

            try:
                msg = json.loads(data)
                msg_type = msg.get('type')

                if msg_type == 'input':
                    os.write(fd, msg['data'].encode('utf-8'))
                elif msg_type == 'resize':
                    cols = max(10, int(msg.get('cols', 80)))
                    rows = max(5, int(msg.get('rows', 24)))
                    winsize = struct.pack("HHHH", rows, cols, 0, 0)
                    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
            except Exception:
                pass
    except Exception:
        pass
    finally:
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            os.kill(child_pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            os.waitpid(child_pid, os.WNOHANG)
        except Exception:
            pass
        if cleanup_fn:
            try:
                cleanup_fn()
            except Exception:
                pass


def register_terminal_websocket(sock):
    @sock.route('/terminal/ws')
    def terminal_ws(ws):
        if not session.get('logged_in'):
            ws.close()
            return

        (child_pid, fd) = pty.fork()
        if child_pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.environ["HOME"] = "/root"
            os.execv("/bin/bash", ["/bin/bash", "-l"])

        _bridge_pty_to_ws(ws, fd, child_pid)

    @sock.route('/cluster/terminal/ws/<node_id>')
    def cluster_terminal_ws(ws, node_id):
        if not session.get('logged_in'):
            ws.close()
            return

        import cluster_mgr
        node = cluster_mgr._get_node_raw(node_id)
        if not node:
            ws.send("\r\n\x1b[31m[Cluster node not found]\x1b[0m\r\n")
            ws.close()
            return

        cmd, env, tmp_files, err = cluster_mgr.build_ssh_connection_args(node, allocate_pty=True)
        if err:
            ws.send(f"\r\n\x1b[31m[SSH Error: {err}]\x1b[0m\r\n")
            for p in tmp_files:
                try:
                    os.remove(p)
                except OSError:
                    pass
            ws.close()
            return

        def _cleanup():
            for p in tmp_files:
                try:
                    os.remove(p)
                except OSError:
                    pass

        (child_pid, fd) = pty.fork()
        if child_pid == 0:
            try:
                os.execvpe(cmd[0], cmd, env)
            except Exception as exc:
                os.write(1, f"\r\nFailed to launch SSH: {exc}\r\n".encode('utf-8', 'replace'))
                os._exit(1)

        _bridge_pty_to_ws(ws, fd, child_pid, cleanup_fn=_cleanup)
