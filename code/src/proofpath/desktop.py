"""Desktop app: runs ProofPath on this computer in its own window (needs pywebview; falls back to your browser).

Start it with:  PYTHONPATH=src python -m proofpath.desktop
The server listens on 127.0.0.1 only, and local-folder mode is switched on. Folders are read, never changed.
"""

from __future__ import annotations

import os
import socket
import threading
import time
import urllib.request
import webbrowser


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until_up(url: str, seconds: float = 15.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            urllib.request.urlopen(url + "/health", timeout=1)
            return True
        except OSError:
            time.sleep(0.2)
    return False


class FolderPicker:
    """Exposed to the page as window.pywebview.api; the page asks for a folder, the OS shows its own dialog."""

    def __init__(self) -> None:
        self.window = None

    def pick_folder(self) -> str | None:
        import webview

        result = self.window.create_file_dialog(webview.FOLDER_DIALOG)
        return result[0] if result else None


def main() -> None:
    os.environ["PROOFPATH_LOCAL"] = "1"
    port = int(os.environ.get("APP_PORT") or free_port())
    url = f"http://127.0.0.1:{port}"

    import uvicorn

    from proofpath.main import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    if not wait_until_up(url):
        raise SystemExit("ProofPath could not start. Is the port already in use? Try APP_PORT=9000.")
    try:
        import webview
    except ImportError:
        print(
            f"pywebview is not installed, so opening your browser instead: {url}\n"
            "For a real app window run:  pip install -r code/requirements-desktop.txt"
        )
        webbrowser.open(url)
        try:
            while thread.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        server.should_exit = True
        return
    picker = FolderPicker()
    picker.window = webview.create_window("ProofPath", url, width=1320, height=900, js_api=picker)
    webview.start()
    server.should_exit = True


if __name__ == "__main__":
    main()
