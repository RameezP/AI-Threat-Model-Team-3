"""
Start the Team 3 web console: the API (port 8300) and the frontend (port 8090), then open
http://127.0.0.1:8090 in a browser. Ctrl+C stops both.

    .venv\\Scripts\\python serve.py

Same as starting them separately:
    .venv\\Scripts\\python -m uvicorn api.server:app --host 127.0.0.1 --port 8300
    .venv\\Scripts\\python frontend/server.py
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

TEAM3 = pathlib.Path(__file__).resolve().parent


def main() -> int:
    front = subprocess.Popen([sys.executable, str(TEAM3 / "frontend" / "server.py")], cwd=TEAM3)
    try:
        import uvicorn
        print("Team 3 API: http://127.0.0.1:8300/api/docs")
        uvicorn.run("api.server:app", host="127.0.0.1", port=8300, log_level="warning", app_dir=str(TEAM3))
    except KeyboardInterrupt:
        pass
    finally:
        front.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
