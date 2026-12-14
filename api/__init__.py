"""Team 3 web backend: the terminal workflow (run_all, review, audit, contract check, tests) over HTTP.

Start it from team3/:

    .venv\\Scripts\\python -m uvicorn api.server:app --host 127.0.0.1 --port 8300

The browser talks to frontend/server.py (port 8090), which forwards /api/* here.
"""
