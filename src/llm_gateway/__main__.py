"""python -m llm_gateway config.toml  ->  serves on :8080"""
import sys
import tomllib

import uvicorn

from .app import create_app

if __name__ == "__main__":
    with open(sys.argv[1], "rb") as fh:
        cfg = tomllib.load(fh)
    uvicorn.run(create_app(cfg), host=cfg.get("host", "127.0.0.1"), port=cfg.get("port", 8080))
