"""Print candidate planted-test source versions (Go archives, Node releases, uv Cargo.lock crates)."""
import re

import requests

go = requests.get("https://go.dev/dl/?mode=json&include=all", timeout=60).json()
for release in go:
    if release["version"] in ("go1.22.12", "go1.23.12", "go1.24.13", "go1.24.12", "go1.24.11"):
        for item in release["files"]:
            if item["os"] == "linux" and item["arch"] == "amd64" and item["kind"] == "archive":
                print(release["version"], item["filename"], item["sha256"], item["size"])
seen = set()
for release in requests.get("https://nodejs.org/dist/index.json", timeout=60).json():
    major = release["version"].split(".")[0]
    if major in ("v22", "v24") and major not in seen:
        seen.add(major)
        print(release["version"], release["openssl"], release["date"])
for tag in ("0.4.30", "0.6.17", "0.9.0"):
    lock = requests.get(f"https://raw.githubusercontent.com/astral-sh/uv/{tag}/Cargo.lock", timeout=60).text
    for name, version in re.findall(r'name = "(rustls|aws-lc-rs|ring)"\nversion = "([^"]+)"', lock):
        print("uv", tag, name, version)
