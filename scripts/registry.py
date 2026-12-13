"""Minimal anonymous client for the Docker Hub registry (registry-1.docker.io).

Only public images are read. A manifest GET counts as one pull against Docker
Hub's anonymous pull rate limit; HEAD requests and blob GETs do not
(https://docs.docker.com/docker-hub/usage/pulls/). Every manifest GET made by
this module is appended to data/raw/registry_pull_log.jsonl so the number of
pulls used can be audited.
"""

import json
import time
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
PULL_LOG = BUILD / "data" / "raw" / "registry_pull_log.jsonl"
REGISTRY = "https://registry-1.docker.io"
AUTH = "https://auth.docker.io/token"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class Registry:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0"
        self.tokens = {}

    def token(self, repository):
        cached = self.tokens.get(repository)
        if cached and cached[1] > time.time() + 30:
            return cached[0]
        response = self.session.get(AUTH, params={
            "service": "registry.docker.io",
            "scope": f"repository:{repository}:pull",
        }, timeout=60)
        response.raise_for_status()
        payload = response.json()
        lifetime = int(payload.get("expires_in", 300))
        self.tokens[repository] = (payload["token"], time.time() + lifetime)
        return payload["token"]

    def _headers(self, repository, accept=ACCEPT):
        return {"Authorization": f"Bearer {self.token(repository)}", "Accept": accept}

    def head_manifest(self, repository, reference):
        """HEAD does not count as a pull. Returns (status, digest, media type)."""
        url = f"{REGISTRY}/v2/{repository}/manifests/{reference}"
        response = self.session.head(url, headers=self._headers(repository), timeout=60)
        return (response.status_code, response.headers.get("docker-content-digest"),
                response.headers.get("content-type"))

    def get_manifest(self, repository, reference):
        url = f"{REGISTRY}/v2/{repository}/manifests/{reference}"
        for attempt in range(6):
            response = self.session.get(url, headers=self._headers(repository), timeout=120)
            remaining = response.headers.get("ratelimit-remaining")
            with PULL_LOG.open("a") as handle:
                handle.write(json.dumps({
                    "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "repository": repository, "reference": reference,
                    "status": response.status_code, "ratelimit_remaining": remaining,
                }) + "\n")
            if response.status_code == 429:
                time.sleep(600)
                continue
            if response.status_code >= 500:
                time.sleep(30 * (attempt + 1))
                continue
            response.raise_for_status()
            return response.json(), response.headers.get("docker-content-digest"), remaining
        raise RuntimeError(f"manifest fetch failed for {repository}@{reference}")

    def blob_stream(self, repository, digest):
        url = f"{REGISTRY}/v2/{repository}/blobs/{digest}"
        response = self.session.get(url, headers=self._headers(repository, "*/*"),
                                    stream=True, timeout=300, allow_redirects=True)
        response.raise_for_status()
        return response

    def blob_json(self, repository, digest):
        response = self.blob_stream(repository, digest)
        return json.loads(response.content)
