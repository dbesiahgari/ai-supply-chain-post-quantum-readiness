"""Look up candidate references by title on Crossref (search only; prints top hits)."""
import sys

import requests

QUERIES = [
    "Signing in Four Public Software Package Registries: Quantity, Quality, and Influencing Factors",
    "A Study of Security Vulnerabilities on Docker Hub",
    "On the relation between outdated Docker containers, severity vulnerabilities, and bugs",
    "Sampling: Design and Analysis Lohr",
    "Ethical considerations in network measurement papers",
    "Analyzing the Evolution and Maintenance of ML Models on Hugging Face",
    "What are weak links in the npm supply chain",
    "Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks",
    "Post-quantum key exchange for the Internet and the Open Quantum Safe project",
    "Probable inference, the law of succession, and statistical inference",
    "An industry interview study of software signing for supply chain security",
    "Naming the pain in developing scientific software",
]


def main():
    session = requests.Session()
    session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0 (mailto:author@example.invalid)"
    for query in QUERIES if len(sys.argv) < 2 else sys.argv[1:]:
        items = session.get("https://api.crossref.org/works", params={"query.bibliographic": query, "rows": 3},
                            timeout=60).json()["message"]["items"]
        print("==", query)
        for item in items:
            authors = ", ".join(f"{a.get('given', '')} {a.get('family', '')}".strip() for a in item.get("author", [])[:6])
            year = (item.get("issued", {}).get("date-parts") or [[None]])[0][0]
            print("  ", item.get("DOI"), "|", (item.get("title") or [""])[0][:110], "|", year, "|",
                  (item.get("container-title") or [""])[0][:60], "|", authors[:120], "| pages", item.get("page"))


if __name__ == "__main__":
    main()
