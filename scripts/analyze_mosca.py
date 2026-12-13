"""Mosca exposure as ranges with sources (fix-plan row 6).

E = max(0, x + y - z) (Mosca 2018). Inputs and their sources:

x, signatures (verification lifetime): measured from the census as the
  download-weighted age of models still downloaded (results/hf_numbers.json,
  model_age): median and 75th percentile. Long-lived case: 10 years, the
  span NIST IR 8547 sets between the publication of the PQ standards (2024) and the
  2035 disallowance date (stated assumption, not a measurement).
x, transport (secrecy lifetime of data sent over TLS): 1 year (inference
  traffic) and 10 years (training data in transit). Stated assumptions.
y, signatures: lower bound = years from FIPS 204 publication (2024-08-13) to the
  census (2026-12-09) during which the Hub's share of post-quantum signed models
  stayed at the measured level; upper case = this lower bound plus the observed
  lag for transport (no adoption has been observed, so y is open-ended).
y, transport: measured adoption lag in Frame B = first half-year in which the
  median image's system OpenSSL is default-hybrid, minus the OpenSSL 3.5.0
  release (2025-04-08). When no period reaches it, y > (census - release).
y, weight-download client (measured, innovation round 1): days from FIPS 203 publication
  (2024-08-13) until hf_xet releases that offer X25519MLKEM768 by default (1.3.0 and later) made
  up at least 90% of PyPI installs on every later day (results/adoption.json, t90_sustained of
  hf-xet, scripts/analyze_adoption.py). This is the migration time of one client, measured in
  downloads (CI included). Mosca's y is the migration time of the whole system, which also
  needs the server to negotiate hybrid and the Python ssl path to migrate (not reached in
  Frame B), so for the system the client value is a lower bound too.
z: 10, 15 and 20 years from the census, with the Global Risk Institute
  Quantum Threat Timeline Report 2025 averages (Mosca and Piani, March 2026):
  10 years 28% (pessimistic reading) to 49% (optimistic); 15 years ~51%
  (pessimistic); 20 years ~69% (pessimistic); 5 years ~15% (optimistic).

Output: results/mosca_grid.csv, results/mosca_inputs.json
"""

import json
from datetime import date
from pathlib import Path

import pandas as pd

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
CENSUS = date(2026, 12, 9)
FIPS204 = date(2024, 8, 13)
FIPS203 = date(2024, 8, 13)
OPENSSL35 = date(2025, 4, 8)
GRI = {"5y_optimistic": 0.15, "10y_pessimistic": 0.28, "10y_optimistic": 0.49,
       "15y_pessimistic": 0.51, "20y_pessimistic": 0.69}


def years(start, end):
    return (end - start).days / 365.25


def main():
    hf = json.loads((RESULTS / "hf_numbers.json").read_text())
    adoption = json.loads((RESULTS / "adoption.json").read_text())["projects"]
    client = adoption["hf-xet"]["t90_sustained"]
    client_reached = date.fromisoformat(client["date"])
    client_y = years(FIPS203, client_reached)
    client_release = date.fromisoformat(adoption["hf-xet"]["released"])
    frame_b = pd.read_csv(RESULTS / "image_frameB.csv")
    age = hf["model_age"]
    signature_y_low = years(FIPS204, CENSUS)
    frame_b["system_share"] = frame_b.system_default_hybrid / frame_b.system_known
    reached = frame_b[frame_b.system_share >= 0.5].sort_values("period")
    if len(reached):
        period = reached.period.iloc[0]
        year, half = int(period[:4]), int(period[-1])
        midpoint = date(year, 4 if half == 1 else 10, 1)
        transport_y = max(0.0, years(OPENSSL35, midpoint))
        transport_y_note = f"first half-year with >=50% default-hybrid system OpenSSL: {period}"
        transport_y_range = (transport_y, transport_y + 0.5)
    else:
        transport_y = years(OPENSSL35, CENSUS)
        transport_y_note = "no half-year reached 50%; y is a lower bound"
        transport_y_range = (transport_y, None)
    inputs = {
        "x_signature_median_years": age["download_weighted_median_age_years"],
        "x_signature_p75_years": age["download_weighted_p75_age_years"],
        "x_signature_long_years": 10.0,
        "x_transport_short_years": 1.0, "x_transport_long_years": 10.0,
        "y_signature_lower_bound_years": signature_y_low,
        "y_transport_years": transport_y_range, "y_transport_note": transport_y_note,
        "y_client_years": client_y,
        "y_client_note": f"FIPS 203 (2024-08-13) to {client['date']}, from which hf_xet >= 1.3.0 was at least 90% of PyPI installs",
        "y_client_vendor_years": years(FIPS203, client_release),
        "y_client_install_years": years(client_release, client_reached),
        "y_client_first_crossing_years": years(FIPS203, date.fromisoformat(adoption["hf-xet"]["t90_first"]["date"])),
        "pq_signature_repos_at_census": hf["pq_signature_repos"],
        "gri_2025": GRI,
    }
    bound = "lower bound"
    cases = [
        ("Model signature, median-age model", inputs["x_signature_median_years"], signature_y_low, bound),
        ("Model signature, 75th-percentile-age model", inputs["x_signature_p75_years"], signature_y_low, bound),
        ("Model signature, archived 10 years", 10.0, signature_y_low, bound),
        ("TLS, inference traffic", 1.0, transport_y_range[0], bound),
        ("TLS, training data in transit", 10.0, transport_y_range[0], bound),
        ("TLS via hf_xet, inference traffic", 1.0, client_y, "measured, client only"),
        ("TLS via hf_xet, training data in transit", 10.0, client_y, "measured, client only"),
    ]
    rows = []
    for name, x, y, basis in cases:
        row = {"asset": name, "x_years": round(x, 2), "y_years_lower": round(y, 2), "y_basis": basis}
        for z in (5, 10, 15, 20):
            row[f"E_z{z}"] = round(max(0.0, x + y - z), 2)
        row["x_plus_y"] = round(x + y, 2)
        rows.append(row)
    pd.DataFrame(rows).to_csv(RESULTS / "mosca_grid.csv", index=False)
    (RESULTS / "mosca_inputs.json").write_text(json.dumps(inputs, indent=1, default=str))
    print(pd.DataFrame(rows).to_string())
    print(json.dumps(inputs, indent=1, default=str))


if __name__ == "__main__":
    main()
