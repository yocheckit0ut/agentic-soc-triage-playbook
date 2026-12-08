"""Map per-IP feature rows onto MITRE ATT&CK techniques (defensive triage)."""


def map_mitre_techniques(row) -> list[dict[str, str]]:
    """Return the ATT&CK techniques suggested by a source IP's observed behaviour."""
    techniques = []
    if row["sensitive_hits"] > 0:
        techniques.append(
            {
                "tactic": "Discovery",
                "technique_id": "T1083",
                "name": "File and Directory Discovery",
            }
        )
    if row["auth_failures"] > 0:
        techniques.append(
            {
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "name": "Brute Force",
            }
        )
    if row["sensitive_200_hits"] > 0:
        techniques.append(
            {
                "tactic": "Collection",
                "technique_id": "T1530",
                "name": "Data from Cloud Storage / Exposed Artifacts",
            }
        )
    return techniques
