"""Render SOC triage results as a Markdown incident-response playbook."""

from .mitre_mapper import map_mitre_techniques

HEADER_NOTE = (
    "> Generated from synthetic telemetry for defensive SOC triage only. "
    "Validate before blocking or escalating."
)


def render_playbook_markdown(scored_df) -> str:
    """Render one Markdown section per source IP, ordered by risk score."""
    lines = ["# SOC Incident Triage & Response Playbook", "", HEADER_NOTE, ""]
    for _, row in scored_df.iterrows():
        lines.append(
            f"## IP: `{row['src_ip']}` — {row['priority']} (Score: {row['risk_score']}/100)"
        )
        lines.append(f"- **Cluster:** {row['chain_cluster']}")
        lines.append(
            f"- **Telemetry:** total={row['total_events']}, sensitive_hits={row['sensitive_hits']}, "
            f"auth_failures={row['auth_failures']}, sensitive_200={row['sensitive_200_hits']}, "
            f"rate={row['events_per_sec']} evt/s"
        )
        techniques = map_mitre_techniques(row)
        if techniques:
            tech_str = ", ".join(f"{t['technique_id']} ({t['name']})" for t in techniques)
            lines.append(f"- **MITRE ATT&CK:** {tech_str}")
        else:
            lines.append("- **MITRE ATT&CK:** None mapped")

        lines.append("- **Recommended Actions:**")
        if row["risk_score"] >= 70:
            lines.append("  1. Temporarily block or rate-limit source IP at WAF/edge gateway.")
            lines.append(
                "  2. Rotate any potentially exposed secrets/tokens and audit recent auth sessions."
            )
            lines.append(
                "  3. Review full access & app logs around `first_seen`–`last_seen` for follow-up pivots."
            )
        elif row["risk_score"] >= 40:
            lines.append("  1. Enable stricter rate limiting on `/login` and sensitive endpoints.")
            lines.append("  2. Monitor IP for repeated bursts over the next 24 hours.")
        else:
            lines.append("  1. Keep in baseline monitoring; no immediate containment required.")
        lines.append("")
    return "\n".join(lines)
