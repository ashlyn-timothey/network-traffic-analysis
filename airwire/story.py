"""Joins related alerts into incidents and tells them in order."""

import string

from .rules import PLAIN, RULES, SEVERITIES, STAGES

HOUR = 3600
_BREACH = {"brute_force", "lateral_movement", "port_scan", "stealth_scan"}


class _Facts(dict):
    def __missing__(self, key):
        return "?"


def _fill(template: str, facts: dict) -> str:
    # Values come from the network, so they're substituted, never re-formatted.
    return string.Formatter().vformat(template, (), _Facts(facts))


def render_alert(alert, label_of, grouped) -> dict:
    rule = RULES[alert.type]
    named_target = alert.target is not None and not str(alert.target).startswith("port ")
    facts = {
        **alert.facts,
        "actor": label_of(alert.actor) if alert.actor else "Someone",
        "target": label_of(alert.target) if named_target else "the network",
    }
    succeeded = alert.type == "brute_force" and facts.get("success")
    plain = PLAIN["brute_force_success" if succeeded else alert.type]
    return {
        "title_plain": _fill(plain.title, facts), "impact": _fill(plain.impact, facts),
        "first_step": _fill(plain.first_step, facts), "verb": _fill(plain.verb, facts),
        "id": alert.id, "type": alert.type, "title": rule.title, "stage": rule.stage,
        "technique": rule.technique, "severity": alert.severity,
        "confidence": alert.confidence, "actor": grouped(alert.actor),
        "target": grouped(alert.target), "actor_label": facts["actor"],
        "target_label": facts["target"] if alert.target else None,
        "first": alert.first, "last": alert.last,
        "why": _fill(rule.why, facts), "story": _fill(rule.story, facts),
        "benign": rule.benign, "steps": [_fill(step, facts) for step in rule.steps],
        "tags": sorted(alert.tags), "evidence": len(alert.frames),
    }


def build_incidents(alerts: list[dict], label_of) -> list[dict]:
    parent = list(range(len(alerts)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    order = sorted(range(len(alerts)), key=lambda i: alerts[i]["first"])
    by_actor: dict[str, list[int]] = {}
    by_victim: dict[str, list[int]] = {}
    by_tag: dict[str, list[int]] = {}
    for i in order:
        alert = alerts[i]
        related = []
        if alert["actor"]:
            related += by_actor.get(alert["actor"], [])
            # The victim of one alert starting its own trouble is how attacks spread.
            if alert["severity"] != "low":
                related += by_victim.get(alert["actor"], [])
        for tag in alert["tags"]:
            related += by_tag.get(tag, [])
        for j in related[-50:]:
            if alert["first"] - alerts[j]["last"] <= HOUR:
                parent[root(i)] = root(j)
        if alert["actor"]:
            by_actor.setdefault(alert["actor"], []).append(i)
        if alert["target"] and alert["type"] in _BREACH:
            by_victim.setdefault(alert["target"], []).append(i)
        for tag in alert["tags"]:
            by_tag.setdefault(tag, []).append(i)

    groups: dict[int, list[dict]] = {}
    for i in order:
        groups.setdefault(root(i), []).append(alerts[i])
    incidents = [_incident(group) for group in groups.values()]
    incidents.sort(key=lambda x: (-SEVERITIES.index(x["severity"]), -len(x["alerts"]),
                                  x["first"]))
    return incidents


def _path(group: list[dict]) -> list[dict]:
    """The route an attack took, device by device, with what happened on each hop."""
    hops: dict[tuple, dict] = {}
    for alert in group:
        actor, target = alert["actor"], alert["target"]
        if not actor or not alert["target_label"] or actor.startswith("ap:"):
            continue
        if target == alert["actor"] or target in ("admin",) or alert["type"] in (
                "dns_tunnel", "blocklist") or target.startswith("port "):
            continue
        best = hops.get((actor, target))
        if best is None or (SEVERITIES.index(alert["severity"])
                            > SEVERITIES.index(best["severity"])):
            hops[(actor, target)] = alert
    return [{"from": a, "to": b, "from_label": x["actor_label"],
             "to_label": x["target_label"], "verb": x["verb"],
             "severity": x["severity"]} for (a, b), x in hops.items()][:4]


def _incident(group: list[dict]) -> dict:
    rank = SEVERITIES.index
    stages = [s for s in STAGES if any(a["stage"] == s for a in group)]
    severity = max((a["severity"] for a in group), key=rank)
    attack_stages = [s for s in stages if s != "Exposure"]
    if len(attack_stages) >= 3 and severity == "high":
        severity = "critical"
    worst = max(group, key=lambda a: (rank(a["severity"]), STAGES.index(a["stage"])
                                      if a["stage"] != "Exposure" else -1))
    headline = worst["story"]
    final = max(group, key=lambda a: (a["stage"] != "Exposure",
                                      STAGES.index(a["stage"]), rank(a["severity"]),
                                      a["first"]))
    if final is not worst and rank(final["severity"]) >= 1 and (
            final["first"] >= worst["first"]):
        ending = final["story"]
        if ending.startswith("A "):
            ending = "a" + ending[1:]
        headline += f". Then {ending}"
    steps = []
    for alert in sorted(group, key=lambda a: -rank(a["severity"])):
        for step in alert["steps"][:2]:
            if step not in steps:
                steps.append(step)
    people = []
    for alert in group:
        for key in ("actor", "target"):
            value = alert[key]
            if value and not value.startswith("port ") and value not in people \
                    and value != "admin":
                people.append(value)
    # For the plain version, prefer the most recent of equally serious findings.
    lead = max(group, key=lambda a: (rank(a["severity"]), a["stage"] != "Exposure",
                                     a["first"]))
    impact = lead["impact"]
    todo = [lead["first_step"]]
    if any(a["type"] == "brute_force" and a["severity"] == "critical" for a in group):
        todo += [f"Change the passwords on {lead['target_label']}. Use new ones you "
                 "haven't used anywhere else.",
                 f"Update or reset {lead['actor_label']} and {lead['target_label']} "
                 "before you reconnect them."]
    for alert in sorted(group, key=lambda a: -rank(a["severity"])):
        # Once a device is off the network, milder advice about it only confuses.
        covered = todo[0].startswith("Disconnect") and alert["actor_label"] in todo[0]
        if alert["first_step"] not in todo and not covered:
            todo.append(alert["first_step"])
    if final is not lead and rank(final["severity"]) >= 1 and (
            final["first"] >= lead["first"]):
        impact += f" After that, {final['title_plain']}."
    return {
        "id": "i" + group[0]["id"][1:], "severity": severity,
        "title": lead["title_plain"], "impact": impact, "benign": lead["benign"],
        "todo": todo[:4], "path": _path(group),
        "headline": headline,
        "stages": stages, "first": min(a["first"] for a in group),
        "last": max(a["last"] for a in group), "alerts": [a["id"] for a in group],
        "nodes": people, "steps": steps[:4],
    }
