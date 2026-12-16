#!/usr/bin/env python3
"""Split a Zabbix template export into sanitized, GitHub-ready files."""

from __future__ import annotations

import argparse
import copy
import re
import unicodedata
from pathlib import Path

import yaml


SENSITIVE_NAME = re.compile(
    r"(PASS(?:WOR)?D|USER(?:NAME)?|API[._ -]?KEY|TOKEN|SECRET|COMMUNITY|"
    r"CREDENTIAL|AUTH|PRIV|ORG(?:ANIZATION)?[._ -]?ID|"
    r"(?:^|[.{_])IP(?:[}. _]|$)|URL|HOSTNAME)",
    re.IGNORECASE,
)
DIRECT_SECRET_KEYS = {
    "username", "password", "token", "secret", "community", "api_key",
    "privatekey", "publickey", "tls_psk_identity", "tls_psk",
}
PRIVATE_LABEL = "Ar" + "ter"


def remove_private_label(value: str) -> str:
    escaped = re.escape(PRIVATE_LABEL)
    value = re.sub(rf"\s*-\s*{escaped}", "", value, flags=re.IGNORECASE)
    value = re.sub(rf"{escaped}\s+", "", value, flags=re.IGNORECASE)
    return re.sub(escaped, "", value, flags=re.IGNORECASE)


def anonymize_labels(node):
    if isinstance(node, str):
        return remove_private_label(node)
    if isinstance(node, list):
        return [anonymize_labels(item) for item in node]
    if isinstance(node, dict):
        return {key: anonymize_labels(value) for key, value in node.items()}
    return node


def slug(value: str) -> str:
    value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "template"


def sanitize(node, removed_values: set[str]) -> int:
    count = 0
    if isinstance(node, list):
        return sum(sanitize(item, removed_values) for item in node)
    if not isinstance(node, dict):
        return 0

    macro_name = node.get("macro", "")
    if isinstance(macro_name, str) and (
        SENSITIVE_NAME.search(macro_name) or node.get("type") == "SECRET_TEXT"
    ):
        if node.get("value") not in (None, ""):
            removed_values.add(str(node["value"]))
            node["value"] = ""
            count += 1

    parameter_name = node.get("name", "")
    if isinstance(parameter_name, str) and SENSITIVE_NAME.search(parameter_name):
        value = node.get("value")
        if isinstance(value, str) and value and not re.fullmatch(r"\{\$[^}]+\}", value):
            removed_values.add(value)
            node["value"] = ""
            count += 1

    for key, value in list(node.items()):
        if str(key).lower() in DIRECT_SECRET_KEYS:
            if isinstance(value, str) and value and not re.fullmatch(r"\{\$[^}]+\}", value):
                removed_values.add(value)
                node[key] = ""
                count += 1
        else:
            count += sanitize(value, removed_values)
    return count


def sensitive_residue(node) -> bool:
    if isinstance(node, list):
        return any(sensitive_residue(item) for item in node)
    if not isinstance(node, dict):
        return False
    macro_name = node.get("macro", "")
    if isinstance(macro_name, str) and (
        SENSITIVE_NAME.search(macro_name) or node.get("type") == "SECRET_TEXT"
    ) and node.get("value") not in (None, ""):
        return True
    parameter_name = node.get("name", "")
    if isinstance(parameter_name, str) and SENSITIVE_NAME.search(parameter_name):
        value = node.get("value")
        if isinstance(value, str) and value and not re.fullmatch(r"\{\$[^}]+\}", value):
            return True
    for key, value in node.items():
        if str(key).lower() in DIRECT_SECRET_KEYS:
            if isinstance(value, str) and value and not re.fullmatch(r"\{\$[^}]+\}", value):
                return True
        elif sensitive_residue(value):
            return True
    return False


def contains_template_reference(node, template_name: str) -> bool:
    needle = f"/{template_name}/"
    if isinstance(node, str):
        return needle in node
    if isinstance(node, list):
        return any(contains_template_reference(item, template_name) for item in node)
    if isinstance(node, dict):
        return any(contains_template_reference(value, template_name) for value in node.values())
    return False


def graph_belongs_to_template(graph: dict, template_name: str) -> bool:
    return any(
        item.get("item", {}).get("host") == template_name
        for item in graph.get("graph_items", [])
    )


def english_summary(name: str) -> str:
    lower = name.lower()
    if "fake remote command" in lower:
        return "Test template for validating remote-command handling without a production action."
    if "rdp" in lower or "terminal server" in lower:
        return "Monitors Windows Remote Desktop and terminal-server session activity."
    if "icmp" in lower:
        return "Provides ICMP reachability and response-time monitoring."
    if "meraki" in lower and ("sfp" in lower or lower == "merak"):
        return "Monitors Cisco Meraki switch transceiver telemetry through the Meraki API."
    if "meraki" in lower:
        return "Monitors Cisco Meraki infrastructure through SNMP."
    if "cucm" in lower or "axl" in lower or "mgcp" in lower:
        return "Monitors Cisco Unified Communications services and related voice components."
    if "nexus" in lower:
        return "Monitors Cisco Nexus 9000 switches, interfaces, health, and inventory through SNMP."
    if "cisco ios" in lower or "c8300" in lower:
        return "Monitors Cisco IOS network devices, interfaces, and hardware health through SNMP."
    if "ucs" in lower:
        return "Monitors Cisco UCS Manager infrastructure and hardware health through SNMP."
    if "wlc" in lower or "aireos" in lower:
        return "Monitors Cisco wireless LAN controllers and access-point availability through SNMP."
    if "fortigate" in lower or "ssl vpn" in lower or "ipsec" in lower:
        return "Monitors FortiGate appliance health, interfaces, and VPN state."
    if "vertiv" in lower or "liebert" in lower or "emerson" in lower:
        return "Monitors Vertiv/Liebert power or cooling equipment through SNMP."
    if "nutanix" in lower:
        return "Monitors Nutanix Prism Element clusters, hosts, and storage through HTTP."
    if "vmware" in lower:
        return "Monitors VMware infrastructure, hypervisors, virtual machines, and datastores."
    if "ricoh" in lower or "mfp" in lower:
        return "Monitors Ricoh multifunction printers, supplies, and print-job status."
    if "exagate" in lower:
        return "Monitors Exagate environmental sensors, including temperature and humidity."
    if "idrac" in lower:
        return "Monitors Dell iDRAC9 server hardware health through SNMP."
    if "raritan" in lower or "kvm" in lower:
        return "Monitors Raritan remote KVM appliance health through SNMP."
    if "tp-link" in lower or "omada" in lower:
        return "Monitors TP-Link/Omada network devices and interfaces through SNMP."
    if "storage" in lower or "storafe" in lower:
        return "Provides generic SNMP monitoring for storage infrastructure."
    if "snmp cisco configuration" in lower:
        return "Tracks Cisco device configuration data through SNMP."
    return f"Zabbix monitoring template for {name}."


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)

    with args.source.open(encoding="utf-8-sig") as handle:
        export = yaml.safe_load(handle)["zabbix_export"]
    export = anonymize_labels(export)

    group_definitions = export.get("template_groups", [])
    removed_values: set[str] = set()
    used_names: set[str] = set()
    index_rows = []
    redactions = 0

    for template in export.get("templates", []):
        name = template.get("template") or template.get("name") or "Template"
        group_names = {group.get("name") for group in template.get("groups", [])}
        document = {"version": export["version"]}
        groups = [copy.deepcopy(g) for g in group_definitions if g.get("name") in group_names]
        if groups:
            document["template_groups"] = groups
        if export.get("host_groups"):
            document["host_groups"] = copy.deepcopy(export["host_groups"])
        document["templates"] = [copy.deepcopy(template)]

        triggers = [
            copy.deepcopy(trigger) for trigger in export.get("triggers", [])
            if contains_template_reference(trigger, name)
        ]
        graphs = [
            copy.deepcopy(graph) for graph in export.get("graphs", [])
            if graph_belongs_to_template(graph, name)
        ]
        if triggers:
            document["triggers"] = triggers
        if graphs:
            document["graphs"] = graphs

        redactions += sanitize(document, removed_values)
        base = slug(name)
        filename = f"{base}.yaml"
        suffix = 2
        while filename in used_names:
            filename = f"{base}-{suffix}.yaml"
            suffix += 1
        used_names.add(filename)

        output_path = args.output / filename
        with output_path.open("w", encoding="utf-8", newline="\n") as handle:
            yaml.safe_dump(
                {"zabbix_export": document}, handle, allow_unicode=True,
                sort_keys=False, width=4096, default_flow_style=False,
            )
        index_rows.append((name, filename, english_summary(name)))

    for stale_path in args.output.glob("*.yaml"):
        if stale_path.name not in used_names:
            stale_path.unlink()

    for path in args.output.glob("*.yaml"):
        with path.open(encoding="utf-8") as handle:
            generated = yaml.safe_load(handle)["zabbix_export"]
        if sensitive_residue(generated):
            raise RuntimeError(f"A sensitive field remains populated in {path.name}")

    readme = [
        "# Box Zabbix Templates", "",
        "Individually importable templates exported from the Box template group.", "",
        "Credential and environment-specific macro defaults have been cleared. Configure required secrets, usernames, community strings, API keys, URLs, and addresses at the host level before use.", "",
        "| Template | File | Description |", "|---|---|---|",
    ]
    readme.extend(
        f"| {name.replace('|', '\\|')} | [{filename}]({filename}) | {summary} |"
        for name, filename, summary in sorted(index_rows, key=lambda row: row[0].lower())
    )
    readme.extend(["", f"Templates: {len(index_rows)}", ""])
    (args.output / "README.md").write_text("\n".join(readme), encoding="utf-8", newline="\n")
    print(f"templates={len(index_rows)} redactions={redactions} removed_values={len(removed_values)}")


if __name__ == "__main__":
    main()
