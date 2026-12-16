# Zabbix Templates

A collection of individually importable Zabbix templates from the Box template group.

The published YAML files have been sanitized: credential and environment-specific macro defaults are empty. Configure required usernames, passwords, API keys, SNMP community strings, URLs, and addresses at the host level after importing a template.

## Template index

See the [English template index](templates/README.md) for all 50 templates, download links, and short descriptions.

## Regenerating the collection

```bash
python -m pip install -r scripts/requirements.txt
python scripts/publish_box_templates.py zbx_export_templates.yaml templates
```

The source export may contain production credentials and must never be committed.

