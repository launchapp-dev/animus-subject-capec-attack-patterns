# animus-subject-capec-attack-patterns

CAPEC attack patterns subject backend for Animus.

## Install

```bash
animus plugin install launchapp-dev/animus-subject-capec-attack-patterns --require-signature
```

## Configuration

Optional environment:

- `CAPEC_DATA_URL` defaults to `https://capec.mitre.org/data/xml/views/2000.xml.zip`.
- `CAPEC_ID` filters to one attack pattern such as `CAPEC-1` or `1`.
- `CAPEC_ABSTRACTION` filters by abstraction such as `Meta`, `Standard`, or `Detailed`.
- `CAPEC_STATUS` filters by native CAPEC status such as `Draft`, `Stable`, or `Deprecated`.
- `CAPEC_SEVERITY` filters by severity such as `Low`, `Medium`, or `High`.
- `CAPEC_QUERY` applies a local text query to attack pattern metadata.
- `CAPEC_INCLUDE_DEPRECATED` includes deprecated CAPEC entries when set to `true`.
- `CAPEC_LIMIT` caps each list page between 1 and 200 patterns. Defaults to `50`.

## Subject Kind

This plugin serves `capec.attack_pattern` subjects. Subject ids are shaped as:

```text
capec.attack_pattern:CAPEC-1
```

The plugin maps CAPEC XML `Attack_Pattern` entries to Animus subjects. CAPEC id,
abstraction, native status, likelihood, severity, related CWEs, taxonomy
mappings, prerequisites, skills, resources, consequences, mitigations, examples,
and raw CAPEC metadata are preserved in `custom`.

## Source

The default source is the official CAPEC comprehensive dictionary XML download:

- `https://capec.mitre.org/data/downloads.html`
