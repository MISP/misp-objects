# MISP object relationships

`definition.json` is the catalogue of relationship names offered to MISP users.
An object reference has a source and a target; read its description in that order.
For example, `document --authored-by--> person` and
`person --is-author-of--> document` express the same authorship with reversed
endpoints. An `opposite` must point to the relationship that reverses those
endpoints, and the other entry must point back.

Not every relationship needs an opposite. Do not infer that a relationship is
symmetric or transitive merely because it lacks inverse metadata. Friendship
or a reported attitude can be one-sided.

## Download endpoints

A download can involve three distinct objects:

- `process --downloaded/downloads--> file`: downloader to downloaded artifact.
- `file --downloaded-from/downloads-from--> URL`: artifact to origin.

These are not inverse edges: reversing the first would connect the file to the
downloader, not to the URL. Version 56 removes the incorrect inverse metadata
between these pairs while retaining all four identifiers and their endpoint
meanings. Consumers that previously relied on that metadata should review their
reverse-edge handling; the catalogue update does not rewrite stored references.

## Legacy spellings

Existing identifiers remain accepted. Use the following spellings for new
references; the catalogue does not automatically rename old references.
Here `␠` represents one trailing ASCII space.

| Legacy identifier | Preferred identifier |
| --- | --- |
| `is-allied-with␠` | `is-allied-with` |
| `preceeds` | `precedes` |
| `ambivalient-of` | `ambivalent-of` |

`precedes` places the earlier object at the source and the later object at the
target, like `followed-by`. It is not a same-direction alias of `preceded-by`.
`targeted-by` and `is-targeted-by` are both retained; prefer `targeted-by` for
new MISP references because it is the declared opposite of `targets`.

The capitalized XFN identifiers are preserved. In particular,
`source --Child--> target` means the target is the source's child, whereas
`source --Parent--> target` means the target is the source's parent.
These have the directions of `parent-of` and `child-of`, respectively.
Do not lowercase imported labels or infer reciprocal friendship automatically.

## Format tags and standard-specific directions

`format` records the catalogue's vocabulary/format associations. Its tags alone
are not a specification of an exporter mapping or a guarantee that a term is a
native predicate in the named standard. MISP imports catalogue entries
regardless of whether they carry the `misp` tag.

The [STIX 2.1 specification, section 3.7](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html)
defines `derived-from` with the original object at the source and the derivative
at the target. The catalogue retains this published direction despite its
unintuitive name. `based-on`, `extracted-from` and `retrieved-from` place the
dependent item at the source; converting between them can require reversing
endpoints.

STIX allows user-defined relationship types, but exporters must still enforce
its endpoint types and lowercase ASCII/digit/hyphen restriction. Capitalized XFN
labels and the padded legacy identifier require an explicit export mapping.
Similarly, a `foaf` tag does not establish a native FOAF predicate; consult the
[FOAF vocabulary](https://xmlns.com/foaf/spec/) before choosing a mapping.

## Infrastructure and exercise relationships

Version 57 adds 71 names used by the
[Synthetic Exercise World clusters](https://github.com/MISP/Synthetic-Exercise-World-Format/tree/55a495f7b1013a1c22d86f070b6825ec27f234c9/relationships).
These names let producers describe infrastructure, services and exercises in
object references. The catalogue does not convert Galaxy links automatically.

| Source → relationship → target | Interpretation |
| --- | --- |
| `operator → operates-in → country` | Service area. Use `located-in` for geographic containment and `operates-from` for a base of operations. |
| `route → terminated-by → terminal` | A physical endpoint. The terminal `terminates` the route even when the route is out of service. |
| `supply route → delivers-to → depot` | The depot receives the shipment. In `carrier → delivers → package`, the target is the item delivered. |
| `facility → powered-via → feed` | A supply path. Follow `feed → draws-from → distribution area` for its upstream source. |
| `service → uses-satellite → satellite` | Service infrastructure. A satellite listed in a snapshot with `includes-satellite` may be outside a particular site's view. |
| `scenario → exercise-coordination-with → organisation` | A contact for the scenario. It does not assert that the organisation took part in a real event. |

Check the endpoints before mapping a Galaxy link with a familiar name.

- **Observation.** The [seismic extension](https://github.com/MISP/Synthetic-Exercise-World-Format/tree/55a495f7b1013a1c22d86f070b6825ec27f234c9/extensions/seismic)
  uses `observed-by` with a station as the target. For object references use
  `fault → monitored-by → station` or `station → monitors → fault`.
  The existing `observed-by` requires an event as its target and retains
  `observed` as its opposite.
- **Service.** Use `airport → served-by → tower` when the airport receives
  the service. In the existing object relationship `serves`, the target
  describes the service itself. These roles have no declared inverse.
- **Supply.** `supplies` and `supplied-by` reverse the supplier and recipient.
  In `site → receives-via → route`, the target is the route. Reversing
  that link with `supplies` would lose the distinction between the route and
  the supplier.

## Publication relationships

Version 58 adds three directed relationships used in the
[Nacre Almanac](https://github.com/MISP/Synthetic-Exercise-World-Format/tree/f5649d699c852b215acd83e4ef3975347c3ea7b4/extensions/nuclear-arsenals).
Each describes the role of the target in a publication.

| Source → relationship → target | Interpretation |
| --- | --- |
| `record → illustrated-by → flag` | The flag illustrates the record. Use `represents` for the separate link from the flag to its country. |
| `register → lists-declaration → declaration record` | The register lists a declaration record, even when the figure is missing. Listing alone says nothing about verification. |
| `edition → has-index-entry → subject` | The edition indexes the subject. The target is the subject itself, such as a service or place. |

Use `references` for a general citation. Use `publishes` when the source
acts as the publisher. A single edition can index many subjects without
listing declarations for them. None of these three roles implies a reverse link.

## Financial oversight and payment processing

Version 59 adds two pairs of reciprocal relationships. For example, a bank
can contract with a payment processor while both answer to the same authority.

| Source → relationship → target | Reverse relationship |
| --- | --- |
| `authority → regulates → bank` | `bank → regulated-by → authority` |
| `processor → processes-payments-for → bank` | `bank → uses-payment-processor → processor` |

Regulatory oversight alone implies neither ownership nor operational control.
Use `reports-to` to identify a report recipient. A trade association can
receive reports from members without regulating them.

The payment roles identify a service arrangement. They say nothing about
the payer, payee or outcome of an individual transaction. Keep `processed-by`
for processing by a program and `served-by` for a general service provider.

## MISP Galaxy relationships

Version 61 adds 36 relationships used in the
[MISP Galaxy cluster data](https://github.com/MISP/misp-galaxy/tree/9224a59c126ae51db5fa80bc28b8c4f46d813d85/clusters).
Match names exactly, including the uppercase `TOE` used by SCOR.
`threat → mitigated-by → countermeasure` is the reverse of
`countermeasure → mitigates → threat`.

Check the endpoints when converting a Galaxy link to an object reference.
The [D3FEND generator](https://github.com/MISP/misp-galaxy/blob/9224a59c126ae51db5fa80bc28b8c4f46d813d85/tools/gen_mitre_d3fend.py#L196-L218)
links a defensive technique to an offensive technique using the verb for
an intermediate digital artifact. For example, `encrypts` describes what
Disk Encryption does to data on disk. The linked offensive technique
identifies where that data is relevant.

- In D3FEND, `terminates` can mean stopping a process and `validates` can
  describe checking an artifact. In object references, `terminates` identifies
  a route endpoint and `validates` links a validation result to the item checked.
- The [DORRA ransomware entry](https://github.com/MISP/misp-galaxy/blob/9224a59c126ae51db5fa80bc28b8c4f46d813d85/clusters/ransomware.json#L51990-L51998)
  uses `DORRA → derived-from → Makop`. Reverse these endpoints for the
  catalogue's STIX direction, `Makop → derived-from → DORRA`.

To list missing names with both repositories checked out side by side,
run this from the misp-objects root. An empty array indicates full coverage.

```bash
jq -n '[input.values[].name] as $known |
  ([inputs.values[].related[]?.type] | unique) - $known' \
  relationships/definition.json ../misp-galaxy/clusters/*.json
```

## Validation

From the repository root, run:

```bash
jsonschema -i relationships/definition.json schema_relationships.json
./tools/validate_opposites.sh
python3 -B -m unittest discover -s tests -v
```

The shell entry point delegates to a JSON-aware Python validator. It checks
unique names, nonempty descriptions/formats, name whitespace, existing inverse
targets and reciprocal inverse links. The exact historical `is-allied-with␠`
identifier is the sole exception to the name-whitespace rule. XFN capitalization
is valid. An optional path allows validation of another catalogue:

```bash
./tools/validate_opposites.sh /path/to/definition.json
```

These checks also run in `validate_all.sh`. The full script normalizes JSON and
requires a clean Git tree. Normalize edited JSON before committing and bump the
catalogue version whenever its definitions change; retain the catalogue UUID.

## Further vocabulary work

Similar names are not automatically interchangeable. Clarifying imported
payment/award roles (`paid`, `awarded-to`), registrar versus registrant
(`registered`, `registered-to`), and injector/payload/destination roles needs
representative producer data before changing their established meanings.
Domain additions such as document holding or evidentiary relevance should
define their endpoints and explain how they differ from existing relationships.
