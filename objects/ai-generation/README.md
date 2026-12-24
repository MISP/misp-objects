# AI generation

Use one `ai-generation` object per reported action. The required `action` says what
happened. Record why it happened in `purpose` only when the source supports it.
Keep distinct runs separate even if the same model and inputs were used.
A file alone may support an origin assessment without identifying any particular
generation action. In that case tag the file and leave the action unspecified.

## Example

A service log records a translation of a transcript for a multilingual archive.
The model publisher and service operator differ. A separate step later generates
an audio reading of the translation.

| Relation | Translation step |
| --- | --- |
| action | Translated a transcript from French to English |
| purpose | Multilingual archive |
| generation-id | archive-42 |
| model-name | Example Translator |
| model-provider | Example Research |
| service-provider | Example Archive |
| access-mode | api |
| automation-level | assisted |
| evidence | The service log identifies the model but omits the revision. |

Use object UUIDs for the following references. Each row points from source to target.

| Source | Relationship | Target |
| --- | --- | --- |
| Translation step | uses | Original transcript (file) |
| Translation step | creates | Translated transcript (file) |
| Original transcript | derived-from | Translated transcript |
| Reading step | uses | Translated transcript |
| Reading step | creates | Audio recording (file) |
| Translated transcript | derived-from | Audio recording |
| Translation step | supported-by | Service log (file) |

The MISP relationship catalogue defines `derived-from` with the original as source
and the derived item as target. Add this link only for a documented derivation.
A shared model or a file supplied as context alone does not establish one.

Link the action with `uses` to an existing `ai-model-component` if its name and
version are known. Reuse that object across actions. A shareable `ai-chat-prompt`
can also be an input. Neither model internals nor prompt text are required.

For multiple outputs, add one `creates` reference per output. Apply origin,
evidence and confidence tags to the relevant output attribute, such as its
SHA-256, so assessments can differ between files. Document competing accounts
separately. A detector score alone cannot identify the model or prove generation.
