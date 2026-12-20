# Representing Windows registry keys and values

In Registry Editor, the selected folder gives the **key path**. The right pane
lists the **values** under that key, with columns for name, type and data.
In a [registry-key](definition.json) object, `name` means the **value name**.
The last component of the key path stays in `key`.

## One value

For the [example in issue #361](https://github.com/MISP/misp-objects/issues/361),
use one object. The type below is illustrative. Include it only if known.

| Registry Editor | MISP relation | Example |
| --- | --- | --- |
| Key path | `key` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |
| Name | `name` | `Windows Update Host` |
| Type | `data-type` | `REG_SZ` |
| Data | `data` | `C:\Users\User\AppData\Roaming\Microsoft\Update\Host.exe` |

Here, `Run` is part of the key path. Appending `Windows Update Host` would
make a value look like a subkey and change the path used for correlation.

Keep the root in `key` even if you also record it in `root-keys`. For consistent
matching, use the same spelling of the root across a feed. For example,
`HKCU` and `HKEY_CURRENT_USER` refer to the same root but differ as text.
Use single backslashes in the form. In JSON, write `"HKCU\\SOFTWARE"` for `HKCU\SOFTWARE`.

- **Key only.** If the source reports only a path, supply `key` alone.
- **Unnamed (default) value.** Omit `name` and record the observed data and type.
  Registry Editor's `(Default)` label is a placeholder. Use a comment to
  distinguish a confirmed unnamed value from a name missing in the source.
- **Partial evidence.** Leave unknown fields out. The template requires at least
  one of `key`, `name` or `data`. An absent `name` alone does not establish
  that the value was unnamed.

## Multiple values under one key

Create one `registry-key` for the path and any key metadata, such as
`last-modified`. Put **each** value in its own
[registry-key-value](../registry-key-value/definition.json) object.
Add a `contains` reference from the key to each value.

```text
registry-key  key=HKCU\Software\Example
  ├─ contains → registry-key-value  name=Theme     data=Dark  data-type=REG_SZ
  └─ contains → registry-key-value  name=FontSize  data=12    data-type=REG_DWORD
```

This keeps each name paired with its own data and type. Leave the value
fields off the parent. Each child requires `data`. If a value's data is
missing, preserve that observation in a comment or the source evidence
instead of inventing a value.

## Importing existing records

A standalone `regkey|value` attribute has only two parts. It cannot carry
the key path, value name and data as three independent fields. Check the
source format before splitting a path. A final component can be a genuine
subkey. If its role is ambiguous, preserve the original attribute.

For STIX 2 `windows-registry-key`, map `key` to `key` and each entry in
`values` to `name`, `data` and `data-type` (STIX `data_type`). The
[MISP STIX converter](https://github.com/MISP/misp-stix/blob/de87f4ae3551d43860625a642c731de52aa8ff82/misp_stix_converter/stix2misp/converters/stix2_observable_objects_converter.py#L780-L810)
uses the same parent-to-child direction for multiple values.
