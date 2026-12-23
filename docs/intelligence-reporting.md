# Intelligence requests and reports

[FM 34-35, Appendix C](https://irp.fas.org/doddir/army/fm34-35/Appc.htm) shows how a request, a reply, a report and a summary carry different information. The figures below come from the [12 December 1990 edition](https://irp.fas.org/doddir/army/fm34-35/toc.htm). The [22 May 1987 edition](https://www.bits.de/NRANEU/others/amd-us-archive/FM34-35%281987%29.pdf) discusses reporting and dissemination in Chapter 3 and has no Appendix C.

## Example exercise

A logistics desk asks how many portable generators and pumps are available. An observer sends a report. The desk receives a reply citing that report and a summary at the end of the shift. The identifiers and counts below are fictional.

| Source object | Relationship | Target object |
| --- | --- | --- |
| `intelligence-response` A-7 | references | `intelligence-request` Q-7 |
| `intelligence-response` A-7 | references | `intelligence-report` R-4 |
| `intelligence-report` R-4 | includes | `intelligence-report-item` 01 |
| `intelligence-report` R-4 | includes | `intelligence-report-item` 02 |
| `intelligence-summary` S-1 | summarizes | `intelligence-report` R-4 |

Use MISP object UUIDs for these links. Keep the sender's identifiers in the attributes, especially when the referenced message is unavailable.

### Request and reply

For the Request for Intelligence Information ([RII, Figure C-6](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_6)), record Q-7 in `request-id` and the question in `narrative`. A reply might be desired by 10:00 UTC and still useful until noon. Record those deadlines separately in `desired-time` and `latest-time-of-value` when the date is known. Keep each area description and its dimensions in one `area-of-interest`. For a status inquiry, create another request with Q-7 in `previous-request`.

Create a separate `intelligence-response` object ([RRII, Figure C-7](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_7)) for each reply. A-7 carries the original request reference in `request-reference` and R-4 in `related-report`. A reply can point to an existing report without repeating its contents. Use `narrative` for a direct answer or interim update.

### Report and equipment entries

For the Intelligence Report ([INTREP, Figure C-2](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_2)), record R-4 in `report-id`. Map EXER to `exercise-name`, the MSGID originator to `reporting-unit` and HEADING to `heading`. SOURCE supplies `source-type`, `activity-dtg` and `evaluation`. Preserve the message time separately in `message-dtg`. Populate `activity-time` and `date-time` only when the corresponding timestamps can be resolved. Keep report-wide amplifying details in `narrative`.

Use one item per table row so the counts stay attached to the right models. Retain the local row number as text.

| element-id | equipment-name | equipment-model | quantity |
| --- | --- | --- | --- |
| 01 | Generator | G-2 | 3 |
| 02 | Pump | P-1 | 8 |

A simple list of equipment can still use `enemy-equipment` on the report. Use `intelligence-source-assessment` for separate source grading and `intelligence-dissemination` for delivery and acknowledgement.

### Period summary

For the Intelligence Summary ([INTSUM, Figure C-3](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_3)), set `report-id` to S-1 and use `period-start` and `period-end` for the shift covered. Preserve abbreviated bounds in `reported-period`. Repeat `section` with its heading and text together. An explicit “nothing significant to report” (NSTR) is different from an omitted section.

Apply the appropriate MISP distribution settings to every object and attachment before sharing. A classification field or a link to a restricted report does not enforce access controls on related records.
