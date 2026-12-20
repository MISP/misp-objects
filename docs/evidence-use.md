# Connecting a judgment to its evidence

For each claim, create one `intelligence-judgment`. Connect it to evidence using `supported-by`, `contradicted-by` or `cites` (context). Use `supersedes` from a new judgment to an earlier one when revising an assessment. Preserve the earlier reasoning.

When different publications draw on the same material, create an `evidence-use` object for each contribution you need to distinguish. For example, two reports quote one capture and the second also includes a new interview.

| Source | Relationship | Target |
| --- | --- | --- |
| Use 1 | describes | Judgment about the displayed text |
| Use 1 | references | Report A |
| Use 1 | based-on | Capture |
| Use 2 | describes | Same judgment |
| Use 2 | references | Report B |
| Use 2 | based-on | Same capture |

Set both uses to `shared-origin`. Record the passage in `locator` and explain the shared acquisition in `rationale`. The two annotations add no new observations. Assess the interview separately for the claim it addresses. Choose `unknown` when you cannot determine dependence. Use `intelligence-source-assessment` for the evaluation of a source itself.

A `collection-scope` object can also link to the judgment with `describes`. For example, record `no-match` for a completed search of a defined public archive, `unavailable` for an inaccessible archive and `not-examined` for a channel outside the study. Only the first gives a bounded negative result. Specify the searched interval separately from the time of collection.

Review whether the source identifiers, prose and links can be released to each audience. These templates disable IDS use and correlation by default. Distribution controls still apply.

## Separate source access, material reviewed and release authority

The [third EEAS FIMI threat report, Table 1](https://euvsdisinfo.eu/uploads/2026/01/EEAS-3rd-ThreatReport-March-2025-05-Digital-HD.pdf#page=17) distinguishes open, proprietary and classified data. These categories answer a different question from the material available to an assessor.

| Question | Where to record the answer | Example |
| --- | --- | --- |
| Who could access the underlying data? | Where authorised, explain the access conditions in `intelligence-source-assessment.comment` or a Note. Keep `source-type` for the collection discipline. | The publisher used proprietary platform data. |
| What did this analyst inspect? | Set `evidence-use.access` for each contribution and identify the passage in `locator`. Record `assessor`, `assessed-at` and limits in `rationale`. | The analyst saw only a released table. Choose `extract`. |
| What can a partner receive? | Check the release decision and the distribution of each record, attachment, Note and link. | The table is cleared for one partner. The underlying data remain withheld. |

A public page can be unavailable at review time. An authorised reviewer may inspect an original proprietary record. Neither fact grants redistribution rights. Record only information permitted on the system, including the existence of restricted sources.

## Make the observation reproducible

1. Preserve the permitted original location in `page-capture.url`, the acquisition time in `capture-date` and the archive locator in `archive-record-id`. If retaining a digest, identify the exact bytes hashed in `content-fingerprint.metadata` and store the digest in `sha256`. A digest of an extract identifies only that extract.
2. In `collection-scope`, distinguish `window-start` and `window-end` from `collected-at`. Record `method`, `channel`, `language`, `coverage` and `limitations`. Explain whether the evidence is technical, behavioural or both. Document alternatives and any shared acquisition before assessing independence.
3. Record the purpose, retention review date and responsible desk in an authorised Note. Minimise personal data and avoid copying restricted attachments into more widely shared objects. Review archive links and filenames as well as file contents.
4. For a response, describe the proposed action in `course-of-action.objective` and `description`. Record the actual intervention, time, observed result and remaining uncertainty in a dated Note or Event Report. A count of impressions gives no direct measure of persuasion.

See the [EEAS practical guide, pp. 8–9 and 13–14](https://www.eeas.europa.eu/sites/default/files/documents/2024/EEAS-DataTeam-OsintGuidelines-04-Digital.pdf#page=8) for collection planning and preservation.
