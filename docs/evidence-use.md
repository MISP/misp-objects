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
