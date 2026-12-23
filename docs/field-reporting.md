# Field observations, situation reports and collection plans

The [12 December 1990 edition of FM 34-35](https://irp.fas.org/doddir/army/fm34-35/toc.htm) gives examples of messages, worksheets and narrative documents in [Appendix C](https://irp.fas.org/doddir/army/fm34-35/Appc.htm). Use a separate object for each observation, requirement or assignment that needs its own context. Keep the original document in a `report` object or a MISP Event Report when the wording and layout matter.

## Choosing a template

| Figure | Source format | How to represent it |
| --- | --- | --- |
| [C-1](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_1) | Meaconing, intrusion, jamming and interference report feeder (MIJIFEEDER) | Use `radio-interference` for the affected system, symptoms, effects and response. Link a `radio-signal-observation` for each reported signal or band. |
| [C-4](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_4) and [C-10](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_10) | Electronic intelligence and electronic warfare tasking messages (ERTM and EWRTM) | Keep the directives as documents. Extract a stated information need or assignment where appropriate. A request does not establish that the activity took place. |
| [C-5](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_5) and [C-15](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_15) | Tactical report (TACREP) and spot report | Use one `field-observation` per sighting. The SALUTE elements map to `size`, `activity`, `location`, `unit`, `reported-time` and `equipment`. A TACREP can also contain a signal observation. |
| [C-8](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_8) | Tactical electronic intelligence report (TACELINT) | Use `radio-signal-observation` for the reported detection, designation and location estimate. Keep the estimate and its uncertainty together. Use `sigmf-recording` for supporting signal samples when available. |
| [C-9](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_9) | Electronic warfare mission summary (EWMSNSUM) | Keep the mission history in a `report`. Link independently documented observations. A mission entry alone does not establish an effect on a receiver. |
| [C-11](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_11) | Order message | Preserve the order, its sections and references in the original document. |
| [C-12](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_12) | Situation report (SITREP) | Use `situation-report` for changes, readiness, logistics and the issuing authority’s evaluation. Use `includes` for individual sightings. |
| [C-13](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_13) | Intelligence estimate | Keep the analysis in an Event Report. Use `intelligence-judgment` for individual conclusions, alternatives and confidence, following the [evidence guidance](evidence-use.md). |
| [C-14](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_14) | Intelligence annex | Preserve the annex with its parent document. Extract each priority intelligence requirement (PIR) or information requirement (IR) into a `collection-requirement`. |
| [C-16](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_16) and [C-17](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_17) | Collection plan worksheets | Record the question and its indicators once. Create a `collection-assignment` for each agency assigned to an entry. In C-16 an X marks a candidate and a circled X marks a confirmed assignment. |
| [C-18](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_18), [C-19](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_19) and [C-20](https://irp.fas.org/doddir/army/fm34-35/Appc.htm#figc_20) | Coordination folder, card and charts | These show different views of the same requirements and assignments. Keep receipt of an answer separate from its subsequent distribution in `intelligence-dissemination`. |

A spot report can stand alone as a `field-observation`. If an existing `intelligence-report` already contains all six SALUTE fields for one sighting, keep them there. Separate observations help when a single message describes several sightings at different places or times.

## Example from a fictional service outage

A dispatch desk receives two reports of static and delayed messages. One includes a frequency range from a receiver log. The origin of the disruption is unknown.

1. Record each affected receiver in a separate `radio-interference` with `symptom` set to “static” and `effect` set to “delayed messages”. Leave `interference-type` unset. Record the receiver location on this object.
2. For the first report only, create a `radio-signal-observation`. Record the band limits in hertz and preserve the original strength scale in `signal-strength`. Leave `frequency-hz` empty when only the limits are available. Record an emitter location only if the source supplies an estimate.
3. Record the question “Which service desks experienced delays?” as an IR. The indicator “late acknowledgement” describes what would count as evidence. Assignments A and B refer to the same requirement. Only the team handling A has returned a report. Leave B's `received-at` and `answer-reference` empty. Use `collection-scope` to describe what was actually checked when that information is available.
4. The shift SITREP covers 06:00 to 12:00 UTC with an assessment current as of 11:45. Keep the cutoff in `as-of` separate from `period-end`. Two field teams report different restoration times. Give each sighting its own `field-observation` so its team, place and time stay together.

| Source | Relationship | Target |
| --- | --- | --- |
| First interference report | references | Signal observation from the receiver log |
| Assignment A | references | Service delay requirement |
| Assignment B | references | Service delay requirement |
| Returned report | references | Assignment A |
| Shift SITREP | summarizes | Each interference report |
| Shift SITREP | includes | Each field observation |

Use object UUIDs for links. Local identifiers may recur across plans or exercises. For observations with resolved timestamps, use the object's first and last seen times. Preserve incomplete times in `reported-time` or `reported-period` without inventing a date or time zone.

These templates disable automatic correlation and IDS use by default. Review the distribution of each object, link and attachment separately, especially when source references, locations or assessments have different release restrictions.
