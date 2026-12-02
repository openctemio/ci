### Changed: decided results stay in SARIF, marked suppressed

- A result OpenCTEM already decided (not a real issue, duplicate, accepted risk, covered by an approved rule) is no longer removed from the SARIF file. It is kept with a SARIF suppression (`kind: external`, `status: accepted`) whose justification names the decision, the rule that covers it and a link when the platform gives them, never a person. A code host that tracks alerts then shows it as dismissed instead of fixed.
- The step summary lists these results in a collapsed "Hidden by decision" section (rule, place, decision, link; at most 50 rows). The counts, the local gate and the merge request report still leave them out.
- The upload reply's decided results may carry `rule_name` and `url`; a link is used only when it is an absolute `https` URL without credentials.

### Upgrade notes

- No pipeline change. A code scanning view that showed a decided result as fixed will show it as dismissed on the next upload.
