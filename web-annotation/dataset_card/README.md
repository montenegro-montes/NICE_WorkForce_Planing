---
language:
- en
task_categories:
- text-classification
tags:
- cybersecurity
- human-annotation
- mitre-attack
- nice-framework
pretty_name: ATT&CK–NICE Human Relevance Study
---

# ATT&CK–NICE Human Relevance Study

Status: release preparation template. No license is asserted. Complete the release date,
study operator/contact, collection period, participant counts, and release tag before publication.
The generated `provenance.json` records the actual imported source hashes and configuration.

## Provenance and scope

MITRE ATT&CK enterprise technique names/descriptions come from the repository's
`scenario/data/enterprise-attack.json` STIX snapshot. Its release number is not documented;
identify it by SHA-256, not an assumed current ATT&CK version. NICE Task descriptions and
the full 962-Task search catalogue come from NICE Framework Components v2.2.0,
`data/v2-2-0_nf_components.json`, credited to NIST.

The candidate audit contains 500 pairs across 50 techniques, drawn from the 106 ransomware
techniques with ten stored candidates in the combined ENISA 2024–2025 scenarios. Original
selection was proportional to first tactic, seed 42, with mandatory inclusion of T1485.
The 2025 mapping was preferred for techniques appearing in both years. This is a selected
ransomware candidate sample, not the entire ATT&CK × NICE universe.

Existing configuration identifies `basel/ATTACK-BERT`, variant A: technique weight 1.0,
tactic weight 0.0, mitigation weight 0.0, top-k 10, similarity threshold 0.25.
Embeddings were not recomputed for annotation. Model revision and original inference-library
versions were not recorded in the audited files and must not be invented.
The wider repository also contains MiniLM and other variants, but they did not generate
this candidate set. Exact Codex prelabel model revision/prompt is undocumented.

Evidence: `audit_summary.md`, `benchmark_source_report.md`, and
`data/all_models/experiment_config.json` in the source repository.
The 50 `case_id` values each identify ten candidates; the app derives a stable pair ID from
technique ID plus Task ID. It never treats `case_id` as a unique pair ID.

## Labels

- `DIRECTLY_RELEVANT`: the Task has a direct operational connection to addressing the technique.
- `CONTEXT_DEPENDENT`: relevance is indirect or depends on the operational context.
- `NOT_RELEVANT`: no defensible task-specific connection is identified.
- `UNABLE_TO_ASSESS`: abstention or insufficient expertise; excluded from consensus and agreement.

Confidence is self-reported as `HIGH`, `MEDIUM`, or `LOW`; it does not weight votes.
Automatic prelabels (`AI_UNCERTAIN`, `AI_RELEVANT`, `AI_NOT_RELEVANT`) organize the queue only.
They are not human responses or ground truth. Initial prelabel counts are 29/113/358 respectively.
Evaluators never see automatic labels, similarity, rank, models, controls, or other responses.

## Sampling and consensus

At each draw, choose among nonempty eligible prelabel groups with weights 70/15/15.
Redistribute weights proportionally when groups are exhausted. Within a group prefer fewer
valid ratings, Top-1 then Top-5, known model disagreement, smaller distance to the documented
threshold, and a seeded SHA-256 tie-break. Missing optional metadata is neutral.
The seed is derived from dataset hash, pseudonymous participant ID, and number of prior
responses. The restricted raw record stores seed, strategy version, application version,
dataset hash, and database-generated timestamp. Concurrent arrivals may change eligibility.
Group proportions are targets for available draws, not guarantees for the full final dataset;
the small uncertain stratum will exhaust early. No participant sees an already-submitted pair,
including a skipped pair, when using the same identity. Unsubmitted drafts can reappear.

Three valid independent votes are requested initially. A 2/3 majority finishes a pair.
Three distinct votes expand the target to five; a strict majority of 3/5 yields consensus.
At five without a strict majority the pair is complete but unresolved, requiring separate
adjudication. Abstentions do not advance the target. All raw responses remain immutable.
The operational queue uses pooled valid ratings; exported community and verified consensus
is recalculated within each group and can therefore remain pending despite pooled completion.
Controls, when provided, are hidden, do not automatically invalidate contributors, and are
excluded from public exports and headline agreement.

Percentage agreement means matching unordered rating pairs divided by all comparable rating
pairs. Nominal Krippendorff alpha uses variable-rater coincidence weighting, excludes units
with fewer than two valid ratings, and is undefined with insufficient units or no expected
variation. These statistics describe consistency, not correctness.

## Release schema and privacy

`community_consensus.jsonl` and `verified_consensus.jsonl` contain pair/technique/Task IDs,
dataset hash, valid_count, target, consensus_label, completion, disagreement, and unresolved
flags. `*_vote_counts.jsonl` contain counts per pair, human label, and confidence.
`provenance.json` contains dataset manifests and source SHA-256 hashes.
Public files omit comments, individual annotation IDs, contributor IDs, recovery codes,
profile attributes, exact annotation times, and alternative suggestion records.
These public files do not reproduce technique or Task descriptions.

Restricted operator exports preserve raw annotations and alternatives for research audit.
They must not be uploaded as public data. Publication of individual-level raw votes would
require a separate privacy/reidentification review and an explicit consent basis.
Participants consent to this study and publication of aggregate responses.
OIDC authentication alone does not verify expertise: only operator-vetted, HMAC-allowlisted
identities are grouped as verified. Other OIDC contributors remain community contributors.

## Limitations and intended use

Open participation brings self-selection, uneven expertise, correlated raters, potential
multiple pseudonyms, and malicious participation. Public recovery codes provide identity
continuity, not proof of unique humans. Losing a code prevents recovery without OIDC.
Experience and familiarity are self-reported. Verified/community results must be reported
separately; authenticated does not mean expert. Quotas, candidate retrieval, context-dependent
interpretations, incomplete coverage, and control design all affect findings.

Suitable for exploratory evaluation of candidate mappings; not a validated security control
catalogue, certification, or evidence that a workforce task prevents a technique. Historical
benchmark metrics in the broader project are not established by these annotations.

## Source terms and license status

Reviewed official source policies on 2026-09-06:

- [MITRE ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/): copying ATT&CK
  content carries notice/license retention conditions. Retain applicable MITRE notices if
  descriptions are redistributed. ATT&CK is a MITRE trademark; no endorsement is implied.
- [NIST copyright and data terms](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications):
  terms distinguish employee-created non-SRD works, third-party works, and foreign rights;
  attribution and applicable notices must be checked for the exact NICE distribution.
- [NICE Framework](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center).

No blanket license is selected for this combined dataset. The release maintainer must verify
exact source distribution notices and rights for the human-derived compilation, record the
chosen license and rationale, and add the appropriate Hugging Face metadata before release.
Reviewing general policies is not proof that every upstream item shares one license.
