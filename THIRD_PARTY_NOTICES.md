# Third-party sources in the reproducibility package

The following source materials are included so that readers can inspect the
archived inputs and reproduce the downstream analyses. Inclusion does not
change their ownership, licenses, or terms. The project's MIT license applies
only as described in `DATA_RIGHTS.md`.

## NICE Framework Components v2.2.0

- **Files:** `data/v2-2-0_nf_components.json` and
  `scenario/data/v2-2-0_nf_components.json`.
- **Reuse in project artifacts:** NICE Work Role and Task identifiers, names,
  descriptions, and relationships also appear in mappings under
  `data/all_models/` and `scenario/output/all_models/`, and in archived judge
  samples under `llm-annotation/`. The source terms continue to apply to those
  reproduced NICE fields.
- **Source and credit:** National Institute of Standards and Technology (NIST),
  Workforce Framework for Cybersecurity (NICE Framework), Components v2.2.0.
  Official file: <https://csrc.nist.gov/csrc/media/Projects/cprt/documents/nice/v2-2-0_nf_components.json>.
- **Original terms:** NIST's [copyright, fair-use, and licensing statements for
  data](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications)
  apply. The NIST non-SRD data distribution statement is included in
  [`NIST_DATA_NOTICE.txt`](NIST_DATA_NOTICE.txt). The original JSON snapshot
  is unmodified; project mapping and annotation files created in 2026 select
  and combine NICE fields with ATT&CK and ENISA material. Do not label the
  NIST JSON as MIT-licensed project code. NIST should be acknowledged as the
  source; no NIST endorsement is implied.

## MITRE ATT&CK STIX data

- **File:** `scenario/data/enterprise-attack.json`.
- **Reuse in project artifacts:** ATT&CK identifiers, names, descriptions,
  tactics, and mitigation text also appear in the stored mappings, analysis
  results, and judge samples. MITRE's terms continue to apply to reproduced
  ATT&CK content in those files.
- **Source and credit:** The MITRE Corporation, MITRE ATT&CK. Official
  [ATT&CK data and terms](https://attack.mitre.org/resources/terms-of-use/).
- **Original terms:** MITRE's ATT&CK Terms of Use permit research,
  development, and commercial use subject to their stated conditions. Preserve
  the copyright designation and license when distributing a copy; the full
  license from MITRE's official ATT&CK STIX data repository is included in
  [`ATTACK_LICENSE.txt`](ATTACK_LICENSE.txt). The
  attribution for this package is: "© 2026 The MITRE Corporation. This work is
  reproduced and distributed with the permission of The MITRE Corporation."
  MITRE does not sponsor or endorse this project.

## ENISA Threat Landscape reports and derived mappings

- **PDF distribution:** The three source PDFs are not in this package.
  [Official download links and archived-copy SHA-256 values](scenario/data/1-ENISA/README.md)
  are provided for the 2023, 2024, and 2025 v1.2 editions.
- **Source and credit:** European Union Agency for Cybersecurity (ENISA),
  *ENISA Threat Landscape* 2023, 2024, and 2025. The derived
  `scenario/data/enisa_attack_mapping_2024.csv` and
  `scenario/data/enisa_attack_mapping_2025.csv` were compiled for this study
  from the reports; ENISA remains the source of the underlying material.
  ATT&CK identifiers or descriptions retained in these mappings also remain
  subject to MITRE's terms.
- **Original license:** The copyright notices in the source PDFs state
  [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/)
  for ENISA-owned content unless otherwise noted. Credit ENISA and indicate
  changes in derived material. This project is not endorsed by ENISA.
- **Official policy:** <https://www.enisa.europa.eu/sites/default/files/2024-12/enisa-ipr-policy-public-version.pdf>.

## Cost inputs and citations

`data/salary_sources.csv` identifies external career and crosswalk references
and the authors' own salary-range estimates (S3) used to prepare
`data/role_costs.csv`, `scenario/data/role_costs.csv`, and
`data/NICE_Cost_Model_42.xlsx`. Both authors confirmed that S3 is their own
compiled estimate; it has no external source URL. These estimates were compiled from
several public sources (U.S. Bureau of Labor Statistics, CyberSeek, ISC2, PayScale,
and Glassdoor), and the source of each figure was not recorded. They are kept for
comparison and are not used in the results of the paper. The archive does not
reproduce the cited salary publications or services. The estimates are
research inputs, not a grant of rights over any cited external publication.

The costs used in the paper are built in `official_costs_v2/` from these sources:

- **U.S. Bureau of Labor Statistics.** `sources/oesm25nat.zip` is the national file of
  the Occupational Employment and Wage Statistics of May 2025
  (<https://www.bls.gov/oes/tables.htm>). `sources/ecec.csv` copies the figures used from
  the Employer Costs for Employee Compensation release of September 2026
  (<https://www.bls.gov/news.release/ecec.nr0.htm>). BLS does not endorse this project.
- **ETO-CSET NICE-O*NET Crosswalk.** `sources/crosswalk.csv` is an extract of 23 rows
  (<https://eto.tech/dataset-docs/nice-onet-crosswalk/>). ETO's terms of use
  (<https://eto.tech/tou>) license its resources under
  [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) unless otherwise
  specified. That license, and not the MIT license, applies to this file and to the
  occupation links taken from it in `data/role_soc.csv` and `data/role_costs.csv` of the
  same directory. The extract keeps only the rows used here. ETO does not endorse this
  project.
