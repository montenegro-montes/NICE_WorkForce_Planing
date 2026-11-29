# ENISA source reports (download separately)

The Zenodo reproducibility ZIP does not redistribute the ENISA PDF reports.
Download the archived editions directly from ENISA if you need to rerun the
upstream PDF extraction. Save each file under this directory with the filename
shown below. The SHA-256 values identify the copies used to prepare the stored
ENISA-to-ATT&CK mappings; compare them after downloading.

| Local filename | Official ENISA PDF | SHA-256 of archived copy |
| --- | --- | --- |
| `ENISA Threat Landscape 2023.pdf` | [Download 2023](https://www.enisa.europa.eu/sites/default/files/publications/ENISA%20Threat%20Landscape%202023.pdf) | `1d02526d6514fe7c2dc865e337ad19fdf3810df53af5d99535a37a3855cd29bf` |
| `ENISA Threat Landscape 2024_0.pdf` | [Download 2024](https://www.enisa.europa.eu/sites/default/files/2024-11/ENISA%20Threat%20Landscape%202024_0.pdf) | `28b9cb3f8b12bac1ccae84ef1b36b74dfa5c53a3594e8634905c60e6f7ba1821` |
| `ENISA Threat Landscape 2025_v1.2.pdf` | [Download 2025 v1.2](https://www.enisa.europa.eu/sites/default/files/2026-01/ENISA%20Threat%20Landscape%202025_v1.2.pdf) | `379cba3629efda98bdfa429940b2ec22bacf367511f327c021aa5460b413f137` |

The downstream `reproduce.sh` workflow starts from archived mappings and does
not require these PDFs. The derived mapping CSVs remain in `scenario/data/`.
ENISA retains its original rights and license; see `THIRD_PARTY_NOTICES.md`
at the package root.
