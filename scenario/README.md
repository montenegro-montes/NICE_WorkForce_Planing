# Threat-scenario pipeline and stored research results

This directory contains the research pipeline, archived mappings, and stored downstream results included in the NICE_WorkForce_Planing repository. The Workforce application reads the corresponding precomputed mappings from `data/all_models/`.

Paths in prose and shell commands below are relative to the research workspace root unless stated otherwise. Links are relative to this README.

## Directory layout

| Path | Purpose |
| --- | --- |
| [1-ThreatEnisa/](1-ThreatEnisa/) | Extract ENISA-to-ATT&CK mappings from source reports |
| [2-MapThreat/](2-MapThreat/) | Retrieve NICE Tasks with embeddings and aggregate mappings into Work Roles |
| [3-Cost/](3-Cost/) | Workforce optimization, budget curves, and plots |
| [4-Analysis/](4-Analysis/) | Work Role breadth analysis |
| [5- analysis_results/](5-%20analysis_results/) | Sensitivity analyses and exploratory semantic audits |
| [data/](data/) | ENISA inputs, ATT&CK and NICE snapshots, and role costs |
| [output/](output/) | Stored mappings, experiment manifests, results, and figures |

## Scenario pipeline and stored results

The pipeline follows this sequence:

```text
ENISA reports → ATT&CK techniques → NICE Task retrieval → Work Role aggregation
                                                        ↓
                           Budget optimization → Coverage curves and analyses
```

The stored experiment configuration compares these semantic-context variants:

| Variant | Technique weight | Tactic weight | Mitigation weight |
| --- | ---: | ---: | ---: |
| A | 1.00 | 0.00 | 0.00 |
| B | 0.90 | 0.10 | 0.00 |
| C | 0.85 | 0.05 | 0.10 |

The baseline retains up to **10 Tasks per technique** with a minimum similarity of **0.25**. The [experiment configuration](output/all_models/experiment_config.json) and [run manifest](output/all_models/experiment_manifest.csv) record the stored mapping runs.

The two embedding model revisions now pinned for future mapping runs, and the
local evidence connecting them to sampled archived scores, are documented in
[MODEL_PROVENANCE.md](MODEL_PROVENANCE.md).

| Analysis | Stored artifacts |
| --- | --- |
| Task retrieval and Work Role rankings | [all_models](output/all_models/) |
| Greedy and MILP batch comparison | [greedy](output/batch_results_greedy/) · [MILP](output/batch_results_milp/) |
| Detailed workforce selections and curves | [greedy](output/results_greedy/) · [MILP](output/results_milp/) |
| Work Role breadth | [work_role_breadth](output/work_role_breadth/) |
| Threshold and top-k sensitivity | [sensitivity_tau_k](output/analysis_results/sensitivity_tau_k/) |
| Hybrid Coverage and ranking-weight sensitivity | [parameter_sensitivity](output/analysis_results/parameter_sensitivity/) |
| Semantic-context comparison | [variant comparison](output/analysis_results/attack_nice_embedding_variant_comparison/) |

### Running the pipeline

The pipeline has its own Python 3.12 environment in `scenario/.venv`. Its pinned direct dependencies are listed in `requirements.in`; the full installed-package snapshot is in the repository-root `requirements-lock.txt`. The existing `requirements.txt` contains the same snapshot. These files describe the current downstream reproduction environment, not a reconstruction of the original embedding-generation environment.

From the research workspace root, create or restore the environment:

```bash
python3.12 -m venv scenario/.venv
scenario/.venv/bin/python -m pip install -r requirements-lock.txt
scenario/.venv/bin/python -m pip check
```

Launch the interactive menu from `scenario/`. It uses `scenario/.venv/bin/python` by default; set `PYTHON_BIN` explicitly to use another interpreter.

```bash
cd scenario
bash execute_menu.sh
```

PDF extraction requires the ENISA source reports, and embedding generation requires access to the selected model weights. The menu writes into `scenario/output/`; use a separate working copy when comparing a rerun against stored artifacts. Installing dependencies and running the checks below do not rerun the experiments.

The reproducibility archive supplies [official ENISA PDF download links and
checksums](data/1-ENISA/README.md) instead of copies of the reports. The
downstream `reproduce.sh` command uses the stored mappings and does not need
the PDFs.

The τ/k sensitivity script writes its outputs under `scenario/output/analysis_results/sensitivity_tau_k/`.

## Reproducibility notes

- Keep the supplied data snapshots and stored rankings when reproducing downstream analyses. The two model revisions are now pinned for future mapping runs, but the original full dependency environment was not recorded, so regenerating all embeddings may still change the mappings.
- The current layout contains identical mappings in `data/all_models/` and `scenario/output/all_models/`. Workforce reads the former and the pipeline reads the latter. Removing either copy requires updating its consumers first.
- Coverage measures quantify coverage of the modeled NICE capabilities and retained ATT&CK–NICE associations; they are not measurements of real-world incident prevention.
- The paper's semantic relevance audit uses model-assisted labels. Those labels are not human-expert ground truth. Interpret strict and inclusive relevance criteria separately.
- The four images in `docs/figures/` are the application screenshots of the paper, taken with the costs of `official_costs_v2/`.
- The results in `scenario/output/` that depend on costs use `data/role_costs.csv`, the cost data of the first versions of the paper. The costs, budgets, and plans of the paper are in [official_costs_v2/](../official_costs_v2/).

For the one-command downstream reproduction from stored mappings, see
[REPRODUCE.md](../REPRODUCE.md).

## Pipeline checks

Run the local tests from the research workspace root using the pipeline environment:

```bash
scenario/.venv/bin/python -m unittest discover -s scenario/tests -p 'test_*.py'
```

The test file `tests/test_tactic_embedding_source.py` checks official tactic text and technique migration using the stored STIX snapshot. It does not download embedding models. The application scoring checks are documented in [web-force/README.md](../web-force/README.md).
