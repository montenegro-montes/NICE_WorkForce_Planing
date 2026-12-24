# LLM annotation and LLM-bridge mapping (ATT&CK → NICE)

Supporting material for the paper *Cost-Aware Cybersecurity Workforce Capability Planning Using the NICE Workforce Framework*.

No human experts were available, so the ATT&CK-technique → NICE mapping was built and checked **with language models only**. Everything here is *model-based annotation*, not human validation. It should be read as such.

The folder holds three things:

1. **LLM annotation** of candidate technique–Task pairs produced by the embedding mapping (the paper's baseline).
2. **The two-step "LLM bridge"**, an alternative mapping that first picks the NICE Work Roles involved in a technique and then the Tasks of those roles.
3. **Blind LLM judges** that rate pairs, with test–retest repeats to measure judge stability.

## Layout

```
llm-annotation/
├── README.md
├── scripts/                      all code (run from inside this folder)
├── 01_embedding_pairs_annotation/  LLM labels on embedding-based candidate pairs
├── 02_bridge_pilot/                first bridge pilot (Task-only, 32 roles)
├── 03_model_runs/                  raw per-model bridge outputs
├── 04_consensus/                   pairs selected by both models (the mapping)
└── 05_judges/                      blind judge samples, labels and keys
```

### `scripts/`

| File | Purpose |
|---|---|
| `llm_annotate.py` | Asks an LLM (Claude, or Ollama models) to label embedding candidate pairs as relevant / uncertain / not relevant. |
| `bridge_map.py` (v7) | Pilot bridge: ATT&CK description + mitigations + detection guidance → NICE Tasks of a fixed set of roles. Also holds shared helpers (NICE/ATT&CK loading, Ollama client). |
| `bridge_roles.py` (v3) | Final two-step bridge. Step 1 selects roles per technique, step 2 labels Tasks of each selected role as `DIRECTLY_RELEVANT` or `CONTEXT_DEPENDENT`. `run` executes one model, `consensus` keeps pairs chosen by ≥ 2 models (`--min-votes 2`). |
| `run_ransomware.sh` | Driver used for the 42-role extension: retries techniques with no roles, then runs the other 30 roles in blocks. One model per call. |
| `judge_sample.py` | Builds blind samples (proposed vs. not proposed pairs, shuffled, no origin shown), writes the secret key, and scores returned labels. |
| `rebuild_consensus_42roles.sh` | Rebuilds the final consensus from the raw runs in `03_model_runs/` and checks it is byte-identical to `04_consensus/consensus_42roles/`. |
| `null_bridge.py` | Random-mapping baseline for the bridge (1,000 draws, seed 7, deterministic: techniques and Tasks are iterated in sorted order, and roles are the 42 `work_role` elements) reported in the Supplementary Material. |
| `recompute_judge_analyses.py` | Recalculates agreement, retrieval, bridge-judge and test--retest statistics from the archived labels; it does not call any model. |

`bridge_roles.py` and `judge_sample.py` import `bridge_map.py`, so keep the three together. Input data are looked up by walking up the directory tree for `data/v2-2-0_nf_components.json` (NICE v2.2.0 components) and `scenario/data/enterprise-attack.json` (MITRE ATT&CK), which are **not** included here.

### `01_embedding_pairs_annotation/`
- `out/`: labels from Claude Sonnet 5.5, Qwen2.5:7b and Llama3.1:8b on 500 candidate pairs (Krippendorff's α = 0.34; agreement with the first pre-labels κ ≈ 0.09).
- `sample2/`: a second random sample of 400 embedding pairs, labelled by Claude. Only about 1 % were directly relevant, which motivated the bridge.

### `02_bridge_pilot/`
- `bridge_out/`: first Task-only bridge outputs (Llama3.1:8b, Qwen2.5:7b).
- `pilot_bridge_mapping.csv`, `out_roles_consensus.csv`: early pilot mapping and role consensus. Kept for the record, superseded by `04_consensus/`.

### `03_model_runs/`
Raw outputs of `bridge_roles.py run`, one folder per model and block. `roles_llama*` = `llama3.1:8b`, `roles_qwen14*` = `qwen2.5:14b`. Plain folders = 2025 techniques with the initial 12 roles (plus the retry of techniques left without roles), `_2024` = 2024 techniques, `_new` = the other 30 roles for all ransomware techniques. Together these three folders per model are the complete input of the 42-role consensus (`scripts/rebuild_consensus_42roles.sh`). `_superseded_before_retry/` holds earlier copies taken before the retry step; they are **not** used. Each contains `*_roles.csv` (step 1), `*_tasks.csv` (step 2) and `*.done` (resume log). Both models run at temperature 0, one pass, locally with Ollama.

### `04_consensus/`
Pairs selected by **both** models. Each folder has `consensus_roles.csv` (technique–role), `consensus_tasks.csv` (technique–Task–role) and, where present, an extended tier.

| Folder | Content |
|---|---|
| `consensus_pilot_32roles/` | Pilot: 32 roles, 473 technique–role pairs (+ `consensus_roles_extended.csv`, analysed only as a sensitivity tier). |
| `consensus_2024_ransomware/` | Same procedure for the 2024 scenario techniques. |
| `consensus_42roles/` | **Final mapping**: 187 techniques were evaluated across the 42 NICE Work Roles. The consensus CSVs contain 1,016 technique–role pairs for 177 techniques and 2,544 technique–Task–role triples for 175 techniques; 33 roles receive at least one technique. Two roles (OG-WRL-014, DD-WRL-004) mostly fail in step 2 for both models, so their Task-level pairs are incomplete (a stated limitation). |

### `05_judges/`
Blind rating by three LLM judges (GPT-6.2 Astra, Claude Sonnet 5.5, Gemini 4 Neon).

| Folder | Content |
|---|---|
| `judge_pilot_32roles/` | Pilot judging of the 32-role bridge: main, comparison-with-embeddings and extended-tier samples. |
| `judge_42roles/` | Final 160-pair sample (80 technique–role, 80 technique–Task; half proposed, half not), labels `chatgpt.csv`, `claude.csv`, `gemini.csv`, and test–retest repeats `rep_*.csv`. |
| `judge_1048_pairs_embedding/` | Second-judge labels on the 1,048 embedding pairs used in the paper (`second_judge_labels.csv`, `chatgpt_pares_paper.csv`, `gemini_pares_paper.csv`) and stability repeats on 200 and on all 1,048 pairs (`repeat_200/`, `repeat_1048/`). `prompt_variation/` holds the second instructions (`prompt_variant_2.txt`), the batches sent to the judges, and the labels of GPT-6.2 Astra (`astra_*.csv`) and Claude Sonnet 5.5 (`claude_*.csv`): batch A is the same 1,048 pairs, and batch B the 305 further ATTACK-BERT pairs that complete the 2024 ransomware scenario. |

`for_judges/` folders contain exactly what a judge received (shuffled sample and instructions). The first instructions, in Spanish, are in `judge_1048_pairs_embedding/for_judges/instrucciones_pares_paper.txt`; the Supplementary Material of the paper gives an English translation. The labels of the original screening (GPT-5.6 Sol) are in `scenario/output/analysis_results/attack_nice_embedding_variant_comparison/`, and its label definitions are in Section 6.1.1 of the paper. The exact prompt of that screening was not preserved. Files named `*_NO_ENVIAR*` (Spanish for "do not send") are the **secret keys** that map sample ids back to their origin. Never give them to a judge, because that would unblind the evaluation.

## Pipeline

```
ATT&CK technique ─┬─ description + mitigations + detection
                  └─► step 1: LLM picks NICE Work Roles   ┐ llama3.1:8b and qwen2.5:14b,
                      step 2: LLM labels Tasks of roles   ┘ temperature 0, one pass
                              │
                              ▼ keep pairs chosen by both models   → 04_consensus/
                              ▼ sample proposed vs. not proposed   → judge_sample.py
                              ▼ blind rating by 3 LLM judges       → 05_judges/
```

Run from `scripts/`. Example: `python3 bridge_roles.py run --model openai:llama3.1:8b --techniques T1486,T1490 --out ../03_model_runs/roles_demo` (set `OPENAI_BASE_URL=http://localhost:11434/v1` and `OPENAI_API_KEY=ollama` for Ollama), then `python3 bridge_roles.py consensus --dirs <llama folders joined with +> <qwen folders joined with +> --out <dir>`. Full 42-role launcher: `bash scripts/run_ransomware.sh openai:llama3.1:8b roles_llama roles_llama_2024 roles_llama_new` from `llm-annotation/`.

## Main results (all model-based)

- Final consensus: 1,016 technique–role pairs, 2,544 technique–Task–role pairs, 13.1 Tasks per technique on average; model agreement on roles κ = 0.57.
- Blind judges, share of strict "yes": proposed vs. not proposed technique–role pairs, GPT-6.2 Astra 70 % vs. 5 %, Claude Sonnet 5.5 43 % vs. 0 %. Gemini 4 Neon answered "context" for most items and does not discriminate.
- Compared with the embedding mapping, the bridge is more selective and agrees only weakly with it. Role-level saturation in the paper arises from projecting Tasks onto roles, not from the mapping alone.

## Limitations

- Judges and annotators are language models, not experts. Absolute levels depend on the judge. Human validation is left as future work.
- Single configuration (temperature 0, one pass). Two small open models (8B and 14B) give moderate role-level agreement.
- Part of the Claude labels were produced in the same system that generated the samples, although the key was never consulted.
