# Embedding model revisions

The mapping code pins these Hugging Face revisions for future runs:

| Model | Cached revision |
| --- | --- |
| `basel/ATTACK-BERT` | `81e30f983a822c606825507b63ae318a6830a8a2` |
| `sentence-transformers/all-MiniLM-L6-v2` | `1110a243fdf4706b3f48f1d95db1a4f5529b4d41` |

Both revisions are present as complete local Hugging Face snapshots. The
`basel/ATTACK-BERT` cache also contains revision
`49e9f3aa158e5aebca9109c5c781590e27e638d5`, but only its
`model.safetensors` file is cached; it is not a complete model snapshot.

As a provenance check, the complete snapshots were loaded offline with the
current Python 3.12 environment (`sentence-transformers==6.0.1`). For each
model, eight technique--Task pairs sampled across the archived 2024 A and
2025 C output files were encoded with the text templates in
`2-MapThreat/scenario_tasks.py`. The resulting technique cosine scores agreed
with the archived `technique_similarity_score` values to their stored four
decimal places. Maximum absolute differences were 0.000043 for ATTACK-BERT
and 0.000044 for MiniLM. This supports the selected revisions, but the original
experiment manifest records model IDs only, not revision hashes. The original
`sentence-transformers` version was not recorded; 6.0.1 is the version of the
current downstream reproduction environment, not a claim about the original
embedding run.
