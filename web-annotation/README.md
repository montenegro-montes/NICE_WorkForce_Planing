# ATT&CK–NICE annotation study

A blinded, English-language human annotation application built with Streamlit and Supabase.
The workforce-planning application lives in `../web-force/app.py`; source CSVs remain shared. This study has its
own entry point, dependencies, modules, administration page, and database migration under `web-annotation/`.

The public GitHub source includes the application code, schema, and example configuration,
but no participant database, real credentials, or response exports. Candidate-pair inputs
are stored separately under `scenario/output/`. Public source access can reveal the
automatic queue metadata, so a future live blinded study should use a private source
repository or a separately controlled input set.

## Existing architecture and actual data mapping

The original application uses Streamlit tabs for workforce planning, recommendations, threats,
and budgets. Its broad dependencies and user flows are independent of the annotation study,
so the study reuses its local NICE and ATT&CK data rather than importing its UI modules.

Read-only inputs relative to the repository root:

- `scenario/output/analysis_results/attack_nice_manual_audit/attack_nice_candidates.csv`: 500 rows.
- `scenario/output/analysis_results/attack_nice_manual_audit/attack_nice_blinded.csv`: fallback candidates.
- `scenario/output/analysis_results/attack_nice_manual_audit/attack_nice_codex_prelabels.csv`: queue metadata.
- `scenario/data/enterprise-attack.json`: official technique wording from the local STIX snapshot.
- `data/v2-2-0_nf_components.json`: all 962 NICE v2.2.0 Tasks, sorted by identifier.

| Actual source column | Use |
| --- | --- |
| `case_id` | Technique case only: 50 distinct cases, ten rows each; **not** a pair ID |
| `attack_id` + `nice_task_id` | Stable SHA-256-derived pair identity and source joins |
| `attack_name`, `attack_description` | Validated against STIX; display official snapshot wording |
| `attack_tactics` | Retained in the study record; the card displays the official STIX tactic |
| `nice_task_description` | Display canonical wording from the full NICE catalogue |
| `attack_bert_rank` | Hidden rank priority: Top-1, then Top-5, then others |
| `attack_bert_score` | Hidden distance from the documented 0.25 threshold |
| `codex_label` | Map `UNCERTAIN`/`RELEVANT`/`NOT_RELEVANT` to `AI_*` queue strata |
| `codex_rationale`, `codex_confidence`, `needs_human_review` | Never rendered; not human evidence |
| `expert_label`, `expert_notes` | Empty in this audit; not imported as human responses |

The loader recognizes explicit aliases for common alternative column names, validates joins,
rejects duplicate technique–Task pairs, fingerprints the original sources, and handles absent
rank, score, disagreement, and control columns. It does not infer model disagreement from a
human-review flag. For another study use `load_dataset(..., threshold=None)` when no threshold
is documented, update the deployment loader inputs, and provision a separate database.

## Participant review cards

`src/ui.py` displays the ATT&CK technique and NICE Task in equally sized bordered
columns on large screens. At narrow widths, the cards stack vertically. Review
guidance, relevance labels, confidence, and submission controls follow both cards.
Long descriptions and code fragments wrap inside the cards.

`src/official_context.py` reads the existing local ATT&CK and NICE snapshots. The UI
caches that context; it does not download metadata during Streamlit execution.
Optional context is kept separate from the candidate records, dataset fingerprint,
sampling metadata, and Supabase vote payloads. Missing fields show `Not available`.

- ATT&CK context uses official platform fields, detection guidance, mitigation
  relationships, and procedure relationships. The newer detection-strategy and
  analytic objects in the snapshot provide guidance and log-source references when
  the legacy technique fields are absent.
- NICE context uses direct catalog relationships only. Knowledge and Skill
  statements are not inferred through a shared Work Role.
- The required T1217–T2055 example displays **Browser Information Discovery**, the
  full official description, the Task statement, and **IN-WRL-001 — Cybercrime
  Investigation**. The snapshot provides no direct Knowledge/Skill links for T2055
  and no mitigation relationship for T1217; those entries show `Not available`.
- Embedding model names, similarity, rank, automatic labels, other reviewers' votes,
  and pair vote counts are excluded from the participant cards.

## Run locally

Use Python 3.12. From the repository root:

```bash
python3.12 -m venv web-annotation/.venv
source web-annotation/.venv/bin/activate
python -m pip install -r web-annotation/requirements-dev.txt
python web-annotation/scripts/manage.py inspect
python -m pytest web-annotation/tests -q
./web-annotation/run.sh
```

Open `http://127.0.0.1:8502`. The launcher uses its own `.venv`, works from any working
directory, and defaults to local demo mode. Run `DEMO_MODE=false ./web-annotation/run.sh`
to use a configured Supabase study. Extra Streamlit options can be passed to the launcher.
Workforce uses port 8503, so both applications can run together.

Demo mode uses a clearly marked local SQLite database, preserves
responses across process restarts, and needs no credentials. Use a private recovery code to
resume. It is a local functional preview, not a production substitute for Supabase. Never
set `DEMO_MODE=true` on the public deployment. Demo mode is never an automatic error fallback.

The production dependency graph is pinned in `requirements.txt`; `requirements.in` records
intent. Regenerate deliberately using `uv pip compile web-annotation/requirements.in -o web-annotation/requirements.txt`
from the repository root, and rerun tests after changing versions.

Streamlit reads `.streamlit/config.toml` and `.streamlit/secrets.toml` from its working directory.
Running from `web-annotation/` loads the provided theme and configuration. For Community Cloud, copy the
non-secret config to repository-root `.streamlit/config.toml` if root is the working directory;
configure credentials in the Cloud secret editor, not in Git.

## Create and provision Supabase

These are operator instructions. No project is created by the application or test suite.

1. In [Supabase](https://supabase.com/dashboard), create a dedicated project, choose the region,
   and retain its database password securely.
2. Open the project's SQL Editor. Paste the **entire** `web-annotation/supabase/schema.sql` and run it as
   the project database owner. It is transactional and repeatable.
3. In project settings, obtain the project URL, publishable key, and server-only secret key.
   Modern keys are sent in the `apikey` header only. Legacy `anon` and `service_role` JWT keys
   are also supported as values of the respective settings below. See [Supabase API keys](https://supabase.com/docs/guides/api/api-keys).
4. Copy `web-annotation/.streamlit/secrets.toml.example` to `web-annotation/.streamlit/secrets.toml` locally. Fill in
   `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, and `SUPABASE_SECRET_KEY`. This path is Git-ignored.
5. Generate a random identity/signing secret locally:

   ```bash
   python -c 'import secrets; print(secrets.token_hex(32))'
   ```

   Store the output as `ANONYMIZATION_SECRET`. Do not rotate it casually: changing it breaks
   pseudonymous identity continuity. The provisioning function refuses changes once contributors exist.
6. Generate the administrator password hash:

   ```bash
   python web-annotation/scripts/manage.py password-hash
   ```

   Enter a unique password of at least 14 characters and place the returned scrypt hash in
   `ADMIN_PASSWORD_HASH`. Keep `AUTH_MODE = "public"`, `DEMO_MODE = false` initially.
7. Provision the secret and import the study atomically:

   ```bash
   python web-annotation/scripts/manage.py seed
   ```

   Expected output: `{"pairs": 500, "tasks": 962}` (JSON key order can differ). This operator-only
   command uses the service key on the local/server side. It stores the signing secret in a
   private PostgreSQL schema and inserts immutable dataset, Task, and pair records through
   restricted administrative functions. Running it again with the same dataset is safe.
   A changed dataset hash is rejected; use a new dedicated project for a new study version.
8. Start the production path locally:

   ```bash
   cd web-annotation
   streamlit run app.py --server.address 127.0.0.1
   ```

The `.env.example` documents equivalent environment variables; `.env` files are **not** loaded
automatically. The CLI reads local Streamlit secrets or exported environment variables.
Do not put secrets into command-line arguments, Git, screenshots, or public issue reports.

## Database security model

The participant path uses only the anon key plus short-lived HMAC-signed requests created on
the Streamlit server. Signatures bind the exact request text, action, expiry, pseudonymous ID,
contributor group, and payload. Neither the signing secret nor the signed requests reach the
participant browser. The recovery code cannot be used as a database signature. OIDC subjects
are HMAC-derived with the issuer included to avoid cross-provider collisions.

RLS is enabled on all public tables; there are deliberately no anon/authenticated row policies.
Explicit grants deny direct table reads and writes. `study_call` is the only anon-executable
study RPC; it validates the server signature before any read or write. Its `SECURITY DEFINER`
implementation has a fixed empty search path and fully qualified private objects. Do not add
permissive table policies or public execution grants to administrative functions.

Only the authenticated administration page and operator CLI read the service key. The key is
never used for ordinary registration, queue access, or annotation writes. Administrative data
is fetched as a consistent JSON snapshot, avoiding REST row limits and multi-request drift.
The service role has no UPDATE/DELETE grants on contributors or annotations. The database owner
can still perform deliberate maintenance; back up the database before administrative changes.

PostgreSQL enforces consent registration, label/confidence values, Task foreign keys, the
1,000-character comment cap, alternative-label consistency, dataset identity, and unique
`(contributor_id, pair_id)`. Timestamps come from PostgreSQL. A row lock serializes simultaneous
submissions to a pair. Duplicate retries return `already_saved` without changing the original;
a pair completed by other evaluators returns `pair_complete` and advances the UI without recording
an extra vote. On connection failure, the current draft remains available for retry.

The HMAC bridge trusts the Streamlit server, so server compromise is outside the public RLS
threat boundary. Public participation cannot guarantee one human per pseudonym. Profile data
is self-reported; the current release does not implement CAPTCHA or external fraud detection.
Administrator login uses scrypt, a five-second per-session retry delay, and a 15-minute expiry;
for broader administrative abuse protection, operate administration on a restricted deployment.

Sources: [Supabase RLS](https://supabase.com/docs/guides/database/postgres/row-level-security),
[database functions](https://supabase.com/docs/guides/database/functions).

## Optional OIDC and verified evaluators

1. Register an OIDC client with your chosen provider. For local use allow
   `http://localhost:8501/oauth2callback`; for Cloud allow
   `https://YOUR_APP.streamlit.app/oauth2callback`.
2. Set `AUTH_MODE = "oidc"`. Complete the `[auth]` block in the secrets example with the
   callback URL, a separate random `cookie_secret`, client ID/secret, and discovery URL.
   Access the local app through `localhost` when that is the registered callback origin.
3. Configure the provider to supply `iss` and `sub`. The application reads only those identity
   claims; it never persists names or email addresses. Streamlit and the identity provider
   manage authentication cookies and may process additional claims independently of study storage.
4. Authentication alone does not grant verified status. Before a vetted evaluator first
   registers, compute their identifier using the operator command:

   ```bash
   python web-annotation/scripts/manage.py oidc-identifier
   ```

   It prompts for issuer and subject, prints only the HMAC identifier, and does not store the
   inputs. Add the identifier to the `VERIFIED_IDENTIFIERS` secret array. All other users are
   community contributors. Group membership is fixed at first registration; vet participants
   before enrolling them rather than changing the allowlist mid-study.

Public and OIDC identities are distinct. Switching modes does not merge old pseudonyms.
A lost public recovery code cannot be recovered from the database; returning OIDC users can
re-establish their identity by signing in. See [Streamlit authentication](https://docs.streamlit.io/develop/concepts/connections/authentication).

## Deploy to Streamlit Community Cloud

1. Put the code in a GitHub repository you control. At minimum include `web-annotation/` (excluding
   ignored credentials, virtual environments, demo databases, exports, and release files),
   the three source CSVs, local ATT&CK STIX JSON, and local NICE JSON listed above. A private
   source repository helps preserve blinding of pair-level automatic metadata for participants.
   Do not publish the full working directory without reviewing unrelated files.
2. Sign in to [Streamlit Community Cloud](https://share.streamlit.io), connect that repository,
   choose the branch, and set the main file to `web-annotation/app.py`.
3. Choose Python 3.12 in Advanced settings. Community Cloud discovers `web-annotation/requirements.txt`
   next to the entry point. Add the populated secrets TOML in its Secrets editor.
4. Ensure the Supabase migration and `seed` command have finished, `DEMO_MODE` is false, and
   any OIDC callback URL matches the final application URL. Deploy only when ready.
5. Test consent, one vote, a retry, recovery-code resume, alternative suggestions, and the
   password-protected administration page. Confirm that no secrets or hidden metadata appear
   in rendered pages. Use the production-mode AppTest and SQL tests before real collection.

For stronger separation, omit the service key and admin hash on the public deployment and run
the administration page locally with the same database, or use the CLI for exports. Participant
registration and annotation do not need the service key after provisioning.

Official deployment guidance: [Community Cloud deployment](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app).

## Queue and consensus rules

Choose a nonempty eligible stratum with weights 70% uncertain / 15% relevant / 15% not relevant.
Within it sort by valid count, Top-1/Top-5 tier, known model disagreement, threshold distance,
and deterministic randomized tie-break. Missing optional values do not break selection.
Weights are normalized among available strata. Only 29 uncertain pairs exist, so 70% cannot
hold indefinitely across all completed evaluations. The queue stops offering a contributor's
previously submitted pairs, including skips. An unsubmitted draft may be shown after resuming.

Initially collect three valid votes. A 2/3 majority finishes; a three-way split raises the target
to five. At five, require a strict 3/5 majority; otherwise mark unresolved for future adjudication.
`UNABLE_TO_ASSESS` is preserved but does not contribute to valid counts, consensus, or agreement.
Community and verified votes share the operational target but are kept distinct in raw records,
administrative filters, and public exports. Within-group consensus is recomputed independently.

Optional `is_control` and `control_label` source columns must use boolean values and one of the
three substantive human labels. They remain hidden. Controls do not automatically discard any
participant's responses and are excluded from public releases and headline agreement metrics.

## Administration and exports

Open **Administration** and sign in with the password whose scrypt hash is configured.
The dashboard reports participants, responses, label counts, prelabel coverage, valid evaluation
histograms (0–5), disagreement, voting-target completion, pairwise agreement, nominal Krippendorff
alpha, and optional control accuracy. Alpha is undefined with insufficient comparable units or
no expected variation. It is not an accuracy measure. Five-vote unresolved cases remain flagged.

The protected ZIP download and CLI produce:

- `raw_annotations.csv`: original responses, restricted pseudonyms and provenance.
- `consensus.csv`: derived consensus and completion state, without overwriting raw responses.
- `pending_pairs.csv`: voting targets still open.
- `alternative_suggestions.csv`: alternative Task suggestions and explicit none-known choices.
- `summary.json`: aggregate dashboard metrics.

```bash
python web-annotation/scripts/manage.py export-private --output web-annotation/exports/run-001
python web-annotation/scripts/manage.py prepare-release --output web-annotation/release/v1.0.0
```

The second command requires an empty output directory and prepares only allowlisted aggregate
JSONL files, a provenance manifest, and a dataset card. It omits comments, participant identifiers,
profiles, exact response timestamps, controls, and individual alternative records. It does not
upload anything. Private CSV exports escape leading spreadsheet formula characters for safety;
original responses remain unchanged in PostgreSQL.

## Review and publish a Hugging Face dataset

1. Run `prepare-release` as above after collection. Inspect the exact output directory.
2. Complete its `README.md`: collection dates, study operator/contact, release version, counts,
   source citations, and limitations. Verify exact upstream ATT&CK/NICE notices and rights for
   the annotation compilation. **No dataset license is selected by this implementation.**
   The default public files reference technique/Task IDs without redistributing descriptions.
3. Decide and document the justified release license. Add the appropriate Hugging Face license
   metadata and any required notices. Preserve the source hashes in `provenance.json`.
4. When authorized to publish, install the uploader and log in locally:

   ```bash
   python -m pip install huggingface_hub
   hf auth login
   ```

5. Create a private staging dataset and upload the reviewed directory (replace the repo ID):

   ```python
   from huggingface_hub import HfApi
   api = HfApi()
   repo_id = "YOUR_ORG/attack-nice-human-annotations"
   api.create_repo(repo_id, repo_type="dataset", private=True, exist_ok=True)
   api.upload_folder(
       repo_id=repo_id,
       repo_type="dataset",
       folder_path="web-annotation/release/v1.0.0",
       commit_message="Release v1.0.0: reviewed aggregate annotations",
   )
   api.create_tag(repo_id=repo_id, repo_type="dataset", tag="v1.0.0")
   ```

6. Inspect the staged dataset, card, and files. Once approved for public release, use the
   Hugging Face repository Settings visibility control to make it public. Do not upload
   `web-annotation/exports/` or a private administrative ZIP. Pin the tag or commit in downstream work.

See [Hugging Face dataset upload guidance](https://huggingface.co/docs/hub/en/datasets-adding).
Source-term review is documented in `dataset_card/README.md`; reviewing the general policies
is not a substitute for verifying the actual distributions' notices.

## Tests

```bash
python -m pytest web-annotation/tests -q
```

Core and Streamlit AppTest coverage includes real-source immutability, pair uniqueness,
missing optional columns, 70/15/15 sampling, priorities, skips, escalation, reference-checked
alpha, blinding, consent, conditional alternatives, failures without draft loss, duplicate
retries, recovery after restart, administrative access, release privacy, and secret scanning.

To test actual SQL, create a **disposable local** PostgreSQL database named
`ciso_annotation_test` with `pgcrypto` available, and set its connection string:

```bash
TEST_DATABASE_URL='host=127.0.0.1 port=5432 dbname=ciso_annotation_test user=postgres' \
  python -m pytest web-annotation/tests -q
```

Never point this at a production database. The integration fixture truncates study tables in
that explicitly named local test database and creates Supabase-like roles. It checks repeated
migration/import, actual RLS/grants, signatures, consent, constraints, server timestamps,
concurrent duplicate and target enforcement, abstentions, escalation, and immutable dataset
versions. Without that environment variable these integration tests are explicitly skipped.
Live Supabase gateway credentials and a real OIDC provider are needed for the final hosted
integration smoke test; local PostgreSQL tests do not validate those external services.
