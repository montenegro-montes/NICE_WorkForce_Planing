"""Participant rendering accepts only an explicit public-data projection."""
import streamlit as st
from .consensus import LABELS
from .data_loader import public_pair
from .official_context import load_official_context, pair_context

LABEL_TEXT = dict(zip(LABELS, ("Directly relevant", "Context-dependent or indirectly relevant",
                             "Not relevant", "Unable to assess / Skip")))


def alternative_visible(label):
    return label == "NOT_RELEVANT"


@st.cache_data(show_spinner=False)
def official_catalogs():
    # Read local snapshots once per cache lifecycle, never over the network.
    return load_official_context()


def show_context(fields):
    for title, value in fields.items():
        st.markdown(f"**{title}**")
        if isinstance(value, str) and value.strip():
            st.write(value)
        elif isinstance(value, (list, tuple)) and any(isinstance(v, str) and v.strip() for v in value):
            for item in value:
                if isinstance(item, str) and item.strip():
                    st.write(item)
        else:
            st.write("Not available")


def render_pair(pair, tasks):
    p = public_pair(pair)
    p.update(pair_context(p, official_catalogs()))
    st.subheader("Review this pair by answering the questions below")
    st.html("""
    <style>
    .st-key-review_pair_cards [data-testid="stColumn"] { min-width: 0; }
    .st-key-review_pair_cards [data-testid="stMarkdownContainer"],
    .st-key-review_pair_cards a { overflow-wrap: anywhere; }
    .st-key-review_pair_cards pre, .st-key-review_pair_cards code {
        white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word;
    }
    @media (max-width: 640px) {
        .st-key-review_pair_cards [data-testid="stHorizontalBlock"] { flex-direction: column; }
        .st-key-review_pair_cards [data-testid="stColumn"] { width: 100%; flex: 1 1 100%; }
    }
    </style>
    """)
    with st.container(key="review_pair_cards"):
        left, right = st.columns(2, gap="large")
        with left:
            with st.container(border=True, height="stretch"):
                st.caption("MITRE ATT&CK TECHNIQUE")
                st.markdown(p.get("attack_id") or "Not available")
                st.subheader("**" + (p.get("attack_name") or "Not available") + "**")

                with st.expander("Official description", expanded=False):
                    st.markdown("**Tactic:** " + (p.get("attack_tactic") or "Not available"))
                    st.write(p.get("attack_description") or "Not available")

                with st.expander("More ATT&CK context"):
                    attack_context = {
                        "Platforms": p.get("attack_platforms"),
                        "Data Sources": p.get("attack_data_sources"),
                        "Detection guidance": p.get("attack_detection"),
                        "Mitigations": p.get("attack_mitigations"),
                        "Procedure examples": p.get("attack_procedure_examples"),
                    }

                    for title, value in attack_context.items():
                        if value not in (None, "", [], {}, "Not available"):
                            with st.expander(title):
                                show_context({"": value})
                if p.get("attack_source_url"):
                    st.link_button("View official MITRE ATT&CK page", p["attack_source_url"])
                else:
                    st.caption("Official source: Not available")
        with right:
            with st.container(border=True, height="stretch"):
                st.caption("NICE TASK")
                st.write(p.get("nice_task_id") or "Not available")
                st.subheader(p.get("nice_task_statement") or p.get("nice_task_description") or "Not available")
                with st.expander("More NICE Task context"):
                    show_context({
                        "Associated Work Roles": p.get("nice_work_roles"),
                        "Related Knowledge Statements": p.get("nice_knowledge_statements"),
                        "Related Skill Statements": p.get("nice_skill_statements"),
                        "NICE Framework version": p.get("nice_framework_version"),
                        "Official source": p.get("nice_official_source"),
                    })
                    st.caption("Knowledge and Skill statements are shown only when directly linked to this Task in the source catalog.")
                if p.get("nice_source_url"):
                    st.link_button("View official NICE Framework page", p["nice_source_url"])
                else:
                    st.caption("Official source: Not available")

    st.caption(
    "**Review guidance:** Assess whether the cybersecurity work described "
    "by the NICE Task could meaningfully address, investigate, detect, "
    "respond to, or otherwise support the handling of the adversary behavior. "
    "Shared words alone do not establish relevance."
    )
    st.divider()

    key = p["pair_id"]
    with st.container(border=True):
        st.markdown("### 1. How relevant is this NICE Task to addressing the ATT&CK technique?")

        label = st.radio(
            "Relevance",
            LABELS,
            index=None,
            format_func=LABEL_TEXT.get,
            key=f"label_{key}",
            label_visibility="collapsed",
        )

    with st.container(border=True):
        st.markdown("### 2. Confidence")

        confidence = st.radio(
            "Confidence",
            ("HIGH", "MEDIUM", "LOW"),
            index=None,
            horizontal=True,
            key=f"confidence_{key}",
            label_visibility="collapsed",
        )

    #label = st.radio("1. How relevant is this NICE Task to addressing the ATT&CK technique?",
     #                LABELS, index=None, format_func=LABEL_TEXT.get, key=f"label_{key}")
    #confidence = st.radio("2. Confidence", ("HIGH", "MEDIUM", "LOW"), index=None, horizontal=True, key=f"confidence_{key}")

    alternative, no_known = None, False
    if alternative_visible(label):
        choice = st.selectbox("Suggest a better NICE Task (optional)",
                              ["", "NO_ALTERNATIVE"] + [t for t in sorted(tasks) if t != p["nice_task_id"]],
                              format_func=lambda t: "No suggestion" if not t else "No suitable alternative known"
                              if t == "NO_ALTERNATIVE" else f"{t} — {tasks[t]}", key=f"alternative_{key}")
        no_known = choice == "NO_ALTERNATIVE"
        alternative = choice if choice not in ("", "NO_ALTERNATIVE") else None

    comment = st.text_area("Comment (optional)", max_chars=1000, key=f"comment_{key}",
                           help="Please do not include names, email addresses, or other personal information.")
    return {"pair_id": key, "human_label": label, "confidence": confidence,
            "alternative_task_id": alternative, "no_alternative_known": no_known, "comment": comment}
