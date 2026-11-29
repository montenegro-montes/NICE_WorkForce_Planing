"""Password-protected administration; no sensitive reads before authentication."""
import time
import streamlit as st
from src.database import admin_snapshot, DatabaseError
from src.reports import reports, private_archive
from src.security import verify_password
from src.settings import setting


def render():
    st.title("Study administration")
    encoded = setting("ADMIN_PASSWORD_HASH")
    if not encoded:
        st.info("Administration is disabled until an administrator password hash is configured.")
        return
    if time.time() > st.session_state.get("admin_until", 0):
        st.session_state.pop("admin_snapshot", None)
        with st.form("admin_login"):
            password = st.text_input("Administrator password", type="password")
            submitted = st.form_submit_button("Sign in")
        if submitted:
            if time.time() < st.session_state.get("admin_retry_after", 0):
                st.error("Please wait before trying again.")
            elif verify_password(password, encoded):
                st.session_state.admin_until = time.time() + 900
                st.rerun()
            else:
                st.session_state.admin_retry_after = time.time() + 5
                st.error("Sign-in failed.")
        return
    if st.button("Sign out"):
        st.session_state.pop("admin_until", None)
        st.session_state.pop("admin_snapshot", None)
        st.rerun()
    st.caption("Private research data. Access expires after 15 minutes.")
    if not setting("SUPABASE_SECRET_KEY") or not setting("SUPABASE_URL"):
        st.info("Configure the server-side administrative Supabase credentials to view responses.")
        return
    try:
        snapshot = admin_snapshot(setting("SUPABASE_URL"), setting("SUPABASE_SECRET_KEY"))
    except DatabaseError as exc:
        st.error(str(exc))
        return
    group = st.selectbox("Contributor group", ("all", "community", "verified"))
    report = reports(snapshot, group)
    summary = report["summary"]
    a, b, c = st.columns(3)
    a.metric("Responses", summary["responses"])
    b.metric("Participants", summary["participants"])
    c.metric("Pairs with disagreement", summary["disagreement_pairs"])
    st.progress(summary["progress"], text=f"{summary['complete_pairs']} / {summary['total_pairs']} pairs completed")
    st.caption("Completion means the voting target was reached; unresolved five-vote cases remain marked as unresolved.")
    st.subheader("Responses by category")
    st.dataframe([{"Label": k, "Responses": v} for k, v in summary["labels"].items()], hide_index=True)
    st.subheader("Coverage by automatic prelabel")
    st.dataframe([{"Group": k, **v} for k, v in summary["coverage"].items()], hide_index=True)
    st.subheader("Valid evaluations per pair")
    st.bar_chart(summary["valid_count_histogram"])
    st.caption("Abstentions do not count as valid evaluations. Controls are excluded from agreement statistics.")
    for key, title in (("pairwise_agreement", "Pairwise percentage agreement"),
                       ("krippendorff_alpha", "Krippendorff’s alpha (nominal)"), ("control_accuracy", "Control accuracy")):
        value = summary[key]
        st.metric(title, "Insufficient data" if value is None else f"{value:.3f}" if "alpha" in key else f"{value:.1%}")
    st.download_button("Export private research files", private_archive(report),
                       file_name=f"private-study-{group}.zip", mime="application/zip")
    st.caption("Includes raw annotations, consensus, pending pairs, and alternative suggestions. Do not upload this archive publicly.")
