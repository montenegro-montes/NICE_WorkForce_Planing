"""Run from the repository root: streamlit run web-annotation/app.py."""
from pathlib import Path
import sys

WEB = Path(__file__).resolve().parent
if str(WEB) not in sys.path:
    sys.path.insert(0, str(WEB))

import streamlit as st
from src import APP_VERSION, SAMPLING_STRATEGY
from src.data_loader import load_dataset, public_pair
from src.database import Supabase, DatabaseError
from src.queue_manager import select_pair
from src.security import identity, new_recovery_code
from src.settings import setting
from src.ui import render_pair

st.set_page_config(page_title="ATT&CK–NICE Mapping Validation Study", page_icon="🛡️", layout="wide")


@st.cache_data(show_spinner=False)
def dataset():
    return load_dataset()


def participant():
    st.title("ATT&CK–NICE Mapping Validation Study")
    st.caption("Help validate how cybersecurity work described in the NICE Workforce Framework relates to adversary behaviors described in MITRE ATT&CK.")
    demo = str(setting("DEMO_MODE", "false")).lower() == "true"
    #demo = False
    if demo:
        st.warning("Local demonstration — responses are stored only in a local test database and are not study contributions.")
        from src.demo import DemoDatabase
        db = DemoDatabase(setting("DEMO_DATABASE_PATH", str(WEB / "demo.sqlite3")))
        secret = "local-demo-identity-secret-not-for-production"
    else:
        required = ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY", "ANONYMIZATION_SECRET")
        if any(not setting(k) for k in required):
            st.info("The study is not open yet. The operator must configure the study database before participation is available.")
            return
        secret = setting("ANONYMIZATION_SECRET")
        if len(secret) < 32:
            st.error("The study configuration needs operator attention.")
            return
        try:
            db = Supabase(setting("SUPABASE_URL"), setting("SUPABASE_PUBLISHABLE_KEY"), secret)
        except ValueError:
            st.error("The study configuration needs operator attention.")
            return
    try:
        data = dataset()
    except (ValueError, OSError, KeyError):
        st.error("The study dataset is unavailable or invalid. Please contact the study operator.")
        return
    mode = setting("AUTH_MODE", "public")
    if mode not in ("public", "oidc"):
        st.error("The study authentication configuration needs operator attention.")
        return
    if "identifier" not in st.session_state:

        st.markdown(
            """
        Your assessments will be used to evaluate and improve the mapping between
                ATT&CK techniques and NICE Tasks used by the research prototype [NICE Workforce Planning project](https://github.com/montenegro-montes/NICE_WorkForce_Planing).

        You will review one ATT&CK technique and one NICE Task at a time.
        Participation is voluntary, and you can stop at any time. All responses are anonymous and confidential.
        """
        )
        #st.write("You will review one ATT&CK technique and one NICE Task at a time. Participation is voluntary, and you can stop at any time.")
        #st.write("We store your judgments, confidence, optional comments, broad professional profile, and a pseudonymous identifier. "
        #         "We do not request your name or email. Public dataset releases contain grouped vote counts and consensus, "
        #         "without participant identifiers, profiles, or individual comments.")
        if mode == "oidc":
            if not st.user.is_logged_in:
                if st.button("Sign in to participate"):
                    st.login()
                return
            try:
                identifier = identity(secret, issuer=st.user.get("iss"), subject=st.user.get("sub"))
            except ValueError:
                st.error("The identity provider did not supply the required claims.")
                return
            allowlist = setting("VERIFIED_IDENTIFIERS", "")
            if isinstance(allowlist, str):
                allowlist = [x.strip() for x in allowlist.split(",") if x.strip()]
            group = "verified" if identifier in allowlist else "community"
        else:



            if "recovery_code" not in st.session_state:
                st.session_state.recovery_code = new_recovery_code()

            left, right = st.columns([3, 2])
            with left:
                st.code("This is your private recovery code to resume your session later:",language=None)

            with right:
                st.code(st.session_state.recovery_code, language=None)

            with st.expander("Resume a previous session"):
                old_code = st.text_input("Private recovery code", type="password", key="resume_code")
                if st.button("Resume session"):
                    try:
                        identifier = identity(secret, code=old_code.strip())
                        state = db.state(identifier, "community", data["dataset_hash"])
                        if not state["registered"]:
                            st.error("This recovery code does not match a registered participant.")
                        else:
                            st.session_state.update(identifier=identifier, group="community", recovery_code=old_code.strip(),
                                                    session_count=0, finished=False)
                            st.rerun()
                    except (ValueError, DatabaseError) as exc:
                        st.error(str(exc))
            identifier = identity(secret, code=st.session_state.recovery_code)
            group = "community"



        with st.form("registration"):
            professional = st.selectbox("Professional profile", ("Academic/researcher", "Cybersecurity practitioner", "Student", "Other"), index=None)
            experience = st.selectbox("Years of cybersecurity experience", ("Less than 1 year", "1–3 years", "4–7 years", "8–15 years", "16+ years"), index=None)
            attack = st.selectbox("Familiarity with MITRE ATT&CK", ("None", "Low", "Medium", "High"), index=None)
            nice = st.selectbox("Familiarity with NICE Framework", ("None", "Low", "Medium", "High"), index=None)
            consent = st.checkbox("I consent to participate and to the use of my responses for this study and its public aggregate dataset.")
            start = st.form_submit_button("Start annotating", type="primary")
        if start:
            if not consent or any(x is None for x in (professional, experience, attack, nice)):
                st.error("Complete all profile fields and give consent before continuing.")
            else:
                try:
                    db.register(identifier, group, {"consent": True, "professional_profile": professional,
                        "experience_range": experience, "attack_familiarity": attack, "nice_familiarity": nice})
                    st.session_state.update(identifier=identifier, group=group, session_count=0, finished=False)
                    st.rerun()
                except DatabaseError as exc:
                    st.error(str(exc))
        return
    # OIDC cookies are managed by Streamlit; never retain a participant session after logout.
    if mode == "oidc" and not st.user.is_logged_in:
        st.session_state.clear()
        st.rerun()
    if mode == "oidc":
        try:
            active_identifier = identity(secret, issuer=st.user.get("iss"), subject=st.user.get("sub"))
        except ValueError:
            st.error("The identity provider did not supply the required claims.")
            return
        if active_identifier != st.session_state.identifier:
            st.session_state.clear()
            st.rerun()
    st.caption(f"Annotations in this session: {st.session_state.get('session_count', 0)}")
    if st.session_state.get("finished"):
        st.success("Thank you for contributing. Your submitted responses have been saved.")
        if mode == "public":
            st.write("Keep your private recovery code for a future visit.")
            st.code(st.session_state.recovery_code, language=None)
        if st.button("Continue annotating"):
            st.session_state.finished = False
            st.rerun()
        if mode == "oidc" and st.button("Sign out"):
            st.session_state.clear()
            st.logout()
        return
    identifier, group = st.session_state.identifier, st.session_state.group
    if "current_pair" not in st.session_state:
        try:
            state = db.state(identifier, group, data["dataset_hash"])
            seed = f"{data['dataset_hash']}:{identifier}:{len(state['seen'])}"
            pair = select_pair(data["pairs"], state["counts"], set(state["seen"]), seed)
        except DatabaseError as exc:
            st.error(str(exc))
            if st.button("Retry"):
                st.rerun()
            return
        if pair is None:
            st.success("No eligible pairs remain for you at the moment. Thank you for your help.")
            if st.button("Check again"):
                st.rerun()
            return
        st.session_state.current_pair = public_pair(pair)
        st.session_state.sampling_seed = seed
    if st.session_state.pop("saved_notice", False):
        st.success("Response saved.")
    if st.session_state.pop("complete_notice", False):
        st.info("That pair reached its review target before submission. Please review this next pair.")
    answer = render_pair(st.session_state.current_pair, data["tasks"])
    submit, finish = st.columns([1, 1])
    if submit.button("Submit and continue", type="primary"):
        if answer["human_label"] is None or answer["confidence"] is None:
            st.error("Select a relevance judgment and confidence before submitting.")
        else:
            answer.update(app_version=APP_VERSION, dataset_hash=data["dataset_hash"],
                          sampling_strategy=SAMPLING_STRATEGY, sampling_seed=st.session_state.sampling_seed)
            try:
                result = db.submit(identifier, group, answer)
                if result["status"] in ("saved", "already_saved"):
                    st.session_state.session_count = st.session_state.get("session_count", 0) + 1
                    st.session_state.saved_notice = True
                elif result["status"] == "pair_complete":
                    st.session_state.complete_notice = True
                else:
                    raise DatabaseError("The database did not confirm the submission. Please retry.")
                st.session_state.pop("current_pair", None)
                st.rerun()
            except DatabaseError as exc:
                st.error(str(exc))
    if finish.button("Finish session"):
        st.session_state.finished = True
        st.rerun()
    st.caption("Finish session ends your session without submitting the current draft.")


def administration():
    from pages.admin import render
    render()


page = st.navigation([st.Page(participant, title="Review", default=True), st.Page(administration, title="Administration")])
page.run()
