import os
import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError


def setting(name, default=""):
    if name in os.environ:
        return os.environ[name]
    try:
        return st.secrets.get(name, default)
    except (FileNotFoundError, StreamlitSecretNotFoundError):
        return default
