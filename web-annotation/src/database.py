"""Supabase REST adapter. The participant path never reads a service-role key."""
import httpx
from .security import signed_request


class DatabaseError(RuntimeError):
    pass


def api_headers(key):
    """Opaque Supabase keys use apikey only; legacy JWT keys also use Bearer."""
    headers = {"apikey": key}
    if not key.startswith(("sb_publishable_", "sb_secret_")):
        headers["Authorization"] = "Bearer " + key
    return headers


class Supabase:
    def __init__(self, url, anon_key, signing_secret):
        if not url.startswith("https://"):
            raise ValueError("Supabase requires an HTTPS URL.")
        self.url = url.rstrip("/")
        self.anon_key = anon_key
        self.signing_secret = signing_secret

    def call(self, action, identifier, group="community", **data):
        payload = signed_request(self.signing_secret, action, identifier, group, data)
        try:
            response = httpx.post(self.url + "/rest/v1/rpc/study_call", json=payload,
                                  headers=api_headers(self.anon_key),
                                  timeout=20)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            try:
                error = exc.response.json()
            except ValueError:
                error = {}
            if (isinstance(error, dict) and error.get("code") == "P0001"
                    and error.get("message") == "Dataset not provisioned"):
                raise DatabaseError(
                    "The study dataset has not been provisioned. "
                    "The operator must import the study dataset before participation is available. "
                    "Your answer has not been cleared."
                ) from None
            raise DatabaseError(
                f"The study database is unavailable (HTTP {exc.response.status_code}). "
                "Your answer has not been cleared; please retry."
            ) from None
        except (httpx.HTTPError, ValueError):
            # Never render raw exceptions, HTTP bodies, request signatures, or secrets.
            raise DatabaseError("The study database is unavailable. Your answer has not been cleared; please retry.") from None

    def register(self, identifier, group, profile):
        return self.call("register", identifier, group, **profile)

    def state(self, identifier, group, dataset_hash):
        return self.call("state", identifier, group, dataset_hash=dataset_hash)

    def submit(self, identifier, group, answer):
        return self.call("submit", identifier, group, **answer)


def admin_snapshot(url, service_key):
    """Only call after checking admin authentication, or from the operator CLI."""
    if not url.startswith("https://"):
        raise DatabaseError("Supabase requires an HTTPS URL.")
    try:
        response = httpx.post(url.rstrip("/") + "/rest/v1/rpc/admin_snapshot", json={},
                              headers=api_headers(service_key), timeout=60)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise DatabaseError("Could not read the administrative snapshot. Check the server configuration.") from None
