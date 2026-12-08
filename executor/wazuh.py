"""The Wazuh API operations used by the executor."""

import os
import re
from functools import lru_cache
from threading import Lock

import httpx


class ExecutorError(RuntimeError):
    """An executor failure with a message suitable for the audit log."""


class DispatchRejected(ExecutorError):
    """Wazuh confirmed that it did not send the active response."""


class WazuhClient:
    def __init__(self, http: httpx.Client, user: str, password: str):
        self._http = http
        self._auth = (user, password)
        self._token: str | None = None
        self._token_lock = Lock()

    @property
    def is_local(self) -> bool:
        return self._http.base_url.host in {"localhost", "127.0.0.1", "::1"}

    def _jwt(self, rejected: str | None = None) -> str:
        with self._token_lock:
            if self._token is None or self._token == rejected:
                self._token = None
                try:
                    response = self._http.post(
                        "/security/user/authenticate", params={"raw": "true"}, auth=self._auth
                    )
                except httpx.RequestError:
                    raise DispatchRejected("Could not reach Wazuh for authentication") from None
                if not response.is_success:
                    raise DispatchRejected(
                        f"Wazuh authentication returned HTTP {response.status_code}"
                    )
                token = response.text.strip()
                if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
                    raise DispatchRejected("Wazuh authentication did not return a JWT")
                self._token = token
            return self._token

    def _request(self, method: str, path: str, **kwargs) -> dict:
        token = self._jwt()
        try:
            response = self._http.request(
                method, path, headers={"Authorization": f"Bearer {token}"}, **kwargs
            )
            if response.status_code == 401:
                token = self._jwt(rejected=token)
                response = self._http.request(
                    method, path, headers={"Authorization": f"Bearer {token}"}, **kwargs
                )
        except httpx.RequestError:
            raise ExecutorError(f"Wazuh {method} {path} could not be completed") from None

        if not response.is_success:
            error = DispatchRejected if response.is_client_error else ExecutorError
            raise error(f"Wazuh {method} {path} returned HTTP {response.status_code}")
        try:
            body = response.json()
            data = body["data"]
            if not isinstance(data, dict) or not isinstance(data.get("affected_items"), list):
                raise ValueError
            return body
        except (ValueError, KeyError, TypeError):
            raise ExecutorError(f"Wazuh {method} {path} returned an invalid response") from None

    def require_agent(self, agent_id: str) -> str:
        body = self._request("GET", "/agents", params={"agents_list": agent_id, "status": "active"})
        data = body["data"]
        items = data["affected_items"]
        if (
            body.get("error") == 0
            and len(items) == 1
            and isinstance(items[0], dict)
            and items[0].get("id") == agent_id
            and items[0].get("status") == "active"
            and isinstance(items[0].get("name"), str)
        ):
            return items[0]["name"]
        raise ExecutorError(f"Wazuh agent {agent_id} is not an active managed agent")

    def block(self, agent_id: str, command: str, ip: str) -> None:
        body = self._request(
            "PUT",
            "/active-response",
            params={"agents_list": agent_id},
            json={"command": command, "alert": {"data": {"srcip": ip}}},
        )
        data = body["data"]
        if (
            body.get("error") == 0
            and data["affected_items"] == [agent_id]
            and data.get("total_affected_items") == 1
            and data.get("total_failed_items") == 0
        ):
            return
        if data["affected_items"] == [] and data.get("total_failed_items", 0) > 0:
            raise DispatchRejected(f"Wazuh rejected active response for agent {agent_id}")
        raise ExecutorError(f"Wazuh did not confirm active response for agent {agent_id}")


@lru_cache(maxsize=1)
def _client(url: str, user: str, password: str, verify: bool) -> WazuhClient:
    return WazuhClient(
        httpx.Client(base_url=url, verify=verify, timeout=10, trust_env=False), user, password
    )


def get_client() -> WazuhClient:
    user = os.getenv("WAZUH_API_USER")
    password = os.getenv("WAZUH_API_PASSWORD")
    if not user or not password:
        raise ExecutorError("Set WAZUH_API_USER and WAZUH_API_PASSWORD")
    verify = os.getenv("WAZUH_API_VERIFY_TLS", "true").lower()
    if verify not in {"true", "false"}:
        raise ExecutorError("WAZUH_API_VERIFY_TLS must be true or false")
    try:
        url = httpx.URL(os.getenv("WAZUH_API_URL") or "https://localhost:55000")
    except httpx.InvalidURL:
        raise ExecutorError("WAZUH_API_URL must be an HTTPS URL") from None
    if url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment:
        raise ExecutorError("WAZUH_API_URL must be an HTTPS URL without credentials or a query")
    return _client(str(url), user, password, verify == "true")
