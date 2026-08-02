#!/usr/bin/env python3
import argparse
import ipaddress
import socket
import sys
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import requests


class OmadaApiError(RuntimeError):
    pass


@dataclass
class ClientRecord:
    site_id: str
    mac: str
    ip: str
    name: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sync Omada client names from reverse DNS")
    parser.add_argument("--url", required=True, help="Base Omada URL, e.g. https://localhost:8043")
    parser.add_argument("--omadac-id", required=True, help="Omada controller ID")
    parser.add_argument("--client-id", required=True, help="OpenAPI client ID")
    parser.add_argument("--client-secret", required=True, help="OpenAPI client secret")
    parser.add_argument("--site", action="append", dest="sites", default=[], help="Site ID to process (repeatable)")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification")
    parser.add_argument("--dry-run", action="store_true", help="Do not apply changes")
    return parser.parse_args()


def ensure_scheme(url: str) -> str:
    if url.startswith("http://") or url.startswith("https://"):
        return url.rstrip("/")
    return f"https://{url.strip('/') }"


def normalize_mac(mac: str) -> str:
    return mac.lower().replace("-", ":")


def response_payload(resp: requests.Response) -> Dict[str, Any]:
    try:
        payload = resp.json()
    except ValueError as exc:
        raise OmadaApiError(f"Non-JSON API response from {resp.request.method} {resp.request.url}") from exc

    if resp.status_code >= 400:
        msg = payload.get("msg") or payload.get("message") or resp.text
        raise OmadaApiError(f"HTTP {resp.status_code} from {resp.request.url}: {msg}")

    if isinstance(payload, dict):
        error_code = payload.get("errorCode")
        if error_code not in (None, 0, "0"):
            raise OmadaApiError(
                f"API error from {resp.request.url}: code={error_code}, msg={payload.get('msg') or payload.get('message') or 'unknown'}"
            )
        result = payload.get("result")
        if isinstance(result, dict) and result.get("errorCode") not in (None, 0, "0"):
            raise OmadaApiError(
                f"API error from {resp.request.url}: code={result.get('errorCode')}, msg={result.get('msg') or result.get('message') or 'unknown'}"
            )
    return payload if isinstance(payload, dict) else {"result": payload}


def extract_list(obj: Any) -> List[Dict[str, Any]]:
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    if not isinstance(obj, dict):
        return []

    for key in ("data", "list", "items", "clients", "siteList"):
        value = obj.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
        if isinstance(value, dict):
            nested = extract_list(value)
            if nested:
                return nested

    result = obj.get("result")
    if isinstance(result, (dict, list)):
        nested = extract_list(result)
        if nested:
            return nested

    return []


def request_first_success(
    session: requests.Session,
    method: str,
    url_base: str,
    endpoint_candidates: Sequence[str],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float,
    verify: bool,
    json_payloads: Optional[Iterable[Dict[str, Any]]] = None,
    data_payloads: Optional[Iterable[Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], str]:
    json_payloads = list(json_payloads or [None])
    data_payloads = list(data_payloads or [None])
    errors: List[str] = []

    for endpoint in endpoint_candidates:
        url = f"{url_base}{endpoint}"
        for json_payload in json_payloads:
            for data_payload in data_payloads:
                try:
                    resp = session.request(
                        method=method,
                        url=url,
                        headers=headers,
                        json=json_payload,
                        data=data_payload,
                        timeout=timeout,
                        verify=verify,
                    )
                    payload = response_payload(resp)
                    return payload, endpoint
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{endpoint}: {exc}")
    raise OmadaApiError("All endpoint patterns failed:\n- " + "\n- ".join(errors))


def authenticate(
    session: requests.Session,
    base_url: str,
    omadac_id: str,
    client_id: str,
    client_secret: str,
    timeout: float,
    verify: bool,
) -> str:
    auth_endpoints = (
        "/openapi/authorize/token",
        f"/openapi/v1/{omadac_id}/authorize/token",
        "/openapi/v1/authorize/token",
    )

    token_payloads = [
        {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret},
        {"grantType": "client_credentials", "clientId": client_id, "clientSecret": client_secret},
        {"grant_type": "client_credentials", "omadacId": omadac_id, "client_id": client_id, "client_secret": client_secret},
        {"grantType": "client_credentials", "omadacId": omadac_id, "clientId": client_id, "clientSecret": client_secret},
    ]

    payload, used_endpoint = request_first_success(
        session,
        "POST",
        base_url,
        auth_endpoints,
        timeout=timeout,
        verify=verify,
        json_payloads=token_payloads,
        data_payloads=token_payloads,
    )

    token = (
        payload.get("accessToken")
        or payload.get("access_token")
        or payload.get("token")
        or (payload.get("result") or {}).get("accessToken")
        or (payload.get("result") or {}).get("access_token")
        or (payload.get("result") or {}).get("token")
    )
    if not token:
        raise OmadaApiError(f"Auth endpoint {used_endpoint} returned no access token")
    return str(token)


def get_sites(
    session: requests.Session,
    base_url: str,
    omadac_id: str,
    token: str,
    selected_sites: Sequence[str],
    timeout: float,
    verify: bool,
) -> List[str]:
    if selected_sites:
        return [s for s in selected_sites if s]

    headers = {"Authorization": "Bearer " + token, "AccessToken": token}
    endpoints = (
        f"/openapi/v1/{omadac_id}/sites?page=1&pageSize=1000",
        f"/openapi/v1/{omadac_id}/sites",
        f"/openapi/v1/{omadac_id}/site?page=1&pageSize=1000",
    )
    payload, _ = request_first_success(
        session,
        "GET",
        base_url,
        endpoints,
        headers=headers,
        timeout=timeout,
        verify=verify,
    )

    sites = []
    for site in extract_list(payload):
        site_id = site.get("siteId") or site.get("id") or site.get("site_id")
        if site_id:
            sites.append(str(site_id))

    if not sites:
        raise OmadaApiError("No sites found")
    return sites


def get_clients(
    session: requests.Session,
    base_url: str,
    omadac_id: str,
    token: str,
    site_id: str,
    timeout: float,
    verify: bool,
) -> List[ClientRecord]:
    headers = {"Authorization": "Bearer " + token, "AccessToken": token}
    endpoints = (
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients?page=1&pageSize=1000",
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients",
    )
    payload, _ = request_first_success(
        session,
        "GET",
        base_url,
        endpoints,
        headers=headers,
        timeout=timeout,
        verify=verify,
    )

    clients: List[ClientRecord] = []
    for item in extract_list(payload):
        mac = item.get("mac") or item.get("macAddress") or item.get("macAddr")
        ip = item.get("ip") or item.get("ipAddress")
        if not mac or not ip:
            continue

        name = (
            item.get("name")
            or item.get("clientName")
            or item.get("hostname")
            or item.get("hostName")
            or ""
        )
        clients.append(ClientRecord(site_id=site_id, mac=normalize_mac(str(mac)), ip=str(ip), name=str(name)))

    return clients


def lookup_ptr(ip: str) -> Optional[str]:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    try:
        ptr_name, _, _ = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror, OSError):
        return None

    ptr_name = ptr_name.rstrip(".").strip()
    return ptr_name or None


def rename_client(
    session: requests.Session,
    base_url: str,
    omadac_id: str,
    token: str,
    site_id: str,
    mac: str,
    new_name: str,
    timeout: float,
    verify: bool,
) -> str:
    headers = {"Authorization": "Bearer " + token, "AccessToken": token}
    endpoints = (
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients/{mac}",
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients/{mac}/name",
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients/name",
        f"/openapi/v1/{omadac_id}/sites/{site_id}/clients",
    )
    payloads = [
        {"name": new_name},
        {"clientName": new_name},
        {"mac": mac, "name": new_name},
        {"mac": mac, "clientName": new_name},
    ]

    _, used_endpoint = request_first_success(
        session,
        "PUT",
        base_url,
        endpoints,
        headers=headers,
        timeout=timeout,
        verify=verify,
        json_payloads=payloads,
    )
    return used_endpoint


def build_client_index(clients: Sequence[ClientRecord]) -> Dict[Tuple[str, str], ClientRecord]:
    return {(client.site_id, normalize_mac(client.mac)): client for client in clients}


def main() -> int:
    args = parse_args()
    base_url = ensure_scheme(args.url)
    verify = not args.insecure

    if args.insecure:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

    session = requests.Session()

    try:
        token = authenticate(
            session,
            base_url,
            args.omadac_id,
            args.client_id,
            args.client_secret,
            args.timeout,
            verify,
        )
        print("Authenticated successfully")

        sites = get_sites(session, base_url, args.omadac_id, token, args.sites, args.timeout, verify)
        print(f"Processing {len(sites)} site(s): {', '.join(sites)}")

        total_clients = 0
        rename_attempts = 0
        rename_confirmed = 0

        for site_id in sites:
            clients = get_clients(session, base_url, args.omadac_id, token, site_id, args.timeout, verify)
            total_clients += len(clients)

            for client in clients:
                ptr_name = lookup_ptr(client.ip)
                if not ptr_name:
                    continue
                if client.name == ptr_name:
                    continue

                rename_attempts += 1
                print(f"[{site_id}] {client.mac} {client.ip}: '{client.name}' -> '{ptr_name}'")

                if args.dry_run:
                    continue

                try:
                    endpoint = rename_client(
                        session,
                        base_url,
                        args.omadac_id,
                        token,
                        site_id,
                        client.mac,
                        ptr_name,
                        args.timeout,
                        verify,
                    )
                    refreshed_clients = get_clients(
                        session,
                        base_url,
                        args.omadac_id,
                        token,
                        site_id,
                        args.timeout,
                        verify,
                    )
                    refreshed = build_client_index(refreshed_clients).get((site_id, normalize_mac(client.mac)))
                    if refreshed and refreshed.name == ptr_name:
                        rename_confirmed += 1
                        print(f"  Renamed successfully via {endpoint}")
                    else:
                        refreshed_name = refreshed.name if refreshed else "<missing>"
                        print(f"  Rename not confirmed (current: '{refreshed_name}')")
                except Exception as exc:  # noqa: BLE001
                    print(f"  Rename failed: {exc}")

        print(
            f"Done. Clients seen: {total_clients}, rename candidates: {rename_attempts}, "
            f"renames confirmed: {rename_confirmed}, dry_run={args.dry_run}"
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
