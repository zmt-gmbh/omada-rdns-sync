#!/usr/bin/env python3

import argparse
import ipaddress
import socket
import sys
import time
from typing import Dict, List, Optional, Tuple

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class OmadaAPIError(Exception):
    pass


class OmadaClient:
    def __init__(
        self,
        base_url: str,
        omadac_id: str,
        client_id: str,
        client_secret: str,
        verify_ssl: bool = True,
        timeout: int = 20,
        debug: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.omadac_id = omadac_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.debug = debug
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.access_token = None

    def _log(self, msg: str):
        if self.debug:
            print(f"DEBUG {msg}", file=sys.stderr)

    def _request(self, method: str, path: str, **kwargs):
        url = f"{self.base_url}{path}"
        headers = kwargs.pop("headers", {})
        headers.setdefault("Content-Type", "application/json")
        if self.access_token:
            headers["Authorization"] = f"AccessToken={self.access_token}"

        self._log(f"{method} {url}")
        if "json" in kwargs:
            self._log(f"payload={kwargs['json']}")

        resp = self.session.request(
            method,
            url,
            headers=headers,
            timeout=self.timeout,
            **kwargs,
        )

        self._log(f"status={resp.status_code}")
        if resp.text:
            preview = resp.text[:500].replace("\n", "\\n")
            self._log(f"response={preview}")

        resp.raise_for_status()

        if not resp.text.strip():
            return {}

        data = resp.json()

        if isinstance(data, dict) and data.get("errorCode", 0) != 0:
            raise OmadaAPIError(
                f"Omada API error {data.get('errorCode')}: {data.get('msg', 'unknown error')}"
            )

        return data

    def authenticate(self):
        data = self._request(
            "POST",
            "/openapi/authorize/token?grant_type=client_credentials",
            json={
                "omadacId": self.omadac_id,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        self.access_token = data["result"]["accessToken"]

    def get_sites(self) -> List[Dict]:
        data = self._request(
            "GET",
            f"/openapi/v1/{self.omadac_id}/sites?page=1&pageSize=1000",
        )
        return data["result"]["data"]

    def get_clients_page(self, site_id: str, page: int = 1, page_size: int = 1000) -> Dict:
        candidate_paths = [
            f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients?page={page}&pageSize={page_size}",
            f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/list?page={page}&pageSize={page_size}",
        ]

        last_error = None
        for path in candidate_paths:
            try:
                return self._request("GET", path)
            except Exception as e:
                last_error = e

        raise OmadaAPIError(
            f"Could not retrieve clients for site {site_id}. "
            f"Checked known endpoint variants. Last error: {last_error}"
        )

    def get_all_clients(self, site_id: str) -> List[Dict]:
        clients = []
        page = 1
        page_size = 1000

        while True:
            data = self.get_clients_page(site_id, page=page, page_size=page_size)
            result = data.get("result", {})
            page_clients = result.get("data", [])
            clients.extend(page_clients)

            total_rows = result.get("totalRows", len(page_clients))
            current_page = result.get("currentPage", page)
            current_size = result.get("currentSize", len(page_clients))

            if not page_clients:
                break
            if len(clients) >= total_rows:
                break
            if current_size == 0:
                break

            page = current_page + 1

        return clients

    def get_client_by_mac(self, site_id: str, mac: str) -> Optional[Dict]:
        clients = self.get_all_clients(site_id)
        mac_norm = normalize_mac(mac)
        for client in clients:
            cmac = client.get("mac") or client.get("clientMac")
            if cmac and normalize_mac(cmac) == mac_norm:
                return client
        return None

    def rename_client(self, site_id: str, client_mac: str, new_name: str):
        candidates = [
            ("PATCH", f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}/name", {"name": new_name}),
            ("PUT",   f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}/name", {"name": new_name}),
            ("POST",  f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}/name", {"name": new_name}),
            ("PATCH", f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/name", {"mac": client_mac, "name": new_name}),
            ("PUT",   f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/name", {"mac": client_mac, "name": new_name}),
            ("POST",  f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/name", {"mac": client_mac, "name": new_name}),
            ("PATCH", f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}", {"name": new_name}),
            ("PUT",   f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}", {"name": new_name}),
            ("PATCH", f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}", {"customName": new_name}),
            ("PUT",   f"/openapi/v1/{self.omadac_id}/sites/{site_id}/clients/{client_mac}", {"customName": new_name}),
        ]

        last_error = None
        for method, path, payload in candidates:
            try:
                result = self._request(method, path, json=payload)
                return method, path, payload, result
            except Exception as e:
                last_error = e
                self._log(f"failed {method} {path} payload={payload} err={e}")

        raise OmadaAPIError(
            f"Could not update client name for client {client_mac} in site {site_id}. "
            f"Last error: {last_error}"
        )


def normalize_name(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def normalize_mac(mac: str) -> str:
    return (mac or "").replace("-", ":").strip().lower()


def rdns_lookup(ip: str) -> Optional[str]:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host.rstrip(".")
    except Exception:
        return None


def is_usable_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)
    except ValueError:
        return False


def extract_client_identity(client: Dict) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    mac = client.get("mac") or client.get("clientMac")
    client_id = mac or client.get("clientId") or client.get("id")
    ip = client.get("ip") or client.get("ipAddress")
    current_name = (
        client.get("name")
        or client.get("customName")
        or client.get("hostname")
        or client.get("clientName")
        or ""
    )
    return client_id, ip, current_name, mac


def main():
    parser = argparse.ArgumentParser(description="Sync Omada client names from reverse DNS.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--omadac-id", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--client-secret", required=True)
    parser.add_argument("--site", action="append")
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fqdn", action="store_true")
    parser.add_argument("--sleep", type=float, default=0.0)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    api = OmadaClient(
        base_url=args.url,
        omadac_id=args.omadac_id,
        client_id=args.client_id,
        client_secret=args.client_secret,
        verify_ssl=not args.insecure,
        debug=args.debug,
    )

    try:
        api.authenticate()
        sites = api.get_sites()
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    wanted_sites = set(args.site or [])
    changed = 0
    checked = 0

    for site in sites:
        site_id = site.get("siteId")
        site_name = site.get("name", "")

        if wanted_sites and site_name not in wanted_sites:
            continue

        print(f"== Site: {site_name} ({site_id}) ==")

        try:
            clients = api.get_all_clients(site_id)
        except Exception as e:
            print(f"  ERROR: failed to get clients: {e}")
            continue

        for client in clients:
            _client_id, ip, current_name, mac = extract_client_identity(client)

            if not mac or not ip or not is_usable_ip(ip):
                continue

            checked += 1

            ptr = rdns_lookup(ip)
            if not ptr:
                print(f"  SKIP {ip:<15} no PTR")
                continue

            desired = ptr if args.fqdn else ptr.split(".")[0]
            if not desired:
                print(f"  SKIP {ip:<15} PTR empty")
                continue

            if normalize_name(current_name) == normalize_name(desired):
                print(f"  OK   {ip:<15} {current_name}")
                continue

            print(f"  CHG  {ip:<15} '{current_name}' -> '{desired}'")

            if args.dry_run:
                continue

            try:
                method, path, payload, _result = api.rename_client(site_id, mac, desired)
                if args.sleep > 0:
                    time.sleep(args.sleep)

                refreshed = api.get_client_by_mac(site_id, mac)
                if not refreshed:
                    print(f"  ERR  {ip:<15} renamed via {method} {path} but client could not be re-read")
                    continue

                refreshed_name = (
                    refreshed.get("name")
                    or refreshed.get("customName")
                    or refreshed.get("hostname")
                    or refreshed.get("clientName")
                    or ""
                )

                if normalize_name(refreshed_name) == normalize_name(desired):
                    changed += 1
                    print(f"  REN  {ip:<15} confirmed via {method} {path}")
                else:
                    print(
                        f"  ERR  {ip:<15} write accepted via {method} {path} "
                        f"but name is still '{refreshed_name}'"
                    )
                    if args.debug:
                        print(f"DEBUG payload={payload}", file=sys.stderr)

            except Exception as e:
                print(f"  ERR  {ip:<15} update failed: {e}")

    print()
    print(f"Checked: {checked}")
    print(f"Confirmed changed: {changed}")
    if args.dry_run:
        print("Mode: dry-run")


if __name__ == "__main__":
    main()
