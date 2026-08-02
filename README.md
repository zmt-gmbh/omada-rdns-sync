# omada-rdns-sync

Sync Omada client names from reverse DNS on a local Omada controller.

## What it does

- Authenticates to Omada OpenAPI using client credentials
- Lists clients for all sites or selected sites
- Performs reverse DNS lookups for client IPs
- Compares current Omada client names with PTR-derived names
- Attempts to rename clients by MAC address using known OpenAPI patterns
- Re-reads the client list to confirm whether the rename actually took effect
- Supports short-name mode (default) or full FQDN mode (`--fqdn`)
- Supports optional debug logging and post-update delay

## Requirements

- Python 3
- `requests`

On Debian Trixie:

```bash
sudo apt update
sudo apt install -y python3 python3-requests
```

## Usage

Dry run:

```bash
./omada_rdns_sync.py \
  --url https://localhost:8043 \
  --omadac-id YOUR_OMADAC_ID \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --insecure \
  --dry-run
```

Real run:

```bash
./omada_rdns_sync.py \
  --url https://localhost:8043 \
  --omadac-id YOUR_OMADAC_ID \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --insecure

# Limit to specific site names (repeat --site):
./omada_rdns_sync.py \
  --url https://localhost:8043 \
  --omadac-id YOUR_OMADAC_ID \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --site "Default" \
  --site "Office" \
  --insecure

# Use full PTR FQDN and add delay between write and verification:
./omada_rdns_sync.py \
  --url https://localhost:8043 \
  --omadac-id YOUR_OMADAC_ID \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --fqdn \
  --sleep 0.5 \
  --debug \
  --insecure
```

## Notes

- Omada OpenAPI auth uses client credentials.
- Rename behavior may vary by controller version.
- The script only reports a rename as successful if a follow-up read shows the updated name.
- `--site` filters by Omada site name.
