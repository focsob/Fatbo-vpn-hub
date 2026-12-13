# Workflow patches for Bosco to paste (App lacks workflows permission)
1. build-apk.yml: see ~/workspace/Fatbo-vpn-hub-secrets/WORKFLOW_PATCH.md (keystore secrets).
2. update-nodes.yml: pin actions to SHAs, add permissions: contents: write only on publish job, checksum sing-box download (sha256sum -c), do not auto-bump SINGBOX_VERSION without review.
