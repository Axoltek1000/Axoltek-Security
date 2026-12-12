# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Target ownership verification (roadmap OWN, requirement rows 3 and 16).

Python twin of tools/Test-Ownership.ps1. The scope guard (tools/runner/Invoke-SafeScan.ps1 and
invoke-safescan.sh) reads the cache this package writes and refuses public-internet targets
that have no valid, unexpired proof of ownership.
"""

from axoltek.ownership.verify import (
    CACHE_REL_PATH,
    REVERIFY_DAYS,
    OwnershipRecord,
    check_target,
    expected_txt,
    generate_token,
    is_public_cidr,
    is_public_ip,
    load_cache,
    record_cloud_tenant,
    required_record_hint,
    save_cache,
    token_sha256,
    verify_domain,
    verify_ip_block,
    verify_scope,
    verify_well_known,
)

__all__ = [
    "CACHE_REL_PATH",
    "REVERIFY_DAYS",
    "OwnershipRecord",
    "check_target",
    "expected_txt",
    "generate_token",
    "is_public_cidr",
    "is_public_ip",
    "load_cache",
    "record_cloud_tenant",
    "required_record_hint",
    "save_cache",
    "token_sha256",
    "verify_domain",
    "verify_ip_block",
    "verify_scope",
    "verify_well_known",
]
