# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist: the host side of the Axoltek device home-remote features.

Modules:
  schema       appliance profile schema: validation with the same limits as the device
  txgate       host model of the class-aware transmit gate and the pairing gate
  region       host model of the region-change gate
  raw_policy   raw-timing persistence rules for security / rolling / unclaimed captures
  menu_manifest  single menu manifest and parity helpers for the hand-synced tables
  report_log   home-assist log rows (region changes, pairings, gate refusals, device storage) and the
               report model section built from them
  (device v2.9.6)
  ircodes      protocol table (same as the device's) and address/command <-> frame-bit conversion
  irframes     host port of the frame synthesis and of the frame stitching helpers
  rawpack      packed RAW timings (delta + varint + base64) shared with the device
  codelib      built-in essentials code library + Find-my-code candidates
  import_*     Flipper .ir, Pronto, LIRC, IRDB CSV (local only), climate JSON / Broadlink importers
  importers    one entry point for the GUI import page
  bundle       licence / provenance filter for shipped and shared bundles
  upload       chunked home_put upload plan + host model of the device's acceptance rules
  (device v2.9.9)
  climate_catalog  heat pump / AC brand -> Axoltek climate protocol / model candidates (climate.bin)
  pack         signed .axopack library packs: builder, verifier, install plan + host model of the device

Nothing here transmits or talks to hardware.
"""

__all__ = ["schema", "txgate", "region", "raw_policy", "menu_manifest", "report_log", "ircodes",
           "irframes", "rawpack", "codelib", "importers", "bundle", "upload", "climate_catalog", "pack"]
