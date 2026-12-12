# Tabletop 4: edge device n-day exploited 4 days after disclosure

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 100 minutes (exercise clock covers 96 hours) |
| Counter-matrix rows | C02, C03, C20 |

## Scenario

A vendor publishes a critical fix for [[EDGE_PRODUCT]]. Public reporting describes
attackers using AI to diff patches and weaponise flaws within days; one campaign
started 4 days after disclosure. Your device is internet-facing.

## Objectives (measurable)

1. Know within **4 hours** of the advisory whether you run an affected version
   (asset inventory with versions).
2. Patch or apply the vendor mitigation within the SLA (**[[KEV_EDGE_HOURS]] hours**
   once on KEV).
3. Run a post-patch compromise hunt and record the result.
4. Do not run unverified public PoC code at any point.
5. Rotate every secret held in the device configuration if compromise is suspected.

## Injects

| Exercise time | Inject | Questions |
|---|---|---|
| T+0 | Vendor advisory published; CVSS 9.8; "no known exploitation". | Who reads advisories? How do you know you run this product and version? |
| T+6h | A national CERT repeats the advisory. Your change board meets next Tuesday. | Does the SLA policy allow an emergency change? Who approves? |
| T+30h | Dozens of "PoC" repositories appear; a colleague wants to run one to "check if we're vulnerable". | What does the PoC handling policy say? How do you check safely? |
| T+72h | Patch still not applied: the device is shared with a partner who must agree to downtime. | Mitigations: take management off the internet? Geo-block? Who accepts the risk? |
| T+96h | The vulnerability is added to CISA KEV. Your device logs show admin logins from an unknown hosting provider at T+90h. | Patch now or investigate first? Is the config (with VPN secrets) stolen? |
| T+100h | After patching, a new local admin account exists on the device. | Hunt scope? Which secrets must be rotated? Rebuild from known-good? |

## Facilitator notes

- Good practice: version checks only; trust vendor/KEV/CERT signals, not "PoC exists".
- Ask how the team would know the device was compromised before the patch.
- Highlight that patching does not remove an attacker who is already in.

## Debrief prompts

- Is there an inventory of edge devices with firmware versions?
- Are management interfaces reachable from the internet?
- Does the KEV emergency workflow include the "hunted" step?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
