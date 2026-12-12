# Tabletop 6: backup-server pre-positioning before ransomware

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Date / facilitator | [[DATE]] / [[FACILITATOR]] |
| Duration | 100 minutes (exercise clock covers 72 hours) |
| Counter-matrix rows | C19, C18, C16 |

## Scenario

Recent ransomware campaigns exploited backup software vulnerabilities and
hypervisor management to delete or encrypt backups before deploying ransomware.
In this scenario an attacker gained access to your backup server ([[BACKUP_PRODUCT]])
through an unpatched vulnerability and has been inside for an unknown time.

## Objectives (measurable)

1. Confirm within **4 hours** whether an immutable or offline backup copy exists and
   when it was last tested.
2. Contain the backup server **without** destroying evidence or the remaining good
   backups (the backup server is on the never-auto-isolate list: decision by two approvers).
3. Rotate backup console, hypervisor and service credentials within **24 hours**.
4. Produce a restore plan with an estimated recovery time for the top 3 business services.

## Injects

| Exercise time | Inject | Questions |
|---|---|---|
| T+0h | The backup vendor publishes an advisory for an exploited flaw; your version is affected. The console is reachable from the server VLAN and the VPN. | Who owns the backup server? What is its patch SLA? |
| T+3h | Backup job reports show retention was changed from 30 days to 1 day last week by the `admin` account. | Who changed it? Is the change logged off-box? |
| T+8h | The hypervisor management console shows a login from the backup server's IP. | Containment options that do not destroy backups? Who approves? |
| T+20h | Immutable cloud copy exists but the last restore test was 14 months ago. | Can you restore? How long would it take? |
| T+48h | Ransom notes appear on file shares; the attacker emails proof that backups were deleted. | Restore order? Communications? Insurance and regulator? |
| T+72h | Leadership asks for a date when the business will be back. | What evidence supports your estimate? |

## Facilitator notes

- Make the team say who can approve isolating the backup server and the hypervisor.
- Look for: separate credentials for backup, MFA on the console, immutable copies,
  console not reachable from user networks, and tested restores.
- Do not let the team assume backups are fine without a recent restore test.

## Debrief prompts

- When did we last test a full restore, and how long did it take?
- Are backup and hypervisor credentials separate from the domain?
- Are backup configuration changes alerted to security?

## Actions template

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | [[ACTION]] | [[OWNER]] | [[DUE]] |
