# Help-desk identity verification procedure

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Owner | [[SERVICE_DESK_MANAGER]] |
| Reference advisory | CCCS AL26-028 (help-desk social engineering) and similar national advisories |

> Alignment, not certification: supports NIST CSF 2.0 PR.AA-02, NIST SP 800-63A
> identity proofing concepts, Essential Eight MFA expectations and NZ PSR GOV4.

## Scope

Any request to the help desk (phone, chat, email, walk-up, ticket) to:
reset a password; reset, remove or add an MFA method; unlock an account; add a
device; change a phone number or email used for recovery; grant group membership or
access; or restore a deleted account.

## Rule 1: the caller's say-so is never enough

Caller ID, a familiar voice, video, knowing an employee number or answering
"security questions" from public information (manager name, start date) does **not**
verify identity. Attackers research these and can fake voice and video.

## Rule 2: verify by one of these methods (in order of preference)

| Method | How | Suitable for |
|---|---|---|
| A. Self-service with existing strong factor | User completes the reset in the self-service portal with their FIDO2 key / passkey or existing MFA | All users; preferred |
| B. Callback to the number on record | End the call; call the number held in HR / directory (not one given by the caller) | Standard users |
| C. Manager verification | The user's manager confirms on a callback to the manager's number on record, and confirms the request is expected | Standard users without a working factor |
| D. In person with photo ID | At [[LOCATION]], ID checked against HR record | Privileged and executive accounts; lost all factors |
| E. Video with ID + callback | Live video, ID shown, **plus** method B | Remote staff who cannot attend in person |

**Privileged accounts, executives and finance staff:** method A or D only (or E if
[[SECURITY_LEAD]] approves the exception). No exceptions for urgency.

## Rule 3: after a reset

1. Revoke all existing sessions and refresh tokens for the account.
2. Send a notification to the user's existing email **and** manager.
3. New MFA methods are phishing-resistant where possible (FIDO2 / passkey).
4. Log the ticket with: method used, who verified, time.
5. Security reviews all MFA resets for privileged accounts within [[REVIEW_HOURS]] hours.

## Red flags: stop and escalate to security

- Pressure, anger, threats, "the CEO approved it", travel or "phone died" stories.
- Asking for the reset to go to a new phone number or email.
- Several reset requests for different users from similar numbers.
- A request to reset MFA right after a password reset.

## Escalation

Security on-call: [[ONCALL_CONTACT]]. Agents are empowered to refuse and escalate any
request, including from executives. Refusing under this procedure is always the
right call.
