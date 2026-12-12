# Deepfake and impersonation: out-of-band callback protocol

| | |
|---|---|
| Organisation | [[ORG_NAME]] |
| Owner | [[OWNER]] |
| Applies to | Everyone, especially finance, payroll, help desk, executive assistants, IT admins |

> Alignment, not certification: supports NIST CSF 2.0 PR.AT-01 and PR.AA-02, OWASP
> Agentic threats T9/T15 (identity spoofing, human manipulation), NZ PSR GOV4.

## Why

AI can now clone a voice from a few seconds of audio and fake a face on a video
call. A familiar voice, face, email address or phone number is **not** proof of
identity. This protocol makes verification a habit, so nobody has to decide under
pressure whether a request "feels right".

## When the protocol applies (triggers)

Use it for any request, by any channel, to:
- pay money, change bank details or approve an invoice outside the normal process;
- reset a password or MFA, add a new device, or grant access;
- send confidential data, payroll or customer lists;
- install software, run a command, or "paste this into your computer";
- keep something secret from usual colleagues, or bypass a normal step "just this once".

Urgency, secrecy and authority ("the CEO needs this now") are warning signs.

## The protocol

1. **Pause.** Say: "I need to verify this using our callback process. I'll call you
   straight back." Genuine colleagues expect this; it is policy, not distrust.
2. **End the call or chat.** Do not use any number, link or contact given in the
   request.
3. **Call back on a known number** from [[DIRECTORY_SOURCE]] (staff directory, contract
   file or a number you already had), or verify in person.
4. **Use the verification phrase** for high-risk roles if one is set up
   ([[PHRASE_PROCESS]]); never say the phrase first, ask them for it.
5. **Get a second person** to approve any payment change or access change
   (two-person rule), even after a successful callback.
6. **Record** the request and the verification in [[TICKET_SYSTEM]].
7. **Report** failed or suspicious verifications to [[SECURITY_CONTACT]] at once.

## What "verified" means

| Request | Minimum verification |
|---|---|
| Payment or bank-detail change | Callback to a known number + second approver |
| Password / MFA reset | Help-desk identity verification procedure |
| Sensitive data release | Callback + data owner approval |
| Executive "urgent" request outside process | Callback to the executive or their assistant on a known number |

## No blame

Nobody is ever disciplined for following this protocol, even if it delays a real
executive. Executives agree to this in writing: [[EXEC_ACKNOWLEDGEMENT_REF]].
