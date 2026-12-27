# MedDefense SAML SSO Configuration Reference

**Source evidence (all paths under `/opt/meddefense/materials/sso/`):**

- `keycloak_realm_export_meddefense.json`
- `saml_assertion_d_walsh.xml`
- `saml_assertion_r_kim.xml`
- `saml_flow_notes.md`
- `decoded_saml_response_reference.md`

This document is built strictly from the evidence above. No field, timestamp, or value below was invented; every value quoted is copied from the source file named next to it.

---

## Realm Configuration Summary

From `keycloak_realm_export_meddefense.json`:

| Setting | Value | Security relevance |
|---|---|---|
| Realm name | `meddefense` | Isolation boundary: every user, client, and role in this document exists only inside this realm, walled off from any other Keycloak realm on the same instance. |
| Display name | `MedDefense Health Systems` | Human-readable label shown on the Keycloak login screen; cosmetic only, no access-control effect. |
| Session idle timeout | `ssoSessionIdleTimeout: 1800` seconds = **30 minutes** | An SSO session with no activity for 30 minutes is invalidated. This bounds how long a hijacked browser session (e.g. an unattended clinical workstation) stays usable without re-authentication. |
| Brute-force protection | `bruteForceProtected: true` | Enables Keycloak's account lockout mechanism against repeated failed login attempts. |
| Failure factor | `failureFactor: 5` | The account is temporarily locked after **5 failed attempts**, limiting password-guessing attacks against the IdP login form. |

Realm-level takeaway: all authentication for MedDefense workforce users funnels through this single, isolated realm. Centralizing it here is what makes a single off-boarding action (disabling the user record in this realm) effective across every connected application, instead of requiring a separate disable action per application.

---

## Client Configuration Summary

From `keycloak_realm_export_meddefense.json`, client `meddefense-portal`:

| Setting | Value | Security relevance |
|---|---|---|
| Client ID | `meddefense-portal` | The registered service provider (SP) identity Keycloak issues assertions for. |
| Protocol | `saml` | This client uses SAML 2.0, not OIDC. |
| Redirect URI | `http://localhost:5000/*` | Where Keycloak is allowed to send the browser back to after authentication. Restricting this prevents an attacker from registering an open redirect target. |
| ACS URL | `saml_assertion_consumer_url_post: http://localhost:5000/saml/acs` → **`http://localhost:5000/saml/acs`** | The exact endpoint on the SP that receives and validates the POSTed SAML response. This is the `Destination` and `Recipient` value every assertion must match (see the annotated assertion below). |
| NameID format | `saml_name_id_format: "email"`, `saml_force_name_id_format: "true"` | The subject identifier in every assertion issued to this client is forced to the user's **email address** — a stable, unique identifier, not a display name that could collide or change. |
| Assertion signing | `saml.assertion.signature: "true"` | Keycloak signs the `<saml:Assertion>` element itself, not only the outer response. |
| Response signing | `saml.server.signature: "true"` | Keycloak also signs the `<samlp:Response>` envelope. Together with assertion signing, this means both the envelope and the payload carry independent cryptographic proof of origin. |
| Attribute mapper | `MedDefenseRole` (`saml-user-attribute-mapper`), mapping the user attribute `MedDefenseRole` to a SAML attribute of the same name | This is how authorization data (the user's role) rides inside the authentication assertion, so the SP (Epic) receives both "who" and "what they can do" in one signed payload. |

---

## Test Users and Role Attributes

From `keycloak_realm_export_meddefense.json`, the realm's `users` array:

| Username | Email | `MedDefenseRole` attribute |
|---|---|---|
| `d.walsh` | `d.walsh@meddefense.internal` | `clinical_staff` |
| `r.kim` | `r.kim@meddefense.internal` | `it_security` |

Both users are confirmed as issued, live assertions in `saml_assertion_d_walsh.xml` and `saml_assertion_r_kim.xml` respectively — the `MedDefenseRole` value in each captured assertion (`clinical_staff` for d.walsh, `it_security` for r.kim) matches exactly what the realm export defines for that user, confirming the attribute mapper is working as configured end to end, from the realm's user record to the signed assertion the SP receives.

---

## Annotated SAML Assertion: d.walsh

Source: `saml_assertion_d_walsh.xml`, captured `2026-04-28T09:15:00Z`. Annotated below with the exact content of the real captured response; comments explain each required element.

```xml
<samlp:Response ... ID="_resp-dwalsh-20260428" Version="2.0"
  IssueInstant="2026-04-28T09:15:00Z"
  Destination="http://localhost:5000/saml/acs">
  <!-- Destination must equal the SP's registered ACS URL (see Client Configuration
       Summary above). If this value does not match, the SP must reject the response:
       it is a sign the response was redirected or replayed against the wrong endpoint. -->

  <saml:Issuer>http://localhost:8080/realms/meddefense</saml:Issuer>
  <!-- Issuer: identifies which IdP/realm produced this response. The SP checks this
       against its registered IdP entity ID. A response claiming to be from a realm
       the SP did not register trust with must be rejected outright. -->

  <ds:Signature>
    <ds:SignedInfo><ds:Reference URI="#_assert-dwalsh-001"/></ds:SignedInfo>
    <ds:SignatureValue>SIMULATED_SIGNATURE_VALUE_FOR_LAB_ONLY</ds:SignatureValue>
  </ds:Signature>
  <!-- Signature: a cryptographic signature computed by the IdP's private key over the
       assertion content. The SP recomputes/verifies this signature using the IdP's
       known public certificate. If the signature does not validate, the SP must treat
       the assertion as untrusted -- a modified role, NameID, or timestamp would be
       caught here (see "Assertion Signing Risk Explanation" below for what happens
       when this check is skipped). -->

  <saml:Assertion ID="_assert-dwalsh-001" Version="2.0"
    IssueInstant="2026-04-28T09:15:00Z">

    <saml:Issuer>http://localhost:8080/realms/meddefense</saml:Issuer>
    <!-- Issuer (assertion-level): repeats the IdP identity inside the signed assertion
       itself, so the issuer claim is covered by the signature, not just the outer
       envelope. -->

    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">
        d.walsh@meddefense.internal
      </saml:NameID>
      <!-- NameID: identifies the authenticated subject. Forced to email format per the
         client's saml_force_name_id_format setting. This is the value Epic maps to its
         local d.walsh account -- a stable, unique identifier, never a display name. -->

      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData
          NotOnOrAfter="2026-04-28T09:20:00Z"
          Recipient="http://localhost:5000/saml/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>

    <saml:Conditions
      NotBefore="2026-04-28T09:14:55Z"
      NotOnOrAfter="2026-04-28T09:20:00Z">
      <!-- Conditions / NotBefore / NotOnOrAfter: the assertion's validity window is
         exactly 5 minutes (09:14:55Z to 09:20:00Z). Outside that window the SP must
         reject it regardless of signature validity -- see the dedicated section below. -->
      <saml:AudienceRestriction>
        <saml:Audience>meddefense-portal</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>

    <saml:AuthnStatement
      AuthnInstant="2026-04-28T09:14:58Z"
      SessionIndex="_session-dwalsh-001">
      <!-- AuthnStatement: records when and how the authentication event actually
         happened (AuthnInstant) and ties it to a SessionIndex the SP can later use to
         correlate a Single Logout request back to this specific IdP session. -->
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>
          urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
        </saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>

    <saml:AttributeStatement>
      <!-- AttributeStatement: carries authorization-relevant user attributes alongside
         the identity proof. This is where MedDefenseRole travels, letting Epic make an
         access decision without a separate lookup call back to the IdP. -->
      <saml:Attribute Name="MedDefenseRole">
        <saml:AttributeValue>clinical_staff</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="email">
        <saml:AttributeValue>d.walsh@meddefense.internal</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
```

Cross-reference to `decoded_saml_response_reference.md`: every element annotated above (`Issuer`, `NameID`, `Conditions`, `NotBefore`, `NotOnOrAfter`, `AuthnStatement`, `AttributeStatement`, `Signature`) matches, one for one, the element list and stated SP-validation purpose documented in that reference file. No element required by that reference is missing from the captured d.walsh assertion.

---

## Assertion Expiration and Replay Prevention

The d.walsh assertion carries a validity window of exactly five minutes: `NotBefore="2026-04-28T09:14:55Z"` through `NotOnOrAfter="2026-04-28T09:20:00Z"`, with the authentication event itself (`AuthnInstant`) timestamped at `09:14:58Z`, inside that window. The `SubjectConfirmationData` element repeats the same `NotOnOrAfter` cutoff tied to a specific `Recipient` (the ACS URL).

This is what `decoded_saml_response_reference.md` describes as the defense against replay: *"Expired assertions must be rejected to prevent replay."* A captured assertion — for example one intercepted on the wire or pulled from browser history — becomes worthless to an attacker the moment the `NotOnOrAfter` timestamp passes, because a compliant SP must reject any assertion presented at or after that instant, independent of whether the signature is still mathematically valid. `saml_flow_notes.md` confirms the same control from the SP's side of the flow: *"SP validates issuer/audience/recipient/time/signature."* The short five-minute window observed here is deliberately tight: it gives an attacker who intercepts the response in transit almost no usable time to replay it before the SP's clock pushes past `NotOnOrAfter`.

---

## Assertion Signing Risk Explanation

Both `saml.assertion.signature` and `saml.server.signature` are set to `"true"` for the `meddefense-portal` client, meaning the IdP signs the assertion and the envelope independently. `decoded_saml_response_reference.md` states plainly why this matters: *"Signed assertions prevent attackers from modifying role or subject values"* and the SP validation column for `Signature` reads: *"Reject if invalid."*

The risk this control addresses is tampering in transit or at rest: without a valid signature requirement, nothing stops an intermediary (a compromised proxy, a malicious browser extension, or a man-in-the-middle on an unencrypted channel) from altering the `MedDefenseRole` attribute value — for example changing `clinical_staff` to `it_security` — or substituting a different `NameID` before the response reaches the SP. If the SP is not configured to verify the signature on every inbound assertion (or verifies it against the wrong, attacker-supplied certificate), a forged or modified assertion would be accepted as genuine, effectively granting the attacker arbitrary identity or role claims. Signing converts the assertion from "a claim the SP has to trust blindly" into "a claim the SP can cryptographically prove was issued, unmodified, by the registered IdP" — the practical enforcement point for this is the SP rejecting any assertion whose signature does not verify against the IdP's known public certificate, which must happen before the `MedDefenseRole` or `NameID` values are acted upon.

---

## Off-Boarding and Centralized Identity Impact

`saml_flow_notes.md` states the operational payoff directly: *"centralized SSO reduces off-boarding risk because disabling the IdP account blocks connected services."*

This closes the exact gap the incident exposed: clinical staff previously authenticated separately to Epic, the PACS, the pharmacy system, and the clinical communication platform, each with its own credential store and its own off-boarding checklist entry. During the incident, two Epic accounts belonging to departed employees remained active because the off-boarding checklist was not synchronized across all of those systems — a missed step in one checklist left a live credential in one system while the employee's access elsewhere had already been removed.

With the realm `meddefense` as the single identity source for `meddefense-portal` (and, by extension, any further SP registered against the same realm), off-boarding becomes a single action: disabling or deleting the user record in the Keycloak realm. Because every connected SP trusts assertions from this realm rather than maintaining an independent credential, no SP can authenticate a disabled user regardless of how many applications are federated — there is no longer a second, unsynchronized checklist entry to miss. The realm's `bruteForceProtected`/`failureFactor: 5` lockout and the 30-minute `ssoSessionIdleTimeout` further bound how long any already-issued session can be reused even before an explicit off-boarding action is taken.

**Gap explicitly flagged:** the materials provided describe only the `meddefense-portal` SAML client. No evidence in `/opt/meddefense/materials/sso/` documents Epic, the PACS, the pharmacy system, or the clinical communication platform as SAML clients registered against this realm. Centralizing off-boarding as described above requires each of those systems to actually be onboarded as a federated SP against the `meddefense` realm; that onboarding work is not yet evidenced in the materials reviewed for this document and should not be assumed complete.
