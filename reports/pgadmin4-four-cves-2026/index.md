---
title: "Four pgAdmin 4 Vulnerabilities, Found in a Source Audit and Fixed in 9.20"
date: '2026-12-10'
layout: post
permalink: /reports/pgadmin4-four-cves-2026/
thumbnail: /assets/images/cards/pgadmin4-four-cves-2026.png
hide: true
category: "Vulnerability Disclosure"
description: "Four vulnerabilities in pgAdmin 4 server mode, from a Kerberos sign-in bypass to a Query Tool permission gap, found in a scoped source audit, reported to pgAdmin's security team and fixed in 9.20, with the preconditions, tested mitigations and four Sigma rules."
detection_page: /hunting-detections/pgadmin4-four-cves-2026-detections/
detection_sections:
  - label: "Sigma Rules"
    anchor: "#sigma-rules"
---

**Advisory:** Four vulnerabilities in pgAdmin 4 server mode: [CVE-2026-145783](https://www.cve.org/CVERecord?id=CVE-2026-145783), [CVE-2026-145793](https://www.cve.org/CVERecord?id=CVE-2026-145793), [CVE-2026-145794](https://www.cve.org/CVERecord?id=CVE-2026-145794), [CVE-2026-145784](https://www.cve.org/CVERecord?id=CVE-2026-145784)<br>
**Fixed In:** [9.20](https://www.pgadmin.org/docs/pgadmin4/latest/release_notes_9_20.html), released December 10, 2026<br>
**Tested Vulnerable:** 9.19 and the main branch at commit `ccabf7e`<br>
**Vulnerable Code Since:** 4.30 (Kerberos), 6.3 (MFA), 6.20 (shared servers, per pgAdmin's advisory; my own history check placed the route at 9.0 and the OAuth client secret at 9.7), 9.3 (Query Tool), matching pgAdmin's advisories and not tested<br>
**Credit:** Joseph Harrison of The Hunter's Ledger (for CVE-2026-145794, with eight other reporters pgAdmin also credits)<br>
**Last Updated:** December 12, 2026. Corrected 12 December 2026: the Kerberos precondition before 9.19, the shared-server secrets wording, the shared-server version bound, the limits of two rules, the Kerberos link to the 9.19 fix, the credits and the default log wording.<br>
**Highest Severity:** CRITICAL

> **How severity is set here:** each finding carries pgAdmin's CVSS 3.1 score, the one its CVE record carries. The header gives the most severe of the four, the Kerberos sign-in bypass at 9.1. The other three are High 8.1 and Medium 5.4 and 4.3.

---

## 1. Executive Summary
{: .hl-tier-1}
{: .hl-tab-overview}

Four vulnerabilities in pgAdmin 4's server mode, which I found in a scoped source audit and reported to pgAdmin's security team, are fixed in 9.20, released 10 December 2026, and each has a Common Vulnerabilities and Exposures (CVE) identifier. The most serious, CVE-2026-145783, lets someone with no password and no Kerberos ticket sign in as any existing Kerberos account, an Administrator included, on a server that uses Kerberos sign-in. Before 9.19, pgAdmin's record says any existing account could be taken over, which I did not run. Upgrading is the remedy for all four. The other three are lower in severity, and each needs its own configuration before it can be reached.

- pgAdmin 4 is a web administration tool for PostgreSQL. In server mode it serves many users from one login page and keeps each user's saved server connections, which is why a login bypass in that mode matters.
- The Kerberos sign-in bypass (CVE-2026-145783) is rated Critical, 9.1 on the Common Vulnerability Scoring System (CVSS) version 3.1. The sign-in succeeds on a request whose Authorization header uses any scheme other than Negotiate.
- The multi-factor authentication (MFA) finding (CVE-2026-145793) is rated High, 8.1. A session that has passed only the password step can remove or replace the account's second factor and then pass the MFA gate.
- The other two are Medium. Any signed-in user can read two stored connection secrets, an SSL key passphrase and an OAuth client secret, from an administrator-shared server (CVE-2026-145794, 4.3; pgAdmin's record also lists a `password` connection parameter, which I did not test), and removing a user's Query Tool permission does not stop them reading and running SQL as their own database role (CVE-2026-145784, 5.4).
- pgAdmin verified all four, the fourth only in part, and its first reply came 31 hours after my first report. This was a scoped audit. I identified nine candidate root causes and proved four, so I do not claim these four are all the code holds.

As for exploitation in the wild, I found no sign of it in the two sources I checked on 11 December 2026. pgAdmin's advisories for the four say nothing about exploitation, and none of the four is in the Cybersecurity and Infrastructure Security Agency's Known Exploited Vulnerabilities catalog as released on 10 December 2026. I checked no other source and did not look for exploitation myself.

I could not measure how many deployments run Kerberos, MFA or shared servers. The one exposure figure I have comes from a Censys advisory about a different pgAdmin vulnerability, and section 3 gives it with its limits. The sections below give the preconditions for each finding, the mitigations I tested, four Sigma rules with their limits, and what I did not test.

---

## 2. Who Is Affected
{: .hl-tier-1}
{: .hl-tab-overview}

All four findings apply to pgAdmin 4 in server mode, and each needs a configuration or a role arrangement on top, set out in the table below.

| Finding | What has to be true | Who can use it |
|---|---|---|
| Kerberos sign-in (CVE-2026-145783) | Kerberos is listed in `AUTHENTICATION_SOURCES` (it is not the default) and the gssapi module is installed. An account exists whose authentication source is Kerberos (before 9.19, any existing account, the first Administrator included, according to pgAdmin's record, which I did not run). Any reverse proxy passes the Authorization header through | Anyone who can reach the login page and knows the account's exact username, with no credentials |
| MFA removal or replacement (CVE-2026-145793) | MFA is enabled, which includes the default configuration. The attacker holds the account's pgAdmin password | Someone with a valid account's password, with no action needed from the account holder |
| Shared-server secrets (CVE-2026-145794) | An administrator has shared a server, since sharing has been administrator-only from 9.19, and the server carries an SSL key passphrase or an OAuth client secret | Any signed-in pgAdmin user |
| Query Tool permission (CVE-2026-145784) | A user without the Query Tool permission is connected, with their own database credentials, to a server they own or one shared with them. For the transaction-id path, a Query Tool tab was opened before the permission was removed | That user, limited by what their database role can read or write |

I tested pgAdmin 9.19 (the REL-9_19 branch, commit `062099a`, released 29 October 2026) and the main branch at commit `ccabf7e310a24785d252177734aedde4bc67f88f`, committed on 18 November 2026. I tested no earlier release.

By code history, and not by test, the vulnerable code has been present since pgAdmin 4.30 (January 2021) for the Kerberos sign-in, 6.3 (December 2021) for the MFA finding and 9.3 (April 2025) for the Query Tool finding, the release that introduced the Query Tool permission the finding bypasses; pgAdmin's advisories give the same bounds. For the shared-server secrets my reading had placed the bound at 9.0 (February 2025), and pgAdmin's advisory gives 6.20, with the OAuth client secret from 9.7 (August 2025) and the new connection dialog from 9.0. I took each date from the public repository's history for the code cited in section 6 and the first release tag that contains it. That shows the vulnerable lines were in those releases, and does not show that each release can be exploited. For the Kerberos finding, the account lookup that follows the sign-in differs before 9.19, where pgAdmin's own 9.19 change says a Kerberos principal could be logged in as an internal account of the same name, the initial administrator included.

All proof requests went to local containers with no network access. I did not test, scan or touch anyone's live pgAdmin, and this piece describes no real deployment being compromised.

---

## 3. Why It Matters
{: .hl-tier-1}
{: .hl-tab-overview}

A pgAdmin 4 server holds saved connections to PostgreSQL databases, so an account on it is a step toward those databases. The Kerberos finding is the clearest case. In my lab an unauthenticated sign-in as the Administrator created a second Administrator account, set a master password on the hijacked account and listed that account's own server inventory. Controls with a non-administrator and with no session were refused. I did not test connecting to a listed database or decrypting a saved database password, so I stop at the pgAdmin account.

The four findings are not the first fixes in these code paths. pgAdmin shipped security batches in 9.15, 9.17, 9.18 and 9.19, and the Kerberos finding is a separate defect in the same sign-in path as the 9.19 fix. That fix, for CVE-2026-116239, narrowed the account lookup to the authenticating source, and it does not stop a request that names an account of the Kerberos source itself.

On exposure, the one figure I have comes from Censys's [advisory for CVE-2025-12762](https://censys.com/advisory/cve-2025-12762/), a different pgAdmin vulnerability, a remote code execution through restoring a dump file. Censys wrote that it observed 7,393 potentially exposed hosts running pgAdmin 4 below 9.10, and "below 9.10" is that advisory's filter for its own bug. It has no connection to the four findings here. The figure has three limits. It dates from Censys's December 2025 advisory, it counts only hosts below 9.10, and I tested only 9.19 and main, so it does not show that those hosts are affected. It also does not say how many run Kerberos, MFA or shared servers, which I could not measure, and I have no count of organisations.

Kerberos sign-in is not the default, so the Kerberos finding applies to a subset of those hosts that I could not size. If you run pgAdmin 4 in server mode with Kerberos, treat the Critical finding as yours until you have upgraded.

---

## 4. What Defenders Should Do
{: .hl-tier-2}
{: .hl-tab-defend}

Upgrade to 9.20 or later. It is the remedy for all four, and the mitigations below are partial and cover only some of the findings. I re-ran my proofs against the released 9.20 in my local lab on 11 December 2026, with 9.19 as the control. Each proof still reproduced on 9.19 in the same session, and none of the paths I describe here reproduced on 9.20: the forged Kerberos sign-in was refused, the second-factor methods stayed registered, a sharee no longer received the two secrets, and the filter route and a transaction id kept from before the revocation returned 403 for a user without the Query Tool permission. That is my lab and my proofs, and it does not show that every related path is closed.

Before you upgrade, the release notes say a user registered only for email, with mail turned off while email is still in `MFA_SUPPORTED_METHODS`, can no longer log in or change their methods until an administrator turns mail on or removes email from that list. They also say users of a shared server who relied on the owner's OAuth client secret, SSL key password or `password` parameter must enter their own, because the upgrade removes the copies already made.

If an administrator has shared a server that carries an SSL key passphrase or an OAuth client secret, treat both values as readable by any account that existed before the upgrade, and rotate them. Whether either value is usable outside pgAdmin I did not test. pgAdmin's record for CVE-2026-145794 adds a `password` connection parameter; if a shared server carried one, change that database password too.

For the Kerberos finding I tested two mitigations. Removing `kerberos` from `AUTHENTICATION_SOURCES`, so that only internal sign-in remains, stopped the same requests from logging in, and it helps only where Kerberos is not needed. A reverse proxy that refuses any request whose Authorization header is not `Negotiate` followed by a token also worked, answering all five unauthenticated sign-in requests with 403 while the ordinary internal login still succeeded. That proxy rule rejects any other Authorization header too, including proxy-level Basic authentication, and it helps only where the proxy sits in the request path.

For the MFA finding I have nothing tested to offer beyond the fix. A proxy cannot tell a password-only session from a complete one. My one configuration experiment, setting `MFA_FORCE_REGISTRATION` to `True`, was inconclusive because my test administrator could not get past login to run the attack. A separate fix limiting failed MFA attempts shipped in the same release as [CVE-2026-145792](https://www.cve.org/CVERecord?id=CVE-2026-145792). pgAdmin's record for the MFA finding says its fix holds against guessing the second factor only together with that attempt limit, so take the whole release. The release notes give the defaults as `MFA_MAX_ATTEMPTS` 5 and `MFA_LOCKOUT_PERIOD` 300 seconds.

For the Query Tool finding the database role is the boundary. The three labelled reads I attempted in one run, each of a table the user's role could not select, were refused with `permission denied`. Removing the permission in pgAdmin does not close the path, which is the finding, so the grants on the role the user connects with are the one control I saw work.

For the shared-server finding I tested no mitigation that stops the response carrying the two values. Whether clearing them from shared servers, or unsharing the server, does so is NOT CHECKED, because I reasoned it from the code and did not run it. The detection file does hold a query that lists shared servers carrying either value, which prints key names and flags and never a value.

---

## 5. Detection and Hunting Rules
{: .hl-tier-2}
{: .hl-tab-defend}

The [detection file](/hunting-detections/pgadmin4-four-cves-2026-detections/) holds 4 rules, 4 Sigma (2 detection, 2 hunting), with no YARA and no Suricata, all written from my own lab captures and none confirmed against a production log, because these rules come from a lab and not from an incident.

Whether any rule can fire depends on what your pgAdmin logs. The official container image writes the application log to `/dev/null`, so that file is empty by default, and the application console and file levels default to WARNING. Where an access log is configured, or the container's standard output is collected, gunicorn's access log has its default format, which records method, path, query, status, referer, user agent and a remote-user field, and no request header and no response header. A reverse proxy in front of pgAdmin is therefore the only place the Authorization scheme can be logged, and it should log the scheme (the first word) and not the header.

| Rule | Finding | Tier | What it matches | What my tests showed |
|---|---|---|---|---|
| Login request with a non-Negotiate Authorization scheme | Kerberos sign-in | Detection | `/authenticate/login`, `/login` or `/` carrying any scheme other than a case-exact `Negotiate` | 12 hits in each 92-line backend log: 5 unauthenticated sign-ins, 6 failed attempts with a Basic header and 1 POST to `/login` answered 405. On the proxy logs the same 12 requests appear and the proxy refused every one with 403. The one benign internal login gave 0 hits. Needs a proxy log that records the scheme. A sender using the scheme `-` is not recorded by this rule |
| Login POST with a remote user in the access log | Kerberos sign-in | Hunting | `POST /authenticate/login` answered 302 with a remote user recorded | 7 hits in each 92-line log. It catches 2 of the 5 unauthenticated sign-ins, the two sent with a Basic header, because gunicorn fills the field only from a Basic header's user name |
| `POST /mfa/register` answered 200 | MFA | Hunting | Every successful POST to the MFA registration endpoint | 9 hits in 108 lines, of which 3 were not attacks: 2 enrolments by the account holder and 1 anonymous request that changed nothing. The log carries no session or account identity |
| Non-numeric object id | Query Tool permission | Detection | A non-digit value where pgAdmin sends an object id, on 4 of the 10 routes | 6 hits in 74 lines, and 0 on the 3 numeric requests to the same routes. The other 6 routes carry the value in a request body, which an access log does not record. The rule does not see the filter-validation route or live transaction ids, which only the PostgreSQL statement log shows |

On the fixed 9.20 build the two request-shape rules, the non-Negotiate Authorization scheme on login and the non-numeric object id, still fire on the same attempts, 12 and 6 hits, so they also flag attempts against patched servers, while the two status-keyed rules, the login POST with a remote user and the MFA register POST, drop on that build.

I replayed each rule against the lab's access logs with a small matcher I wrote that evaluates the Sigma condition tree. It is not Elastic or any other backend, so a hit shows that the rule logic fits the captured lines and does not show how a particular backend behaves. The four rules passed `sigma check` with no errors and no condition errors, and converted to Lucene and EQL, Elastic's query syntax and its event query language, in 8 of 8 attempts. The first rule names a product and a field outside the SigmaHQ taxonomy, so it is a site rule and not an upstream candidate as written.

The EQL form of the first rule has a gap. EQL's regex match is case-insensitive, so the converted query excludes a lower-case `negotiate` scheme, which is a working bypass, and the Lucene form catches it. If you deploy it on EQL, record that limit. Upstream coverage of the two Detection-tier rules is not established. The validation gate's prior-art search returned no similar rule above its threshold for the object id rule and could not run for the first rule, and it compares only rules of the same log source class, so that is not evidence that no upstream rule covers them. I read no upstream rule myself.

The first Kerberos rule covers `/authenticate/login`, `/login` and `/`. The GET requests that signed in on unpatched main were not part of my logging runs, so its coverage of GET requests to `/login` and `/` rests on the earlier patch-test record. A real Kerberos login through a key distribution center, the server that issues Kerberos tickets, was also not captured, because the lab had none, so I could not compare the application's INFO line for a genuine ticket login with an unauthenticated one.

I wrote no rule for the shared-server finding. The two reads involved are the same requests pgAdmin's pages send when a user opens a shared server, and the secrets travel in response bodies that no log I captured records. For the Query Tool finding the PostgreSQL log with statement logging on shows the rendered SQL, including stacked statements (several SQL statements sent as one query), and its `app=` prefix needs `%a` in `log_line_prefix`. I did not measure the volume cost of statement logging, or how often pgAdmin's ordinary SQL errors produce the same log line, so I wrote no rule on it.

---

## 6. The Four Findings
{: .hl-tier-2}
{: .hl-tab-findings}

The findings run in order of severity. Each gives the cause in plain words, what I demonstrated, pgAdmin's score and what its fix does, and a collapsed block holds the file and line references at the pinned commit. I name routes, methods, header schemes and status codes where a defender needs them, and no request bodies or request sequences.

### 6.1 Kerberos sign-in without a ticket (CVE-2026-145783)

pgAdmin's CVE record for this finding is [CVE-2026-145783](https://www.cve.org/CVERecord?id=CVE-2026-145783), which classes it as CWE-287, Improper Authentication.

A pgAdmin 4 server that lists Kerberos as an authentication source signs a request in as the account named in the login form whenever the request carries an Authorization header with any scheme other than Negotiate. No ticket and no password are involved. I demonstrated it on 9.19 and on main as the documented Administrator account, which received an Administrator session, and as a non-administrator, whose session held only that account's own role and was refused the user list.

{% include video-figure.html slug="pgadmin4-four-cves-2026" src="f03-signin-clip.mp4" poster="f03-signin-poster.png" width="1280" height="720" n="1" seconds="11" caption="Kerberos sign-in without a ticket on pgAdmin 9.19 in my lab, with Kerberos and the internal source both enabled: the login page reports no Kerberos ticket, one request carrying only the scheme Bearer is sent from the lab client, and the browser then opens pgAdmin as the Administrator account the form named." text="The clip opens on the pgAdmin login page, where a notice says Kerberos authentication failed because no Kerberos ticket was found. After about three seconds the lab client sends one request that carries only an Authorization header with the scheme Bearer, which is not shown, and the browser is pointed at pgAdmin. The application opens signed in as user@EXAMPLE.COM, a Kerberos account, the master password prompt is closed, and User Management is opened. It lists the lab accounts, and the signed-in one has the Administrator role." %}

pgAdmin can list several sign-in methods, which it calls authentication sources, and it signs in the account named by the first source that says yes (`authenticate/__init__.py:394-407`). The Kerberos source should say yes only after checking a Kerberos ticket, which a browser sends in the request's Authorization header under the scheme name `Negotiate` (RFC 4559).

The Kerberos check begins by assuming success. It changes that answer only when the header's first word is exactly `Negotiate`, so a header with any other first word takes no branch and the untouched success stands. Because the login code signs in whatever a source approves, that success signs in the account named in the form.

The scheme decides the outcome. A request with no header gets a 401 with `WWW-Authenticate: Negotiate`, and `Negotiate` followed by a token is checked by the Kerberos library. A bare `Negotiate` with no token after it crashes the check and returns HTTP 500. Any other scheme signs in, including a lower-case `negotiate`, `Bearer` and an invented one.

In my lab I measured the same sign-in request on two builds of 9.19, one with Kerberos as the only authentication source and one with the internal source enabled as well, and the table summarises the server's access log and the next request each session made. A server with Kerberos only answers a request with no Authorization header with 401, while one with the internal source also enabled returns the login page with 200, and neither gives that request a session.

| Build | Authorization header | Status of `POST /authenticate/login` | Session afterwards |
|---|---|---|---|
| Kerberos only | none | 401, with `WWW-Authenticate: Negotiate` | none |
| Kerberos only | scheme `Bearer` | 302 | signed in as the named account |
| Kerberos and internal | none | 200, the login page | none |
| Kerberos and internal | scheme `Bearer` | 302 | signed in as the named account |

The same code is reached from `GET /login`, `GET /` and `GET /authenticate/login` as well as from the login POST. On unpatched main all three GET requests signed in when sent with a form naming the account.

My lab ran with no key distribution center, keytab or ticket, because the bug means none is involved. Ten controls, each run on every build and round, held. A request with no header got no session, a posted password gave no login, naming an internal account gave no login, and neither did a deactivated account, a non-existent account, a garbage `Negotiate` token, a different-case name or an internal-only build. A legitimate internal login worked, which shows the client can see a login at all, and a non-administrator principal got a non-administrator session. The scenario set ran 288 times across six builds, three authentication configurations on each of two versions, counting an independent re-run, with the same result on repeat runs of the same build.

pgAdmin scored it 9.1 (CVSS 3.1, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`). Confidentiality and Integrity are High because the attacker acts as the target user in pgAdmin, who may be an administrator, and Availability is None because pgAdmin rates no capability beyond that account's normal use. I did not test deleting or deactivating another account.

pgAdmin's fix accepts only a two-part header whose scheme is exactly `Negotiate`, compared case-insensitively as RFC 7235 requires, and the check no longer starts from success. I re-ran the proof on the released 9.20 build on 11 December 2026, with 9.19 as the control, which still reproduced. On 9.20 every forging request stopped signing in on both configurations, the GET entry point was refused with 401 on the Kerberos-only configuration and returned the login page with the internal source enabled, the bare `Negotiate` that returned 500 now returns 401 on the Kerberos-only configuration and the login page with the internal source enabled, and the internal login control still worked. The retest covers the paths the proof tests, not every related path.

<details markdown="1" class="hl-teardown">
<summary>Kerberos finding: file and line references at the pinned commit</summary>

- `web/pgadmin/authenticate/kerberos.py:174` sets `retval = [True, None]`, the starting success.
- `kerberos.py:188-189` splits the header and compares its first token with `Negotiate`, the only branch that overwrites the success.
- `kerberos.py:221` returns the untouched success.
- `web/pgadmin/authenticate/__init__.py:401-407` treats that status as a verified login and replaces the posted username only when the source returned one.
- `web/pgadmin/authenticate/internal.py:74-76` looks the account up by the posted username and the authenticating source.
- On 9.19, `kerberos.py` and `internal.py` are byte-identical to main, and `authenticate/__init__.py` differs by one hunk, so its later line numbers sit three lower.

</details>

### 6.2 Second factor removed or replaced (CVE-2026-145793)

pgAdmin's CVE record for this finding is [CVE-2026-145793](https://www.cve.org/CVERecord?id=CVE-2026-145793), which classes it as CWE-304, Missing Critical Step in Authentication.

With only an account's pgAdmin password, an attacker can delete the account's only registered second factor, or add one of their own, and then pass the MFA gate. In my lab a session that had passed only the password step was redirected to the MFA validation page when it asked for `/browser/`. After one POST to `/mfa/register` deleted the account's only method, `/browser/` and the identity endpoint returned 200 for that user.

{% include video-figure.html slug="pgadmin4-four-cves-2026" src="f01-mfa-clip.mp4" poster="f01-mfa-poster.png" width="1280" height="720" n="2" seconds="12" caption="Second factor removed on pgAdmin 9.19 for an account whose only method is an authenticator app: the password step stops at the second-factor page, and after one request from the lab client removes the method, the same session opens pgAdmin and no method is left registered." text="The clip opens on the pgAdmin login page, where the lab account alice@example.com signs in with its password. pgAdmin sends the session to the Authentication page, which asks for a code from the authenticator app. The lab client then sends one request, which is not shown, that removes the account's only registered method, and the browser is pointed at pgAdmin. It loads signed in as alice@example.com. The Two-Factor Authentication dialog opened from the user menu lists Email Authentication and Authenticator App, each with only a Setup button, so no method remains." %}

pgAdmin's sign-in has two steps, and each records something different. The password step logs the user in, which is all `current_user.is_authenticated` reports (`internal.py:88`), and the second-factor step sets `session['mfa_authenticated']` after a correct code (`mfa/views.py:136`).

The MFA registration view checks only the first, which the password step satisfies. Its test of the second, which produces the message "Complete the authentication process first", sits inside the GET branch that shows the page, and after the POST branch that changes the registration, so a POST never meets it. In the POST branch one specific action value starts a setup and every other value goes to the removal code, which deletes the user's MFA record. With no method registered, the MFA gate treats the user as not needing a second factor and marks the session as passed, so deleting the last method opens the MFA-protected routes in that session.

The replace path works the same way. With an e-mail method registered, the session obtained a server-generated authenticator secret, registered it, validated with a code from it and read `/browser/` with a 200. The account holder's own method stayed registered, so the change adds a second way in and removes no existing one. pgAdmin's record describes a second route to the same result, in which a password-only session mails a code to an address it chose and enters it on the validation page, and I did not test that route.

The controls held. An unauthenticated session was refused, and a first-factor session's GET of `/browser/`, `/mfa/register` and `/user_management/current_user.js` each returned 302 to the validation page, so the GET path enforces the second factor and the POST path does not. The proof steps ran three times, once on 9.19 and twice on main in separate containers 5 minutes 24 seconds apart, and the script printed 19 proved, 0 not reproduced and 2 observations each time. An independent re-run on both images matched in 21 of 21 summary rows.

pgAdmin scored it 8.1 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`). Confidentiality is High because passing MFA gives the whole session, including saved server connections and probably saved passwords. My lab had no database servers configured, so I did not show that part.

pgAdmin's fix runs one check before both GET and POST handling. If MFA is enabled, the session has not passed it and the user has at least one registered method, the request is redirected to the validation page. I re-ran the proof on the released 9.20 build on 11 December 2026, with 9.19 as the control, which still reproduced. On 9.20, from a password-only session both the own-authenticator add and the delete of the only method were refused with that redirect. The retest used a copy of the proof that sends the CSRF token the session can read, because 9.20 also added a CSRF check to those routes.

The retest covers the paths the proof tests, not every related path. The separate fix limiting failed MFA attempts shipped as [CVE-2026-145792](https://www.cve.org/CVERecord?id=CVE-2026-145792) (Medium 6.8), reported by 0xpack, and I tested it in the same retest: 50 wrong codes now lock the attempt, with statuses 302 and 401. pgAdmin's 9.20 release notes also list a related fix, [CVE-2026-145785](https://www.cve.org/CVERecord?id=CVE-2026-145785), reported by 0xpack, which requires the second factor on the PSQL, ERD and Schema Diff Socket.IO handlers and many HTTP routes in server mode; I did not test it.

<details markdown="1" class="hl-teardown">
<summary>MFA finding: file and line references at the pinned commit</summary>

- `web/pgadmin/authenticate/mfa/views.py:338` is the only gate before the POST, `current_user.is_authenticated`.
- `views.py:370` opens the `GET` branch, and `views.py:376-380` holds the second-factor test and the "Complete the authentication process first" redirect inside it.
- `views.py:196` is the one comparison that takes the setup branch, and `views.py:204` calls the removal for any other value.
- `web/pgadmin/authenticate/mfa/utils.py:334` and `:351` define and run the deletion of the user's MFA record.
- `utils.py:218-219` reports the user as registered only when at least one method exists, and `utils.py:296-297` sets `session['mfa_authenticated'] = True` and runs the wrapped view when none does.
- The five MFA files are byte-identical in the 9.19 and main trees.

</details>

### 6.3 Shared-server secrets (CVE-2026-145794)

pgAdmin's CVE record for this finding is [CVE-2026-145794](https://www.cve.org/CVERecord?id=CVE-2026-145794), which classes it as CWE-200, Exposure of Sensitive Information to an Unauthorized Actor.

A signed-in user can read, from a server an administrator has shared with all users, two connection secrets the owner stored for it, the SSL key passphrase and the OAuth client secret. An ad hoc copy of the server, the private copy pgAdmin makes when a user connects to it through the ad hoc connection form, also carries the owner's SSH tunnel fields. In my lab one authenticated GET returned both secrets in the connection parameters and in the connection string, along with the owner's database username and seven owner file-path strings on the first call.

The table summarises response checks on 9.19 made as a signed-in non-administrator sharee, with the values themselves left out. One `GET` of the shared server returned both secrets, and a server not shared with that user was refused.

| Request | Server | Status | `sslpassword` | `oauth_client_secret` |
|---|---|---|---|---|
| `GET /browser/server/obj/1/1` | shared by the administrator | 200 | present | present |
| `GET /browser/server/obj/1/2` | not shared with this user | 410 | none | none |

pgAdmin keeps the owner's connection parameters from sharees with a fixed list of seven names, each a file path. The list holds `passfile`, `sslcert`, `sslkey`, `sslrootcert`, `sslcrl`, `sslcrldir` and `sslkeylogfile`. `sslpassword` and `oauth_client_secret` are not on it, so a sharee inherits them and is returned them. The code's comment calls the list "File-path keys" that are "credentials, or paths to them" (`servers/__init__.py:57-64`), and my reading, which the comment does not state, is that the list was built as a list of file paths, so two credentials that are not paths were missed.

pgAdmin's record also lists a `password` connection parameter, which can only be set through the API or an import and, with the owner's role as the shared username, allows connecting as the owner. It says an ad hoc connection also copied the owner's SSH tunnel identity and password exec command. I did not test the `password` parameter, and it is separate from the owner's saved database password that I found was not handed over (see the bounds below).

The route that opens the new-connection dialog needs only a login and returns the owner's whole parameter set for every shared server. No tool permission is needed, and a user whose role had every `tools_*` permission removed still received a 12-key entry. The documentation puts general connection parameters on the owner's side of a shared server, so a maintainer may read these two as general parameters. I frame the finding as two password-typed values readable by every signed-in user, and I do not claim a broken documented promise.

The ad hoc copy clears ownership, the password, the save-password flag and the tunnel password, and replaces the connection parameters. It does not clear the owner's tunnel username, tunnel identity-file path, tunnel authentication flags or post-connection SQL. In a separate run a sharee's ad hoc connect request was answered with a 428 prompt carrying the owner's tunnel username and identity-file path. The sharee's own server record held the owner's tunnel values, while the same sharee's normal view of the server masked them.

The controls show that the data is real and that the guarded keys stay guarded. The owner's own request returned 7 of 7 file keys, both secrets and the saved password. A sharee's request returned 0 of 7 file keys and a null password, a server not shared with the user returned 410 and was absent from the dialog, and the owner's record was unchanged after the clone.

The finding is bounded in three ways. The owner's saved database password, the one kept in the server's password field, is not handed over, and that is separate from the `password` connection parameter in pgAdmin's record, which can be set only through the API or an import and which I did not test. The identity file is a path string resolved in the caller's own storage so the key itself is not obtained, and no SSH server was run. I did not test whether either secret is usable outside pgAdmin.

The shared-server proof ran twice on main and twice on 9.19, at least five minutes apart in fresh containers, with identical verdicts in all four runs. Each run made 11 checks, 6 proved and 5 controls or premise checks, and the ad hoc proof made 9, 4 proved and 5 controls. An independent re-run matched 11 of 11 and 9 of 9 rows on both images.

pgAdmin scored it 4.3 (`AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`). Confidentiality is Low because these parameters are uncommon and the SSL key passphrase is only useful together with the key file on the pgAdmin host.

I re-ran the proof on the released 9.20 build on 11 December 2026, with 9.19 as the control, which still reproduced. On 9.20 the response no longer carried the two secrets or the owner's other connection fields to a sharee: the six leak checks stopped leaking and the five controls were unchanged. The retest covers the paths the proof tests, not every related path.

<details markdown="1" class="hl-teardown">
<summary>Shared-server finding: file and line references at the pinned commit</summary>

- `web/pgadmin/browser/server_groups/servers/__init__.py:65-69` defines `SENSITIVE_CONN_KEYS`, the seven names.
- `web/pgadmin/tools/sqleditor/__init__.py:2603-2611` routes `GET /sqleditor/new_connection_dialog` with only `@pga_login_required`.
- `web/pgadmin/utils/driver/psycopg3/__init__.py:152-159` returns the owner's server row to a sharee who has no shared-server row yet, so the connection manager is built from the owner's values.
- `web/pgadmin/misc/workspaces/__init__.py:201-225` is the ad hoc clone, and the clear list at `:206-218` holds only the ownership flags and the three password fields.
- `oauth_client_secret` is accepted by the save path only with libpq (PostgreSQL's client library) 18 or later, which the lab ran.
- Sharing has been administrator-only since 9.19 (CVE-2026-116248), so the precondition is a server an administrator shared.

</details>

### 6.4 Query Tool permission removal does not stop SQL (CVE-2026-145784)

pgAdmin's CVE record for this finding is [CVE-2026-145784](https://www.cve.org/CVERecord?id=CVE-2026-145784), which classes it as CWE-862, Missing Authorization.

An administrator can remove a role's Query Tool permission and the user can still read and run SQL, as their own database role, through routes that do not check that permission. This is the same security property CVE-2026-17350 addressed in 9.17, where the permission was checked on one route per tool. Three sub-causes contribute, and in my judgment they are not equally serious. The filter-validation route and live transaction ids cross the permission boundary. The object-browser routes that render values into SQL run as the caller's own database role, so on their own they are hardening and not a boundary.

<figure style="text-align: center; margin: 2em 0;">
  <img loading="lazy" src="{{ "/assets/images/pgadmin4-four-cves-2026/f02-querytool-denied.png" | relative_url }}" alt="A pgAdmin 4 window signed in as alice@example.com with a Permission Denied dialog over the dashboard, saying the user does not have the necessary permissions to access this feature, after Query Tool was chosen from the Tools menu on a connected server.">
  <figcaption><em>Figure 3: With the Query Tool permission removed from the role, the user's own attempt to open a Query Tool on a connected server in pgAdmin 9.19 is refused in the interface, which shows the removal is in force before the other routes are used.</em></figcaption>
</figure>

pgAdmin enforces a tool permission route by route, with a decorator (a check that runs before the route's code) on each route that should need it, so a route without that decorator is not covered by the permission at all. The filter-validation route carries only a login check, where the two routes that open a Query Tool or View/Edit Data tab carry the Query Tool permission check. It renders the caller's WHERE text into SQL and returns the result, so a user denied the tool can read a table's value through it.

The table summarises response checks on 9.19 for the same user, a role without the Query Tool permission, with the returned values left out. The route that opens a Query Tool refused, the filter-validation route returned the value of a table the user's database role can read, and the same route aimed at a table that role cannot read was refused by the database.

| Request | Status | Outcome |
|---|---|---|
| `POST /sqleditor/initialize/sqleditor/1001/2/1/5` | 403 | Query Tool refused |
| `PUT /sqleditor/filter/validate/1/5/1259`, readable table | 200 | the table's value came back |
| `PUT /sqleditor/filter/validate/1/5/1259`, unreadable table | 500 | `permission denied`, no value |

Each open Query Tool tab has a transaction id, a number its later requests carry in the path (`/query_tool/start/<trans_id>` at `sqleditor/__init__.py:1118-1123`). An id issued before the permission was removed keeps working, because the three routes that start a query, a data view and a download carry only the login check. The documentation says permission changes apply immediately. In my lab a transaction id minted while the permission was held still ran `CREATE TABLE` and `INSERT` after it was revoked.

Object-browser routes also render request values into SQL without quoting. The table and foreign table column lists, the publication column list and the column properties route take an object id from the query string or the path, and the language, publication and subscription deletes take it from a request body. Across the ten routes I ran, a readable table's value came back six ways, through the filter-validation result, two column-list responses and three error messages, and the remaining routes ran a stacked statement.

Everything ran as the connection's PostgreSQL role. On the reads I tried, a table that role could not read was refused with `permission denied`, and no operating-system command ran. On a shared server the user must supply their own role's password, so I found no gain across users. My test role held every permission except the Query Tool, and I did not test roles with fewer.

I narrowed my Query Tool report after sending it. One control showed that the object browser's own dialogs already let a user with the right grants run statements and create objects, so the object-browser routes add less than they first appeared to, and I sent pgAdmin the corrected report the same day.

pgAdmin scored it 5.4 (`AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`). Integrity is Low because a role without CREATE cannot write rows through the object browser but can with a stacked INSERT or UPDATE through the filter route or a live transaction id.

pgAdmin's fix puts the Query Tool permission check on the filter route and on five session routes, quotes the object ids with a literal-quoting function and coerces the column number to an integer. I re-ran the proof on the released 9.20 build on 11 December 2026, with 9.19 as the control, which still reproduced. On 9.20 the filter route returned 403 for a user without the permission, and a transaction id kept from before the revocation was refused. The language, publication and subscription deletes, the two column-list routes, the publication column list and the column number all rejected the injected values. An intended side effect is that well-formed filter requests from a user without the permission also return 403. The retest covers the routes the proof tests, not every related path, and pgAdmin's fix covers the routes it lists.

<details markdown="1" class="hl-teardown">
<summary>Query Tool finding: file and line references at the pinned commit</summary>

- `web/pgadmin/tools/sqleditor/__init__.py:839-840` is `validate_filter` behind `@pga_login_required` alone. The two routes that open a tab carry `@permissions_required(AllPermissionTypes.tools_query_tool)` at `:225` and `:492`.
- `web/pgadmin/tools/sqleditor/templates/sqleditor/sql/default/validate.sql:1-5` renders `row_filter` unquoted into the statement.
- `sqleditor/__init__.py:994`, `:1123` and `:2235` define `start_view_data`, `start_query_tool` and `start_query_download_tool`, each behind `@pga_login_required` only.
- `web/pgadmin/browser/server_groups/servers/databases/schemas/tables/__init__.py:736` and `:744` read `tid` from `request.args`, and `.../tables/templates/tables/sql/default/get_columns_for_table.sql:14-17` renders it as {% raw %}`c.oid = {{tid}}::OID`{% endraw %}.
- `web/pgadmin/browser/server_groups/servers/databases/publications/__init__.py:865` and `:871` take `tid` from `request.args` the same way.
- The guarded siblings, tablespace and schema delete, refuse the same shape with `invalid input syntax for type oid` and create no object.
- The test role held every permission except `tools_query_tool`. The Query Tool entry routes returned 403 for that user, and an ownership gate returned 410 for another user's server.

</details>

---

## 7. How the Audit Ran
{: .hl-tier-2}
{: .hl-tab-method}

The proofs carry these findings. The automated candidate filtering in front of them was weak, so the trust a reader can place in the audit sits in the lab runs and their controls and not in the filtering. I ran the audit in layers, each with its own denominator.

I started with a calibration. I ran the audit pipeline blind on an older pgAdmin commit, which produced 726 candidate vulnerabilities. A review pass rejected 615 of them and left 105. Those 105 were leads and not findings: 55 needed a lab proof and 50 were still open.

I then rechecked all 105 against 9.19 and main. Of them, 47 were fixed in both, 55 were present in both, 1 was present in 9.19 and fixed on main, and 2 had changed too much to call. A known, already-fixed vulnerability that I had planted as a control came back fixed in both trees.

From those leads I ranked ten areas by how much of the default configuration they touch and which security boundary they cross. pgAdmin had shipped security batches in four recent releases, so other researchers were working the same code. The Kerberos sign-in, MFA, SQL without the Query Tool permission and a sharee reading the owner's secrets were four of the ten.

The audit proper covered pgAdmin main at the pinned commit, scoped to those ten areas, and it was not a full re-run. Components outside the ten, the JavaScript front end except where an area's sink runs there, the Electron runtime, the tests and the migrations were out of scope and not checked.

Static-analysis scanners added no candidate that survived. I then read the code one topic at a time: authentication sources, SQL without the Query Tool permission, MFA, shared servers, cross-role SQL, and a mixed set for CSRF, Socket.IO and CSV. Each topic carried a known guard or earlier fix as a control and found it. The MFA topic classed 1,590 handlers, 305 of them (19%) carrying the login decorator. The shared-server topic classed 75 of 75 columns, and the cross-role topic counted 3,034 raw template interpolations, which is a count and not a clearance.

A second reviewer, working without sight of how confident the first readers were, then tried to reject candidates across 74 candidates in 9 groups. I planted two controls, a design that pgAdmin documents, which it had to reject, and a candidate I had held back, which it had to reopen, and it handled both correctly. It rejected 3 of 55 candidates (5.5%), upheld 16 of 19 earlier rejections and reopened 3. A rejection rate that low means the review was not a strong filter on these candidates. I accepted it because both controls passed and every candidate had already survived three earlier passes.

After merging the results I held 87 candidates, of which 19 were rejected, 18 were proved and 50 were not proved. I identified nine candidate root causes and proved four. The other five root causes, and the rest of the 50 candidates, were neither proved nor cleared.

Each proof ran in a local container lab with no network, on PostgreSQL 18.7, against builds of both 9.19 and main. Each carried controls in the same pass, was repeated at least five minutes later in a fresh container, and was re-run independently, and the Kerberos proof alone ran 288 scenarios. I then searched for more instances of the four root causes. One search reviewed 763 of 763 hits, and another ran 16 searches over 219 hit lines, of which 72 folded into 9 observations, 5 were new, 118 were rejected and 24 did not apply. One new candidate from the second search became the ad hoc copy proof in the shared-server finding.

Before sending, I ran 23 search terms against public GitHub issues and pull requests, each as an issue search and a pull-request search, with the Kerberos advisories as a control that returned. No public issue or pull request covered any of the four root causes. Draft advisories, the maintainers' mailing list and private reports were out of reach, so a project hardening the same area can overlap with a private report I could not see.

None of this measures how many such bugs the method misses. My one valid recall measurement, a known bug in this same project, was found early and then lost at a late filtering step. I therefore make no claim about a detection rate, and I do not say that nothing else is there.

---

## 8. Disclosure Timeline
{: .hl-tier-2}
{: .hl-tab-disclosure}

I reported all four findings to pgAdmin's security team by email, and pgAdmin's programme offers CVE credit and no bounty. It asks for few, tested reports and acknowledges within 48 hours. The first reply came 31 hours and 17 minutes after my first report.

| Date (UTC) | Observation |
|---|---|
| 2026-11-23 | I pinned pgAdmin main at `ccabf7e` and scoped the audit, after confirming upstream had no new commit |
| 2026-11-23 to 2026-11-24 | The four root causes were proved in the lab, each with controls and a repeat, and re-run independently, the last clean-room run ending at 00:48 on 24 November |
| 2026-11-24 02:18 | I sent four reports to pgAdmin's security address within 22 seconds, each with a written root cause, a proof and a proposed fix |
| 2026-11-24 15:03 | I sent a corrected Query Tool report in the same thread, after my own control narrowed it |
| 2026-11-25 09:13 to 09:21 | pgAdmin wrote four patches, the first 30 hours and 55 minutes after my first report |
| 2026-11-25 09:35 | Dave Page replied to all four reports with patches and a written description, and Ashesh Vashi replied in the same thread a minute later |
| 2026-11-25 12:09 to 12:54 | I tested the patches against my lab builds and wrote a verdict for each |
| 2026-11-25 13:12 | I replied with the patch-test results and my agreement with pgAdmin's four scores |
| 2026-11-25 14:20 | pgAdmin said it would request CVEs for all four through the PostgreSQL project, which acts as the CVE Numbering Authority (CNA) for pgAdmin, and credit me as Joseph Harrison of The Hunter's Ledger. It also said a separate fix limiting failed MFA attempts ships in the same release; it shipped as [CVE-2026-145792](https://www.cve.org/CVERecord?id=CVE-2026-145792), reported by 0xpack |
| 2026-11-25 14:33 | I told pgAdmin I would publish nothing about the four before the release |
| 2026-11-26 13:37 | pgAdmin said the next release was scheduled for 10 December, with the CVEs in the release notes and on its website |
| 2026-12-10 | pgAdmin released 9.20 with the four fixes and published CVE-2026-145783, CVE-2026-145793, CVE-2026-145794 and CVE-2026-145784 |

---

## 9. What I Would Do Differently
{: .hl-tier-2}
{: .hl-tab-confidence}

This section is for other researchers. pgAdmin accepted all four reports as vulnerabilities, the fourth only in part. The findings held, and what I would change is how far I took the impact and how wide I swept a class.

The first lesson is that my lab held too little for the full impact to show. In the Kerberos report I ran the create branch of the user-management save and wrote that update and delete had not run, though an Administrator who can delete or deactivate any account was one request away in a lab I already had. In the MFA report my lab had no database servers registered, so the saved connections a full session reaches never appeared. Showing only what I have run is right, and what went wrong is that I ran too little.

The second is that checks I listed as read and not run were cheap. I wrote that I had not sent the three GET entry points for the Kerberos finding, and when I sent them later they signed in. Any not-checked item that is one more request against a lab I already have now gets run before I send.

The third is that I listed a class of routes by the ones I tested where I should have swept the whole class. My fix list for the Query Tool report named three session routes, and pgAdmin's fix covers more. I now list every route that lacks the check and say which of them I ran.

The fourth is that I led with the weakest part. My summary of the Query Tool report headlined the object-browser routes, which run as the caller's own database role, while the filter route and live transaction ids are the ones that cross the permission boundary. The body argued the narrow gain correctly and the headline did not follow it, so I now lead with the part that crosses the boundary.

The last concerns prior art. One of my four reports left out the limit of my duplicate search, so I now state it in every report. I expect overlap on a project that is hardening the same area, because a public search cannot see a private report.

---

## 10. Confidence Summary and What I Did Not Test
{: .hl-tier-2}
{: .hl-tab-confidence}

I proved the four findings in a lab I built, on two builds, and these are the limits of that testing.

I re-ran the four proofs on the released 9.20 build on 11 December 2026, with 9.19 as the control, and each still reproduced on 9.19 in the same session. The retest covers the paths those proofs test and does not show that every related path is closed. pgAdmin's own tests were not run.

For the Kerberos finding I did not test the update and delete branches of the user-management handler, role-permission changes, decrypting a saved database password, an account that already holds a master password, a session signed in without credentials reading another user's private servers, connecting to a listed server, an account with MFA registered, or a login through a real key distribution center.

For the MFA finding I did not test a full pgAdmin session with saved servers, because my lab had none, or a later login after the delete. I read but did not run e-mail enrollment from an account that already has a method. I did not get a result for `MFA_FORCE_REGISTRATION` set to `True`, and I did not test authentication sources other than internal, more than one gunicorn worker, or earlier releases.

For the shared-server finding I did not test whether either secret works outside pgAdmin, because the lab had no identity provider and I held no `sslkey`. I did not use the owner's file paths against the owner's files, test what a rotation does to the stored copies, connect through the inherited tunnel, check browser rendering or test a second login for either sharee.

For the Query Tool finding I did not test anything beyond what the caller's own database role can reach, roles with fewer permissions, or the shared-server test on more than 4 of the 10 routes.

On the audit as a whole, I identified nine candidate root causes and proved four. The other five, and 50 candidates in all, were not proved, and the 3,034 raw template interpolations were counted and not cleared. I can say these four were proved with controls, and I cannot say how many more there are.

| Claim | Confidence | What would change it |
|---|---|---|
| All four defects reproduce on 9.19 and on main at the pinned commit, in my lab | DEFINITE | A repeat on either build that fails to reproduce one of them |
| The root causes sit at the lines cited in section 6 | DEFINITE | A different reading of those lines at that commit |
| pgAdmin's fixes stop the paths I tested for the Kerberos, MFA and Query Tool findings, on the released 9.20 build | HIGH | An untested path that still works, or a repeat on the released build that fails to stop one of them |
| The shared-server fix stops the two secrets reaching a sharee, on the released 9.20 build | MODERATE | A repeat on the released build that shows either secret reaching a sharee, or an untested path that still does |
| Censys observed 7,393 potentially exposed pgAdmin 4 hosts below 9.10 when it published its December 2025 advisory for a different vulnerability | MODERATE | A current Censys count, since the figure is a year old and its "below 9.10" filter belongs to that advisory |
| The vulnerable lines were present from 4.30 (Kerberos), 6.3 (MFA), 6.20 (shared servers, per pgAdmin's advisory; my own history check placed the route at 9.0 and the OAuth client secret at 9.7) and 9.3 (Query Tool), by code history and matching pgAdmin's advisories | MODERATE | A run on an earlier release, or a later change to the code around the cited lines that I did not trace |
| Any release before 9.19 is exploitable as described | INSUFFICIENT | A run on an earlier release |
| A session signed in through the Kerberos bypass reaches the databases behind pgAdmin | INSUFFICIENT | Connecting to a listed database from such a session in my lab |

---

## 11. Credit and Thanks
{: .hl-tier-2}
{: .hl-tab-disclosure}

Thanks to pgAdmin's security team, and to Dave Page, Hitesh Jambhale and Ashesh Vashi in particular. pgAdmin's records credit Hitesh as remediation developer and reviewer on all four. Dave verified all four reports, the fourth only in part, and had patches for them 31 hours after my first report. Ashesh replied in the same thread.

pgAdmin agreed to request the CVEs through the PostgreSQL project and to credit the four reports to Joseph Harrison of The Hunter's Ledger. pgAdmin's advisory for CVE-2026-145794 also credits eight other reporters who found the shared-server issue.

## 12. References
{: .hl-tier-2}
{: .hl-tab-disclosure}

- [pgAdmin 4 9.20 release notes](https://www.pgadmin.org/docs/pgadmin4/latest/release_notes_9_20.html)
- [pgAdmin security advisories page](https://www.pgadmin.org/security/)
- [CVE-2026-145783 record, Kerberos sign-in without a ticket](https://www.cve.org/CVERecord?id=CVE-2026-145783)
- [CVE-2026-145793 record, second factor removed or replaced](https://www.cve.org/CVERecord?id=CVE-2026-145793)
- [CVE-2026-145794 record, shared-server secrets](https://www.cve.org/CVERecord?id=CVE-2026-145794)
- [CVE-2026-145784 record, Query Tool permission](https://www.cve.org/CVERecord?id=CVE-2026-145784)
- [Fixing commit for CVE-2026-145783 on GitHub](https://github.com/pgadmin-org/pgadmin4/commit/981e8057771b133b11281a3b151a073e389eec9e)
- [Fixing commit for CVE-2026-145793 on GitHub](https://github.com/pgadmin-org/pgadmin4/commit/1fc0ca78df115eef22f76561aaf1095422216be0)
- [Fixing commit for CVE-2026-145794 on GitHub](https://github.com/pgadmin-org/pgadmin4/commit/99edbbf0381122f357f715c2af27d0495ec56682)
- [Fixing commit for CVE-2026-145784 on GitHub](https://github.com/pgadmin-org/pgadmin4/commit/a3bd631bdb7e65269bcffbdfdc8f8595bee45bd3)
- [CVE-2026-145792 record, MFA attempt limit, credited to 0xpack](https://www.cve.org/CVERecord?id=CVE-2026-145792)
- [CVE-2026-145785 record, second factor on the PSQL, ERD and Schema Diff Socket.IO handlers and many HTTP routes, reported by 0xpack, not tested here](https://www.cve.org/CVERecord?id=CVE-2026-145785)
- [Censys advisory for CVE-2025-12762](https://censys.com/advisory/cve-2025-12762/)

---

© 2026 Joseph, The Hunters Ledger. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), free to republish and adapt, including commercially, with attribution to The Hunters Ledger and a link to the original.
