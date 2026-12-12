---
title: "Detection Rules for Four pgAdmin 4 Vulnerabilities"
date: '2026-12-10'
layout: post
permalink: /hunting-detections/pgadmin4-four-cves-2026-detections/
hide: true
---

**Advisory:** Four pgAdmin 4 server-mode vulnerabilities, fixed in 9.20
**Date:** 2026-12-10
**Author:** The Hunters Ledger
**License:** CC BY 4.0
**Reference:** https://the-hunters-ledger.com/reports/pgadmin4-four-cves-2026/

---

## Detection Coverage Summary

| Rule Type | Detection | Hunting | MITRE Techniques Covered |
|---|---|---|---|
| Sigma | 2 | 2 | T1190, T1556.006 |

> **Detection vs Hunting:** *Detection rules* are high-fidelity and evasion-resilient, safe to alert on. *Hunting rules* are broader and also match legitimate use, for scoping and threat-hunting. Expect to review the hits.

The file carries 4 rules (2 Detection, 2 Hunting), all Sigma, and one configuration-database audit query. There is no YARA, no Suricata and no IOC feed, because these four findings are vulnerabilities in a product and not an actor's tooling, so there is no sample and no operator infrastructure to write a signature or an indicator list against. The rules go with the [report](/reports/pgadmin4-four-cves-2026/), which gives the root cause and the preconditions for each finding.

---

## What these rules do not claim

These rules come from my own lab. I rebuilt thin logging layers over the proof containers for pgAdmin main at commit `ccabf7e`, with a gunicorn access log that also records the Authorization header and the Location header, PostgreSQL statement logging on and the pgAdmin application log at INFO. The lab ran with no network, and I found no victim-side telemetry because there is no victim. No rule below was confirmed against a real deployment's log.

Six limits apply to these rules, and each says which.

- The replay used my own matcher, not Elastic. I wrote a small matcher that evaluates the Sigma condition tree against the captured access logs, with Lucene-style (Elasticsearch's query syntax) case-sensitive whole-value regexes. A hit shows that the rule logic fits the captured lines, and does not show how Elastic or any other backend will behave.
- Default logging is thin. The official container image writes the pgAdmin application log to `/dev/null`, and gunicorn's default access log records method, path, query, status, referer, user agent and a remote-user field, with no request header and no response header. Rules 1 and 4 need a log you may have to switch on, and each rule's log-source note says which.
- The Kerberos rule's EQL (Elastic's event query language) form misses a lower-case `negotiate`. EQL's `regex~` is case-insensitive, so the converted query filters out a lower-case `negotiate` scheme, which is a working bypass. The Lucene form catches it. A case-sensitive filter was rejected by the Lucene conversion, so I kept the portable form.
- The Query Tool rule covers 4 of the 10 routes. The other 6 carry the value in a request body, which an access log does not record.
- The MFA rule had 3 benign hits in 9. The log carries no session or account identity, so an enrolment by the account holder looks the same as the attack.
- Upstream coverage is not established. The validation gate's prior-art search compared the rules with 2,926 comparable upstream Sigma rules from SigmaHQ's rules, emerging-threats and threat-hunting folders (commit `8aa36df43`, 2026-09-12). It returned no rule above its similarity threshold for three of the rules and could not run for rule 1, because rule 1 names the product `pgadmin4` and the gate has no log source class for it. It compares only rules of the same log source class and built from the same literal values, so that result does not show that no upstream rule covers these. I read no upstream rule myself. Rule 1 uses a field outside the SigmaHQ webserver taxonomy and a product-qualified log source, so it is a site rule and not an upstream candidate as written.

All four rules passed `sigma check` with no errors and no condition errors, and each converted to Lucene and EQL, 8 of 8 conversions. I replayed the four rules on the access logs from the 9.19 and 9.20 runs as well as on main, and the hit counts on 9.19 equal those on main.

---

## Sigma Rules

### Detection Rules

#### pgAdmin 4 Login Request With Non-Negotiate Authorization Scheme

**Tier:** Detection
**Robustness:** 3
**Upstream Coverage:** NOT CHECKED
**ATT&CK Coverage:** T1190 (Exploit Public-Facing Application)
**ATT&CK Note:** The rule keys on the request that triggers the sign-in bypass, which is the root cause, so it fires whichever non-Negotiate scheme the sender chooses.
**Confidence:** HIGH
**False Positives:** A reverse proxy or gateway that performs HTTP Basic or Bearer authentication in front of pgAdmin 4 and forwards the Authorization header, and scripted health checks that send a fixed Authorization header to the login page. I captured neither, so both are reasoned and not observed. Alert on it only where no proxy or gateway in front of pgAdmin adds an Authorization header of its own, and treat it as a hunt where one does.
**Blind Spots:** Needs a log that records the scheme, which the default gunicorn log does not. Misses a bare `Negotiate` with no token and a `Negotiate` with a garbage token, by design, because neither signs in. On EQL it misses a lower-case `negotiate`. It also ignores a scheme that is exactly `-`, so a sender who chose `-` as the scheme would not be recorded by the rule, although the proxy configuration shown below answers that request 403. It keys on the request and not the outcome, so it also records attempts against a fixed build.
**Validation:** In the replay, 12 of 92 lines hit in each of the two backend logs (Kerberos only, and Kerberos plus internal), and 12 of 96 in each of the two proxy logs. The 12 on the backend logs are the 5 unauthenticated sign-ins, 6 failed attempts carrying a Basic header and 1 POST to `/login` answered 405. On the proxy logs the same 12 requests appear, and the proxy answered each with 403, so they did not sign in there. The one benign internal login gave 0 hits, as did every line with no scheme, the MFA, Query Tool, shared-server and ad hoc copy logs (108, 74, 44 and 43 lines) and both gunicorn logs behind the proxy (78 and 79 lines). The control held, because the Kerberos sign-in with a Basic header is a hit, answered 302 to `/browser/`. I later changed the filter so that it removes only the whole scheme `Negotiate`, and the hit counts above did not change. On eight synthetic scheme lines, a matcher that searches inside the value let the earlier filter drop `Negotiate2` and `xNegotiate`, and the current rule keeps both as hits on whole-value matching and on search matching. The plain `Negotiate` lines stay filtered. I then added the filter for the `-` value that nginx logs when there is no Authorization header. With the logged field mapped straight to `cs-authorization-scheme` and nothing dropped, the earlier rule hit 46 of the 192 lines in the two proxy logs (every login with no header, as well as the 12 real requests in each), and the current rule hits 24, which is 12 in each log and the same as the replay that drops the value. The scheme lines (`Basic`, `Bearer`, lower-case `negotiate`, `Negotiate2`, `xNegotiate` and an invented scheme) still hit and `Negotiate` still does not.
**Deployment:** A reverse-proxy or web-server access log in front of pgAdmin 4 that records the scheme as `cs-authorization-scheme`. The supporting configuration section below shows the logging I tested. That nginx configuration writes `auth_scheme="-"` when a request carries no Authorization header, so an ordinary login has the value `-`, and the rule ignores a scheme that is exactly `-` for that reason. If your parser maps the field straight across, nothing else is needed. If it drops the `-` before the rule sees it, the result is the same. A log format that writes an empty value or omits the field when the header is absent also works, because the rule needs at least one character.
**Basis:** My Kerberos proof captures, five unauthenticated sign-ins with Basic, lower-case `negotiate`, `Bearer` and an invented scheme.

```yaml
title: pgAdmin 4 Login Request With Non-Negotiate Authorization Scheme
id: e3e82076-1a4c-4f48-bd54-3dd2e4af9cd9
status: experimental
description: >-
  Detects a request to a pgAdmin 4 sign-in entry point (/authenticate/login, /login or /) that carries an
  Authorization header whose scheme is anything other than a case-exact Negotiate. On a server that lists
  kerberos in AUTHENTICATION_SOURCES, a pgAdmin 4 build before the fix signed the request in as a named Kerberos
  account without verifying any ticket. In the lab this was POST /authenticate/login with the scheme Basic,
  Bearer or an invented one, answered 302 to /browser/. The rule keys on the request, so it also records
  attempts against a fixed build.
references:
    - https://the-hunters-ledger.com/reports/pgadmin4-four-cves-2026/
author: The Hunters Ledger
date: 2026-11-27
tags:
    - attack.initial-access
    - attack.t1190
    - stp.4
logsource:
    category: webserver
    product: pgadmin4
    definition: >-
      Requires an access log from a web server or reverse proxy in front of pgAdmin 4 that records the request path
      and the scheme of the Authorization header (its first word, never the credential) as
      cs-authorization-scheme. cs-authorization-scheme is not a field of the SigmaHQ webserver taxonomy, so the
      logsource names the product. The default gunicorn access log records neither the header nor the scheme.
detection:
    selection_entry:
        - cs-uri-stem|startswith:
              - '/authenticate/login'
              - '/login'
        - cs-uri-stem: '/'
    selection_scheme:
        cs-authorization-scheme|re: '.+'
    filter_no_header:
        # nginx's default value when the request has no Authorization header (see the supporting configuration);
        # a field mapped straight from that log reads "-" on every ordinary login, so it is not a scheme
        cs-authorization-scheme: '-'
    filter_negotiate:
        # sourced: lab controls, a Negotiate header with a garbage or missing token does not sign in
        # Lucene regexes are case-sensitive and whole-value, so a lower-case negotiate scheme is not filtered there
        cs-authorization-scheme|re: 'Negotiate'
    lookalike_negotiate:
        # Keeps the filter to the whole scheme on every backend. Lucene and EQL match the whole value, so 'Negotiate'
        # above is already exact there. A backend that searches inside the value would also filter Negotiate2 or
        # xNegotiate. These two patterns match only those longer values, so they are hits on every backend.
        cs-authorization-scheme|re:
            - 'Negotiate.+'
            - '.+Negotiate'
    condition: selection_entry and selection_scheme and not filter_no_header and (not filter_negotiate or lookalike_negotiate)
falsepositives:
    - A reverse proxy or gateway that performs HTTP Basic or Bearer authentication in front of pgAdmin 4 and forwards the Authorization header
    - Scripted health checks that send a fixed Authorization header to the pgAdmin login page
level: high
```

#### pgAdmin 4 Object Browser OID Parameter With Non-Numeric Value

**Tier:** Detection
**Robustness:** 3
**Upstream Coverage:** UNCLEARED by the validation gate's same-class search, which is not a claim that no upstream rule covers it
**ATT&CK Coverage:** T1190 (Exploit Public-Facing Application)
**ATT&CK Note:** The rule keys on the unquoted object id reaching SQL, which is the root cause, and so it holds whatever the injected text says.
**Confidence:** MODERATE
**False Positives:** Authorized vulnerability scanning of the pgAdmin 4 host, and a custom client or script that calls these routes with a non-numeric value. pgAdmin's own pages send digits only, and 3 numeric requests to the same routes in my log gave 0 hits.
**Blind Spots:** Covers 4 of the 10 routes I ran, the ones that take the id in the query string or as the last path segment. It misses the other 6, which take the value in a request body, and the PostgreSQL log is the place that shows them.
**Validation:** In the replay, 6 of 74 lines hit in the Query Tool log, which are 3 table, 1 foreign table, 1 publication and 1 column request. The 3 numeric requests to the same routes gave 0 hits, and so did the MFA, Kerberos, shared-server and ad hoc copy logs. The rule was written from the Query Tool proof run on main, and the replay on the 9.19 access log gave the same 6 hits.
**Deployment:** A web server or reverse-proxy access log in front of pgAdmin 4 server mode whose parser gives the path and the query string as separate fields. The default gunicorn log writes one request line, so the parser has to split it.
**Basis:** My Query Tool proof captures, where the table, foreign table and publication column-list routes read `tid` or `attrelid` from the query string and the column properties route reads the id from the last path segment.

```yaml
title: pgAdmin 4 Object Browser OID Parameter With Non-Numeric Value
id: 4382e194-f7c7-4565-a6b3-2c235b5aac08
status: experimental
description: >-
  Detects a request to a pgAdmin 4 object browser route whose object id parameter carries something other than
  digits. The table, foreign table and publication column-list routes take the id in the query string, and the
  column properties route takes it as the last path segment. pgAdmin's own pages send digits only. Before the fix
  these values reached the SQL text of the query without being checked, and the routes carry no Query Tool
  permission check, so a hit marks an attempt to run SQL through the object browser. The rule covers four of the
  ten routes I ran. The other six take the value in a request body, which an access log does not record.
references:
    - https://the-hunters-ledger.com/reports/pgadmin4-four-cves-2026/
author: The Hunters Ledger
date: 2026-11-27
tags:
    - attack.initial-access
    - attack.t1190
    - stp.4
logsource:
    category: webserver
    definition: >-
      Requires a web server or reverse proxy access log in front of pgAdmin 4 server mode whose parser gives the path
      and the query string as separate fields. The default gunicorn access log writes one request line, which the
      parser has to split.
detection:
    selection_query:
        cs-uri-stem|re: '/browser/(table/get_columns|foreign_table/get_columns|publication/get_all_columns)/.*'
        cs-uri-query|re: '(.*&)?(tid|attrelid)=[^&]*[^0-9&].*'
    selection_path:
        cs-uri-stem|re: '/browser/column/obj/([0-9]+/){5}[0-9]*[^0-9/][^/]*'
    condition: selection_query or selection_path
falsepositives:
    - Authorized vulnerability scanning of the pgAdmin 4 host
    - A custom client or script that calls these routes with a non-numeric value
level: high
```

### Hunting Rules

#### pgAdmin 4 MFA Registration Endpoint POST

**Tier:** Hunting
**Robustness:** 2
**Upstream Coverage:** UNCLEARED by the validation gate's same-class search, which is not a claim that no upstream rule covers it
**ATT&CK Coverage:** T1556.006 (Modify Authentication Process: Multi-Factor Authentication)
**ATT&CK Note:** The request adds, replaces or removes a second-factor method. The rule does not separate an attack from the account holder's own change.
**Confidence:** MODERATE
**False Positives:** A user enrolling, replacing or removing their own second factor, and an administrator helping a user set up an authenticator. In my capture 3 of the 9 hits were not attacks, 2 enrolments by the account holder and 1 anonymous request that returned 200 and changed no state.
**Blind Spots:** The access log carries no session or account identity, so every hit needs a comparison with what the account holder did. A deployment that logs the client address could group by it, and the lab ran every client from one address, so I could not test that.
**Validation:** In the replay, 9 of 108 lines hit in the MFA log, 6 from the attacking session, 2 legitimate enrolments and 1 anonymous request. The Query Tool, Kerberos, shared-server and ad hoc copy logs gave 0 hits. A grouping hunt, `POST /mfa/register` 200 followed by `GET /browser/` 200 with no `POST /mfa/validate` in between, is NOT CHECKED.
**Deployment:** An access log in front of pgAdmin 4 server mode with method, URI and status, which the default gunicorn access log has if an access log file is configured at all.
**Basis:** My MFA proof capture, where the delete and the authenticator add both arrive as `POST /mfa/register` answered 200 from a session whose earlier `GET /browser/` was a 302 to the validation page.

```yaml
title: pgAdmin 4 MFA Registration Endpoint POST
id: cf54f115-349f-4c70-87c2-e5c6a4e8b417
status: experimental
description: >-
  Detects a successful POST to the pgAdmin 4 MFA registration endpoint, the request that adds, replaces or removes
  a second-factor method. A session that had passed only the password step could send it before the fix and
  remove the account's only method, after which the MFA gate let the session through. The access log does not
  record which session sent the request or whether it had passed the second factor, so every hit needs a
  comparison with what the account holder did.
references:
    - https://the-hunters-ledger.com/reports/pgadmin4-four-cves-2026/
author: The Hunters Ledger
date: 2026-11-27
tags:
    - attack.persistence
    - attack.credential-access
    - attack.defense-impairment
    - attack.t1556.006
    - stp.3
logsource:
    category: webserver
    definition: >-
      Requires an access log in front of pgAdmin 4 server mode with the request method, URI and status. The
      default gunicorn access log has all three if an access log file is configured at all.
detection:
    selection:
        cs-method: 'POST'
        cs-uri-stem: '/mfa/register'
        sc-status: 200
    condition: selection
falsepositives:
    - A user enrolling, replacing or removing their own second factor
    - An administrator helping a user set up an authenticator
level: medium
```

#### pgAdmin 4 Login POST With Remote User Recorded In Access Log

**Tier:** Hunting
**Robustness:** 1
**Upstream Coverage:** UNCLEARED by the validation gate's same-class search, which is not a claim that no upstream rule covers it
**ATT&CK Coverage:** T1190 (Exploit Public-Facing Application)
**ATT&CK Note:** This is the Basic-scheme variant of the Kerberos sign-in bypass, seen through the one field the default gunicorn log carries.
**Confidence:** MODERATE
**False Positives:** A reverse proxy that performs HTTP Basic authentication and logs the authenticated user for every request, and monitoring that signs in to pgAdmin 4 through a proxy that adds a Basic header. I captured neither, so both are reasoned and not observed.
**Blind Spots:** It catches only the Basic scheme. Gunicorn fills the remote-user field from the user name of a Basic header, and the other schemes leave it empty, so 3 of the 5 unauthenticated sign-ins in my capture did not show.
**Validation:** In the replay, 7 of 92 lines hit in each of the two Kerberos backend logs. The 7 are 2 unauthenticated sign-ins, the two sent with a Basic header, and 5 failed Basic attempts. The benign internal login and the proxy logs gave 0 hits.
**Deployment:** The default gunicorn access log, in its Common Log Format style with the remote-user field kept.
**Basis:** My Kerberos proof captures, in which the Basic requests carry a remote user and the other schemes do not.

```yaml
title: pgAdmin 4 Login POST With Remote User Recorded In Access Log
id: f79dc92b-94e0-45df-ad1f-72de89317bbc
status: experimental
description: >-
  Detects a POST to the pgAdmin 4 login endpoint answered with a redirect where the access log records a remote
  user. An ordinary pgAdmin sign-in sends the credentials in the form body and no Authorization header, so the
  remote user field stays empty. Gunicorn fills that field from the user name of an HTTP Basic header, which is
  how the Basic variant of the Kerberos sign-in bypass shows in the default gunicorn access log. Other schemes
  leave the field empty, so this is a narrower hunt than the scheme rule.
references:
    - https://the-hunters-ledger.com/reports/pgadmin4-four-cves-2026/
author: The Hunters Ledger
date: 2026-11-27
tags:
    - attack.initial-access
    - attack.t1190
    - stp.2
logsource:
    category: webserver
    definition: >-
      Requires the remote user field of a Common Log Format style access log to be kept. Gunicorn writes it in its
      default format. Behind a proxy that authenticates users itself, every request carries a remote user.
detection:
    selection:
        cs-method: 'POST'
        cs-uri-stem: '/authenticate/login'
        sc-status: 302
        cs-username|re: '.+'
    condition: selection
falsepositives:
    - A reverse proxy that performs HTTP Basic authentication and logs the authenticated user for every request
    - Monitoring that signs in to pgAdmin 4 through a proxy that adds a Basic header
level: medium
```

---

## Hunting Queries

### Shared Servers Carrying An SSL Key Passphrase Or An OAuth Client Secret

**Type:** Hunting query, an audit of the configuration database and not an alertable rule
**Confidence:** HIGH that the query lists what it says it lists, in my lab. It tells you which shared servers carry the two values, and it does not show whether anyone read them.
**False Positives:** None in the lab. A shared server that carries either value is a hit by design, and some of those will be intended.
**Blind Spots:** Tested only against pgAdmin's SQLite configuration database, and a deployment with a PostgreSQL configuration database is untested. It names only the two keys, so it does not list the owner's file-path or tunnel fields that the same finding exposes. No access log I captured records a read of either value, so the query shows exposure and not use.
**Validation:** I ran it read-only against the lab configuration database after the shared-server proof. It listed three owner rows. The two shared owner rows with either value set were hits, and the private owner row with a passphrase set, which was not shared, was not. The three per-sharee copies each held both values. It printed key names and flags and never a value.
**Deployment:** Run it read-only on the pgAdmin host, or on a copy of the configuration database. Rotate any secret that sits on a shared server, because the finding means any account that existed before the fix could read it.
**Basis:** My shared-server proof, where the two values sat in the owner's connection parameters and were copied into each sharee's own row.

```python
# Prints key NAMES and flags only, never a value. Tested against pgAdmin's SQLite configuration database.
import sqlite3, json
con = sqlite3.connect('file:/var/lib/pgadmin/pgadmin4.db?mode=ro', uri=True)
KEYS = ('sslpassword', 'oauth_client_secret')
print('AUDIT table=server (owner rows)')
for (sid, name, shared, cps) in con.execute("SELECT id, name, shared, connection_params FROM server ORDER BY id"):
    cp = json.loads(cps) if cps else {}
    print(f'  server id={sid} name={name} shared={int(bool(shared))} ' + ' '.join(f'{k}_set={int(bool(cp.get(k)))}' for k in KEYS))
print('AUDIT table=sharedserver (per-sharee copies)')
for (rid, osid, uid, cps) in con.execute("SELECT id, osid, user_id, connection_params FROM sharedserver ORDER BY id"):
    cp = json.loads(cps) if cps else {}
    print(f'  sharedserver id={rid} osid={osid} user_id={uid} ' + ' '.join(f'{k}_set={int(bool(cp.get(k)))}' for k in KEYS))
print('AUDIT hits (shared owner rows with either key set):', [r[0] for r in con.execute("SELECT id, connection_params FROM server WHERE shared = 1") if any((json.loads(r[1]) if r[1] else {}).get(k) for k in KEYS)])
```

---

## Supporting Configuration

This is the proxy configuration I tested for the Kerberos finding, shown as tested and not as a recommendation for your stack. The `map` writes `-` as the scheme when a request has no Authorization header, and the first Sigma rule treats that value as no scheme, so your log parser can map the field as it is. It does two things. It logs the Authorization scheme (the first word only, never the credential) so that the first Sigma rule has a field to read, and it refuses any request whose Authorization header is not `Negotiate` followed by a token.

```nginx
map $http_authorization $auth_scheme { default "-"; "~^(?<s>[^ ]+)" $s; }
log_format hl '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" auth_scheme="$auth_scheme" loc="$sent_http_location"';

map $http_authorization $hl_bad_auth { default 1; "" 0; "~^Negotiate [^ ]+$" 0; }
# inside the server block that fronts pgAdmin
if ($hl_bad_auth) { return 403; }
```

On a Kerberos-only build all five unauthenticated sign-in requests were answered 403 and none logged in. On a build with Kerberos and internal sign-in all five were answered 403 and the ordinary internal login still worked. A `Negotiate` header with a garbage token passes the proxy and does not sign in. The same filter rejects any request that carries another Authorization header, including proxy-level Basic authentication, and it helps only where the proxy sits in the request path. Behind it, gunicorn's own log showed none of the blocked requests, so the proxy log is the only place the attempts appear.

---

## Coverage Gaps

- I found no HTTP-level feature that separates the shared-server finding from normal use. The two reads are the same requests pgAdmin's pages send when a user opens a shared server, and the secrets travel in response bodies that no log I captured records. The configuration-database query above is the tested defender action.
- I wrote no rule on the pgAdmin application log or the PostgreSQL log for the Query Tool finding. Sigma has no log source taxonomy for either, and the failed-query line also occurs for ordinary SQL errors, whose benign rate I did not capture. The PostgreSQL log with statement logging on does show the rendered SQL, including stacked statements (several SQL statements sent as one query), and its `app=` prefix needs `%a` in `log_line_prefix`. I did not measure the volume cost.
- I did not build a rule for failed second-factor codes. A separate fix limiting failed MFA attempts shipped in 9.20 as CVE-2026-145792, and I tested it in the released-build retest: 50 wrong codes now lock the attempt, with statuses 302 and 401.
- I wrote no volume or sequence rules, such as for login bursts or a `GET /browser/` 302 followed by `POST /mfa/register`. The conversion targets I used do not take Sigma correlations, and my lab ran every client from one address, so I could not test grouping.
- pgAdmin logs `Internal user <account> logged in.` once per unauthenticated sign-in, with the Kerberos account named. A real Kerberos login logs the same line as far as the code goes, and I had no key distribution center, the server that issues Kerberos tickets, to capture one. Treat the line as evidence that a login happened and not that it was an unauthenticated sign-in.
- I tested nginx only. Apache deployments, and any deployment where the proxy strips the Authorization header before pgAdmin sees it, are untested, and a stripped header means the no-header 401 case applies.
- The rules were written from captures on pgAdmin main at the pinned commit, and I replayed them on the access logs from the 9.19 and 9.20 runs too, with 9.19 counts equal to main. On the fixed 9.20 build the two request-shape rules still fire on the same attempts and the two status-keyed rules drop, as the report says.

### What would let me write more

- An access log from a real pgAdmin Kerberos deployment, which would show what a legitimate ticket login looks like next to an unauthenticated one.
- A lab key distribution center, which would let me capture the INFO line from a genuine login.
- A log that records the client address, which would let me test the MFA grouping hunt.

---

## License
Detection rules are licensed under **Creative Commons Attribution 4.0 International (CC BY 4.0)**.  
Free to use, including commercially, with attribution to The Hunters Ledger.
