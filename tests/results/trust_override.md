| Scenario | Tool | Internal site (corp CA) | Inspected site (Zscaler) |
|---|---|---|---|
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | curl | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | git | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | pip | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | python requests | ok | FAIL |
| 1. Developer's own bundle (public + internal CA), Zscaler missing  [the problem] | python urllib | ok | FAIL |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | curl | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | git | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | pip | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | python requests | ok | ok |
| 2. After sync --mode Fix appended the Zscaler certs to that same bundle  [the fix] | python urllib | ok | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | curl | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | git | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | pip | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | python requests | FAIL | ok |
| 3. ORIGINAL env policy: every variable forced to a Zscaler-only combined bundle | python urllib | FAIL | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | curl | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | git | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | pip | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | python requests | ok | ok |
| 4. v2 env policy: combined bundle also contains the developer's CAs | python urllib | ok | ok |
| 5. ~/.curlrc has cacert=<own bundle>; ORIGINAL env policy sets CURL_CA_BUNDLE=<Zscaler-only> | curl | ok | FAIL |
