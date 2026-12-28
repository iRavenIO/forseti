# Forseti

The policy service of Odin. It keeps the rules for agents: one document for the whole installation and one for each group.
A signed-in person gets the documents that hold for that person, signed.
The place where the work happens checks the signature and decides by itself.
Forseti takes no part in a single decision and never sees content.
**It is being built.** It keeps the documents of the installation and of its groups, says before a save what it changes, publishes what is current, changes its signing key, and gives each person the signed answer.

## What you need

- Go 1.27.
- `staticcheck`, for `make check`.
- To run the program: rqlite, Valkey, NATS with JetStream, a key service with the transit engine (OpenBao or Vault), and the program `odin` for settings. The development stack in [`dev/` of `odin`](https://github.com/iRavenIO/odin/tree/main/dev) has the stores.

## Build and run

```sh
make build
./bin/forseti version
```

To run it against the development stack, clone [`odin`](https://github.com/iRavenIO/odin) beside this repository and start the stack with `../odin/dev/up.sh` (it uses Docker Compose). Then:

```sh
set -a; . ../odin/dev/stack.env; set +a
export ODIN_KEYSERVICE_TOKEN_FILE=../odin/dev/forseti-documents.token
bin/forseti migrate
bin/forseti documents
```

| First argument | What it does |
|---|---|
| `documents` | Checks each policy document whole, saves it and keeps every version. Shows what a person gets. The routes are in [`openapi.yaml`](openapi.yaml) |
| `effective` | Makes the signing key at its first start, publishes its public part, and begins a new epoch when the owner asks. Gives the signed answer. It has its own token of the key service, `forseti-effective.token` in the development stack |
| `migrate` | Makes the tables and the streams of the queue. A second run changes nothing |
| `version` | Prints the release |

A service answers on `ODIN_HTTP_ADDR` (`:8080`), and on `ODIN_INTERNAL_ADDR` (`:8081`) with `/healthz`, `/readyz` and `/metrics`. It is ready when Odin's settings service has published the settings of Forseti.

Only `effective` can open the signing key, `odin-forseti-signing` in the key service. Give the credentials of `documents` no right to it. At its first start `effective` is ready only when the key service has sealed the new key. When the key service later refuses to open it, `effective` still answers these two routes, which need no credential:

| Route | Answers |
|---|---|
| `GET /forseti/.well-known/jwks.json` | The public keys that are in use, as a JWK set |
| `GET /forseti/.well-known/epochs` | Every statement about a signing key, in order |

Until `effective` has made the first key there is no key and no published record. Both routes then answer `503 policy_not_ready`. That means "not ready yet", never "no policy".

### The signed answer

`GET /forseti/v1/effective/run` at `effective` gives the caller the documents that hold for the caller, merged and signed. It takes no name of another person.

| Caller | Taken |
|---|---|
| A person signed in to one of Odin's own applications | Yes |
| A person signed in to another application | With the scope `forseti.effective` |
| A key | With the scope `forseti.effective`, for the user that it names |

- The layers are the installation's document, then those of the person's groups by the id of the group. The document of a removed group is a layer as long as the credential names the group.
- **An answer without layers is the only thing that says that Forseti has nothing for this person.** Every error means that nothing may be concluded: keep the answer you hold, or close.
- `409 policy_conflict`: two documents cannot hold together. Nothing is signed. The answer names the key and both documents, and the alert `forseti.policy.conflict` is raised.
- `503 policy_behind`: the database holds less than what was published, or the published record cannot be read.
- An answer lives for `forseti.effective.hours`. With its `ETag` in `If-None-Match` the route answers `304` in the first half of that time, as long as nothing changed, the setting too.
- One user may ask 60 times a minute, all credentials together.
- `merged` is for display. `limits` in it is a list, because one key can have two. The conditions in `blocks` may narrow it further.

### Before and after a save

Send a document to `documents` before you save it. `forseti.documents.read` is enough:

```sh
curl -X POST "$ODIN_BASE_URL/forseti/v1/documents/run/installation/check" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/yaml" --data-binary @policy.yaml
```

It saves nothing, and answers:

| Member | What it says |
|---|---|
| `faults`, `warnings` | What is wrong with the document. With a fault there are no conflicts and no changes |
| `conflicts` | Each key on which the document cannot hold together with a live one, and that one's scope, id and version |
| `changes` | Each key that differs from the live version: `stricter`, `looser`, `new`, `gone`, or `changed` when neither is known to be stricter |

- **`gone` in `force` or `allow` loosens:** nothing holds the key any more. A key can stand in two parts, so each change names its `part`.
- A limit is `stricter` when it allows less than before. Patterns are compared as texts, not by what they match.
- **The check works in pairs.** Three limits that overlap in pairs and have nothing in common together are not found. They show when a person in all three groups asks for the answer.
- The documents of removed groups do not count.

A save runs the same check. When a document conflicts, it answers `409 policy_conflict` and saves nothing. With `?accept=conflicts` a conflict between the documents of two groups is saved. A person in both groups then gets no answer until one of the documents changes. A conflict with the installation's document is never saved.

**A version only rises, and no route removes one.** So a mistyped number would use up all those below it for good. A save whose version is more than 1,000,000 above the highest one is refused with `409 version_jump`; `?accept=version_jump` confirms it. The first version can be any number, so versions made from a date work. Both words go together: `?accept=conflicts,version_jump`.

`GET /forseti/v1/view/run?user=usr_...` shows what that person gets, and `?groups=grp_a,grp_b` what a person in these groups would get. It needs `forseti.effective.view`, which an admin has. `from` names the layers behind each key. When two of them make a value together, both are named. The view is not signed, and a place must not take it for an answer.

To go back to an older version, save its content again under a higher `version`:

```sh
D="$ODIN_BASE_URL/forseti/v1/documents/run/installation"
curl -H "Authorization: Bearer $TOKEN" "$D/versions/7" -o policy.yaml   # then set a version above the live one in the file
curl -H "Authorization: Bearer $TOKEN" -X POST "$D/check" -H "Content-Type: application/yaml" --data-binary @policy.yaml
curl -H "Authorization: Bearer $TOKEN" -X PUT "$D" -H 'If-Match: "9"' -H "Content-Type: application/yaml" --data-binary @policy.yaml
```

`If-Match` names the live version, 9 here.

### Alerts

| Alert | Raised | Cleared |
|---|---|---|
| `forseti.policy.conflict` | When a conflict was saved with `?accept=conflicts`, when the answer or the view of a person ends in `policy_conflict`, and when two live documents conflict for another reason | When a document has changed, or a group was removed, and no two live documents conflict |
| `forseti.store.behind` | When the database holds less than what was published | When it no longer does |
| `forseti.groups.changed_by_key` | When a key changed the groups of a user. Whoever can do that changes what holds for the user, and touches no document. It names the user and the key | 24 hours after the last such change |

`documents` looks every 60 seconds, so a clear can take a little more than a minute. A conflict of three documents that is still there after another document changed is raised again when a person runs into it. A change by a key that Forseti reads more than a day late raises nothing.

### The published record

`forseti:live:run` in the cache says what is current. It has no lifetime.

```json
{ "v": 1, "epoch": 3, "seq": 41, "kid": "<the live key>",
  "installation": { "layers": [ { "id": "acme", "version": 7, "sha384": "<96 hex digits>", "bytes": "<base64>" } ] } }
```

- A reader that finds no record, or one that it cannot read, must close. An absent record never means "no policy". Only `"installation": null` says that there never was a document of the installation.
- Every save of a document raises `seq`, a group's too. The group's document itself is not in the record.
- A save first compares the record with the database. When the cache is away then, nothing is stored and the answer is `503`.
- A save writes the record before it answers. When that fails the answer is `503`, although the version is stored. Send the same `PUT` again: it answers `200` and writes the record. The same holds when the event below cannot be sent.
- Both services write the record again every 60 seconds, so a cache that was emptied has it back.
- When the record is above the database, or the database has no epoch although there is a record, the database came back from a backup. Forseti then raises the alert `forseti.store.behind`, and each `PUT` answers `503 policy_behind`. See [After a restore](#after-a-restore).
- Go code reads the record with `OpenRecord`, see below.

After the record is written, `odin.forseti.document.changed` tells of the save: `{"kind","scope","id","version","sha384","by"}`. When the writer had to confirm something, `accepted` names it: `conflicts`, `version_jump`. It never holds a document. It can come twice.

### A new signing key

An epoch is the life of one signing key. Only the owner can begin a new one, as a signed-in person, at `effective`:

```sh
curl -X POST "$ODIN_BASE_URL/forseti/v1/acts/epoch" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -H "Idempotency-Key: key-2026-12" -d '{"reason":"changed"}'
```

| Reason | When | The old key |
|---|---|---|
| `changed` | A planned change | Signs the change too, and stays published for 720 hours |
| `stolen` | Somebody else may know the key | Ends at once |
| `lost` | The key does not open any more. `changed` then answers `409 old_key_closed` | Ends at once |
| `restored` | The database came back from a backup, see below | Ends at once |

The answer is `{"epoch","reason","kid"}`. After an error, send the same request with the same `Idempotency-Key`: it finishes what is missing and makes no second epoch. The same key with another body, or from another person, is `409 idempotency_conflict`.

`odin.forseti.epoch.changed` tells of it: `{"epoch","reason","by"}`. It can come twice, and a request that is sent again tells of its epoch again, also when there is a later one.

### After a restore

**After every restore of the database, begin an epoch with the reason `restored`.**

- What is lost: every document and version that was saved after the backup, and every epoch that began after it. A device may still hold them.
- When only the database was put back, Forseti sees it by the published record: the alert `forseti.store.behind`, and `503 policy_behind` for each save and for the other three reasons.
- When the cache was put back with the database, or emptied, and the services were started again, **nothing on the server shows it**. Devices that saw a later epoch refuse the answers, and name that epoch.

What to do:

1. Bring the tables up to date with `forseti migrate`. Leave the services running: each copy remembers the highest epoch that it has read, and that can be the only trace of it.
2. Send the one call that repairs it, with an `Idempotency-Key` that was never used. A key from before the backup belongs to its old epoch, and begins nothing.

   ```sh
   curl -X POST "$ODIN_BASE_URL/forseti/v1/acts/epoch" -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" -H "Idempotency-Key: restore-2026-12-28" \
     -d '{"reason":"restored","versions_above":40,"epoch_above":3}'
   ```

   | Number | What to give |
   |---|---|
   | `versions_above` | The highest version that any document had before the restore, or more. When you do not know it, give a number that is surely higher. It cannot be lowered later |
   | `epoch_above` | The highest epoch that a device names in its refusal, or 0 when none does |

   When it answers `503 policy_not_ready`, the database lost its signing key too. Only a start of `effective` makes a new one: start it again, and send the call again.
3. When a service still answers `policy_behind` after this, or the alert stays longer than two minutes, a copy remembers a higher epoch. Send the call again with a new `Idempotency-Key` and a higher `epoch_above`.
4. Save the lost documents again. Until then the state of the backup holds.

The act also puts two alerts right, because the backup says about them what was true before. `forseti.policy.conflict` is cleared, and raised again when documents still conflict. `forseti.groups.changed_by_key` ends a day after the act at the latest, unless a key changes groups again.

From then on every document needs a version above `versions_above`, also a new one and one that the restored database does not know. So a version that a device may have seen never comes back with other content. With `versions_above` 0 only the versions that the restored database still knows are safe from that.

Boot settings: `ODIN_NAME`, `ODIN_BASE_URL`, `ODIN_TENANT_ID`, `ODIN_FORSETI_DB_URL`, `ODIN_CACHE_URL`, `ODIN_QUEUE_URL`, `ODIN_KEYSERVICE_URL`, and either `ODIN_KEYSERVICE_ROLE` or, for development, `ODIN_KEYSERVICE_TOKEN_FILE`. Optional: `ODIN_HTTP_ADDR`, `ODIN_INTERNAL_ADDR`, `ODIN_TRUSTED_PROXIES` (1) and `ODIN_LOG_LEVEL=debug`.

Settings, changed in Odin:

| Setting | Least | Most | Default |
|---|---|---|---|
| `forseti.effective.hours` | 1 | 720 | 72 |
| `forseti.documents.max_kib` | 1 | 256 | 64 |

## For a place that checks an answer

The Go package [`envelope`](envelope) opens the signed answer. `envelope` itself needs the standard library and [`pkg/signed`](https://github.com/iRavenIO/odin/tree/main/pkg/signed) of `odin` only. An error never means that there is no policy.

| Function | What it gives |
|---|---|
| `Open` | The checked layers of a new answer, on a cluster or on a device |
| `Held` | On a device: the layers it took last, and since when they are expired |
| `OpenRecord` | The documents of the installation, for work that no person starts |

The answer is signed. The published record that `OpenRecord` reads is not: whoever can write the cache can change it, for example say that there is no document, or misspell `when` so that a layer with a condition is read as one without. So let only Odin's services write the cache.

The place gives a function that reads the id and the version inside a layer's bytes. It must be the reader that the merge uses, never a search for `id:`: the two could read one document differently, and a layer could then take away a document of the place. When the id or the version differs from what the layer says, the whole answer is refused, and a device keeps the one it held.

A library in another language has to do every check of `Open`, `Held` and `OpenRecord`, this one too.

Give the layers to the merge first and as not sent. The first paragraph of the package's documentation says why. [`envelope/testdata/stories.json`](envelope/testdata/stories.json) has the cases for a library in another language: at each step the answer, what the place knows, and the layers or the refusal. `go test ./envelope -run TestOpen_Stories -update` writes them anew, with new keys.

### Conditions

A layer can have a condition. Such a layer is a block: it takes part only when its condition is not false, and it can only narrow.

- `Applying` gives the layers that take part, with the reason for each block. Call it each time a key is used, with the facts of that moment.
- Unknown means that the block applies. A fact is unknown when it is missing, or when this place may not give it. An error in the condition does the same.
- On a person's own device only the fact `place` is known. So no time and no repository leaves a block out there.
- What the run, the project, the prompt or the model says is not a fact.
- Two texts that differ only in the case of letters are unknown to each other. The parts of a repository's address have one form, which the comment of `FromGateway` names. A part in any other form is unknown, and a condition that has one is an error.
- When a set names two values that have no order, a run may end with either.

`Settings` of the package [`envelope/fold`](envelope/fold) merges the layers, folds them with the settings of a run, and checks the result. A merged answer in which a limited key has no value, or one outside a limit, is refused with `policy_conflict`. So a place first writes its own built-in values, the machine size and the minutes for example, into the level `default`. This package also needs `go/policy` of [`aviary`](https://github.com/iRavenIO/aviary). [`envelope/testdata/when/cases.json`](envelope/testdata/when/cases.json) has conditions and facts with the answer to each.

## Test

```sh
make check
make test
make itest
```

`make test` needs nothing else. `make itest` needs the development stack, with no tables of Forseti, Heimdall or Odin in it: the tests make them and remove them. One test makes its groups in the program `heimdall` and needs a clone of [`heimdall`](https://github.com/iRavenIO/heimdall) beside `odin`.

## Part of Odin

Odin is a back end for AI agents that you run yourself. See [odin.iraven.io](https://odin.iraven.io). Groups and people come from [Heimdall](https://github.com/iRavenIO/heimdall). The charts are in [`asgard`](https://github.com/iRavenIO/asgard).

The parts of Odin have names from the old stories of the North. Forseti is the god who settles disputes.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
