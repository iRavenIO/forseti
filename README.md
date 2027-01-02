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
- `layers` has the base of the installation and its blocks, then those of each group. A block has its condition in `when`.
- `merged` is for display. `limits` in it is a list, because one key can have two. The conditions in `blocks` may narrow it further.

### To hear of a change in seconds

Send the same request with `If-None-Match` and `Prefer: wait=25`. When nothing changed, the service holds the request until something does. There is no channel on which anybody could send something.

| The wait ends with | When | The client |
|---|---|---|
| `200` and a new answer | A document or the signing key changed | takes it and asks again |
| `412 credential_stale` | The groups of this user changed, so the credential is old | renews the credential and asks again |
| `304` | The time is over, or the service stops | asks again |

- A held request answers with `Preference-Applied: wait`. Without that header it was not held.
- The time is the smaller of what the client asks and `forseti.effective.wait_seconds`. Keep it below the time after which your proxy cuts a quiet request, which is often 30 seconds. Nothing is sent while a request is held.
- One copy holds at most `forseti.effective.waiters` requests, and 4 of one user. Above that it answers at once.
- A held request counts once for the 60 in a minute.
- After a change the answers go out over some time: a second for each 1,000 that wait, 5 seconds at most.
- A change of groups that comes while the client has no request open ends no wait. The next credential has the new groups.

[`envelope.Follow`](envelope/follow.go) does this for a client in Go. A client in another language has to keep these rules:

1. After a cut, after an error, and after a `304` that came sooner than the wait it asked for, wait a random time of 0 to 10 seconds first. So a restart does not bring every client back in one moment.
2. When three answers in a row come in under a second and without `Preference-Applied`, something on the way lets no request wait. Then ask every 60 seconds, without `Prefer`.
3. When nothing is reached, keep the answer that you hold.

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
| `conflicts` | Each key on which the document cannot hold together with a live one, and that one's scope, id and version. `block` names the block of your document that is the cause |
| `sets`, `sets_hit` | The sets of groups that people have and that would get no answer: the groups, the key, the two documents, and `count_day`, the fetches on the last day the set was seen. `sets` is empty for a caller without `forseti.effective.view`, who gets only the number `sets_hit` |
| `sets_left_out` | How many sets were not looked at. Only the 2,000 that were seen last are |
| `changes` | Each key that differs from the live version: `stricter`, `looser`, `new`, `gone`, or `changed` when neither is known to be stricter. A block is listed by its id, with the `part` `block` |

- **`gone` in `force` or `allow` loosens:** nothing holds the key any more. A key can stand in two parts, so each change names its `part`.
- A limit is `stricter` when it allows less than before. Patterns are compared as texts, not by what they match.
- **The check works in pairs, and in each set of groups that Forseti has seen.** So three limits that overlap in pairs and have nothing in common together are found when somebody is in all three groups.
- **How Forseti knows the sets.** It keeps no list of members. It learns a set when somebody with it fetches an answer, keeps it without the person, and forgets it 90 days after the last fetch. Each copy writes a set at most once an hour, so `count_day` can be too low.
- The documents of removed groups do not count.
- **A document can conflict with itself.** A profile that it forces can set a value that its own limit refuses, for example the profile `strict` beside a limit that allows only `blocked` as `run.network.mode`. No run could start with it. Nothing confirms such a save.

A save runs the same check. When a document conflicts, it answers `409 policy_conflict` and saves nothing.

- **`?accept=conflicts`** saves a conflict between the documents of two groups that nobody is known to have together. It does not help when a block is the cause. Whoever joins both groups later gets no answer until one of the documents changes.
- **`?override=sets`** saves what would stop people: a conflict in a set of groups that somebody has, or with the installation's document. It needs `forseti.documents.override`, which only the owner has. It is for a rule that cannot wait. Those people get no answer and can start nothing until a document changes. The answer, the version, the event `odin.forseti.document.changed` and the alert say so.
- **A conflict that no save made** begins when a person joins a second group in the identity service. Forseti finds it at the next fetch of that person. The alert names both documents and who saved each last: one of those two has to change a document. Forseti cannot keep the person at work meanwhile, because nobody can say which of the two values is the stricter one.

### Rules for some repositories or some hours

A document can hold blocks. A block is a policy with a condition, and it narrows the rules where the condition holds:

```yaml
schema: 1
kind: Policy
id: eng
version: 8
allow:
  run.vm.cpus: { max: 8 }
---
kind: When
zone: Europe/Berlin
all:
  - { fact: repo.labels, has: production }
---
schema: 1
kind: Policy
id: eng-production
version: 8
allow:
  run.vm.cpus: { max: 2 }
```

The first document is the base. After it come pairs, a condition and its policy, cut by lines that hold only `---`. There are at most 20 blocks, and 1 to 8 tests in a condition. Each block has the version of the base and an id of its own, which no other document has.

**A block can only narrow.** So it may hold only what can never loosen:

| The key | A block may |
|---|---|
| A list where more entries are stricter | add entries in `force`. In `run.security.exclude` and `run.changes.protected` none begins with `!` |
| A key with a strictest value, like `run.network.mode` | force that value, or allow a set. The set lists the strictest value first and leaves out none that is stricter than one it has: `[blocked, allowlist]`, not `[blocked, open]` |
| A number where lower is stricter | `allow` with `max` |
| A number where higher is stricter | `allow` with `min`, when no live document has a `max` alone |
| Every other key, `run.profile`, and `defaults` | nothing |

- **A block drops no preset.** Its limit has to hold what each live document presets for the key, and a limit of a number also the built-in value. This holds for a later save too: a document cannot preset what a live block of another group leaves out.
- **The last word is a trial.** Forseti merges each block with the live documents and with the sets of groups it has seen, and refuses the save when a key comes out looser.
- **A block counts as if it always applied** when conflicts are looked for. Not every conflict can be found: a block that fits each other document alone can still clash with two of them together, in a set that nobody had yet. Such a block stops those people at the place where they work. It never loosens.
- **Some conditions come with a warning,** which is kept with the version. A test that holds when something is absent, like `has_not`, can be left by whoever copies the repository. Labels are set by everybody who may edit the repository. And a run may end with either of two values of a set when neither is stricter.

### Versions

**A version only rises, and no route removes one.** So a mistyped number would use up all those below it for good. A save whose version is more than 1,000,000 above the highest one is refused with `409 version_jump`; `?accept=version_jump` confirms it. The first version can be any number, so versions made from a date work. Both words go together: `?accept=conflicts,version_jump`.

`GET /forseti/v1/view/run?user=usr_...` shows what that person gets, and `?groups=grp_a,grp_b` what a person in these groups would get. It needs `forseti.effective.view`, which an admin has. `from` names the layers behind each key. When two of them make a value together, both are named. The view is not signed, and a place must not take it for an answer.

`blocks` lists the blocks with their conditions, and the merge leaves them out. To see the merge for a case, name the place and what it knows:

```sh
curl -G "$ODIN_BASE_URL/forseti/v1/view/run" -H "Authorization: Bearer $TOKEN" -d groups=grp_a -d place=cluster \
  --data-urlencode 'facts={"time":"2027-01-04T22:30:00+01:00","repo.labels":["production"]}'
```

Each block then says with `applies` and `why` whether it takes part. A fact that you leave out is unknown, and an unknown condition applies.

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
| `forseti.policy.conflict` | When a conflict was saved with `?accept=conflicts` or `?override=sets`, when the answer or the view of a person ends in `policy_conflict`, and when two live documents conflict for another reason | When a document has changed, or a group was removed, and the live documents hold together again: each two of them, and those of each set of groups |
| `forseti.store.behind` | When the database holds less than what was published | When it no longer does |
| `forseti.groups.changed_by_key` | When a key changed the groups of a user. Whoever can do that changes what holds for the user, and touches no document. It names the user and the key | 24 hours after the last such change |

`forseti.policy.conflict` is raised once for each conflict, for at most 20 at a time. Its data has `conflict_key`, and for each of the two documents `scope_one`, `id_one`, `version_one` and `saved_by_one` (and the same with `_two`). Where a set of groups is known it has `groups`, with at most 40, and `groups_count`. After an override it has `overridden_by` and `sets_hit`. It never names the person who was stopped. The alert that Odin shows leaves out `groups`, and a key with capital letters.

`documents` looks every 60 seconds, so a clear can take a little more than a minute. A change by a key that Forseti reads more than a day late raises nothing.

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

Boot settings: `ODIN_NAME`, `ODIN_BASE_URL`, `ODIN_TENANT_ID`, `ODIN_FORSETI_DB_URL`, `ODIN_CACHE_URL`, `ODIN_QUEUE_URL`, `ODIN_KEYSERVICE_URL`, and either `ODIN_KEYSERVICE_ROLE` or, for development, `ODIN_KEYSERVICE_TOKEN_FILE`. Optional: `ODIN_HTTP_ADDR`, `ODIN_INTERNAL_ADDR`, `ODIN_TRUSTED_PROXIES` (1), `ODIN_LOG_LEVEL=debug`, and for the ledger `ODIN_VOR_DIR` (`/var/lib/forseti/vor`), `ODIN_VOR_TOKEN_FILE` (`/var/run/forseti/vor.token`) and `ODIN_VOR_URL` (the base address).

Settings, changed in Odin:

| Setting | Least | Most | Default |
|---|---|---|---|
| `forseti.effective.hours` | 1 | 720 | 72 |
| `forseti.effective.wait_seconds` | 1 | 50 | 25 |
| `forseti.effective.waiters` | 100 | 50,000 | 5,000 |
| `forseti.documents.max_kib` | 1 | 256 | 64 |
| `forseti.ledger.waiting` | 1,000 | 1,000,000 | 100,000 |

### What goes into the ledger

In an installation that has Vör, Forseti tells it of these acts. Without Vör it tells nobody, and keeps nothing in its place.

| Event | When | What it says |
|---|---|---|
| `policy.saved` | before a document is saved, and after | kind, scope, id, version, SHA-384, who saved it, and `sets_hit` when the owner overrode a conflict |
| `epoch.started` | before a new signing key is made, and after | epoch, reason, `kid`, who asked |

No event holds anything of a document. Both records of an act have the same `source_id`: the first has the outcome `running`, the second `ok` or `error`. A first one without a second means that nobody knows the end, for example because the store did not answer. A save that is live already writes nothing and is not told of. A request for an epoch that is sent again is told of again with the same `source_id`: it is the same act. The first epoch of a new installation begins by itself, so it is told of after it began, and by two copies that start together twice, with one `source_id`.

When the first record cannot be written, the act is not done: `503 act_not_recorded`. `cause` in `details` is `too_many_waiting` (Vör is away, or has not approved this sender, and `forseti.ledger.waiting` records wait), `not_written` (the folder) or `installation_unknown`. That holds for a stolen key too. Bring Vör back, approve the sender, or raise the setting.

Each copy of each service is a sender of its own:

1. Give it a folder of its own that outlives it, writable by the user 65532: `ODIN_VOR_DIR`. Its keys lie there.
2. Give it a key with the scope `vor.send` in a file: `ODIN_VOR_TOKEN_FILE`.
3. Approve the sender `forseti` in Vör. Until then the records wait.

## For a place that checks an answer

The Go package [`envelope`](envelope) opens the signed answer. `envelope` itself needs the standard library and [`pkg/signed`](https://github.com/iRavenIO/odin/tree/main/pkg/signed) of `odin` only. An error never means that there is no policy.

| Function | What it gives |
|---|---|
| `Enabled` | Whether the installation has Forseti at all: on, off, or unknown |
| `Open` | The checked layers of a new answer, on a cluster or on a device |
| `Held` | On a device: the layers it took last, and since when they are expired |
| `OpenRecord` | The documents of the installation, for work that no person starts |
| `Follow` | Each new answer, seconds after a change |

**Off is read, never guessed.** Only Odin says that there is no policy service, at `GET /odin/v1/products`. Then the place uses its own documents alone. An error there is "unknown", and the place starts no new work that needs a policy. An error of Forseti itself says nothing about it. That answer of Odin is not signed, so a device that had a policy tells the person when the server says that it has none any more.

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
make proof
```

`make test` needs nothing else. `make itest` needs the development stack, with no tables of Forseti, Heimdall or Odin in it: the tests make them and remove them. One test makes its groups in the program `heimdall` and needs a clone of [`heimdall`](https://github.com/iRavenIO/heimdall) beside `odin`.

`make proof` needs the same stack and the same clone. It shows that Forseti can be used alone, and that no failure reads as "yes". Both services run as programs, and [`cmd/forseti-proof`](cmd/forseti-proof) plays the place: it fetches the answer of a person, checks it, merges it with its own document, and says whether a value is allowed. Then an answer is missing, wrong, old or in conflict, in every way that [`test/proof/cases.txt`](test/proof/cases.txt) lists. The proof prints one line for each case and ends with `proof: passed`. A case that does not hold, or does not run, is named.

## What it costs

Measured on a public runner of GitHub with 4 cores, which also held the stores and the clients. [`docs/measurements.md`](docs/measurements.md) has every number, and `make bench` measures your own machine.

- A signed answer comes in 2.4 ms or less, in 95 of 100 calls. With three documents of 4 KiB it has 23 KiB. The largest one has 2.3 MiB.
- A save takes about 30 ms with 200 documents of groups, and about 60 ms when it is checked against 1,000 sets of groups.
- One copy holds 5,000 waiting requests with about 250 MiB for them. The last of them has a new rule about 5 seconds after the save, because the answers are spread over that time.
- A place asks its merged policy for one value in less than a thousandth of a millisecond, without the network.

## Part of Odin

Odin is a back end for AI agents that you run yourself. See [odin.iraven.io](https://odin.iraven.io). Groups and people come from [Heimdall](https://github.com/iRavenIO/heimdall). The charts are in [`asgard`](https://github.com/iRavenIO/asgard).

The parts of Odin have names from the old stories of the North. Forseti is the god who settles disputes.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
