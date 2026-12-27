# whois

`whois` accepts domains and collects parsed RDAP registration data with
[whoisit](https://github.com/meeb/whoisit). It follows the nslookup pattern:
regional Lambda submitters enqueue missing or stale domains, regional workers
save current results and changed history in DynamoDB global tables. Nothing
discovers domains or schedules domain lookups.

## Architecture

```mermaid
flowchart LR
    caller["Upstream caller"]
    registry["RDAP registry"]
    schedule["10:00 UTC bootstrap<br/>us-east-2"]

    subgraph regional["Each lookup region"]
        submitter["whois Lambda"]
        queue["SQS queue"]
        dlq["SQS DLQ"]
        resolver["whois-resolver Lambda"]
        rate["DynamoDB rate limits"]
        current["DynamoDB whois"]
        history["DynamoDB history"]
        bucket["Regional S3 bucket"]
        submitter -->|"BatchGetItem"| current
        submitter -->|"missing or stale"| queue
        queue --> resolver
        queue -->|"retries exhausted"| dlq
        resolver --> rate
        resolver --> current
        resolver --> history
        resolver -->|"bootstrap / oversized results"| bucket
    end

    caller --> submitter
    resolver --> registry
    schedule -->|"bootstrap copies"| bucket
    current <-->|"replication"| current_other["Other-region replica"]
    history <-->|"replication"| history_other["Other-region replica"]
    bucket <-->|"results replication"| bucket_other["Other-region S3"]
```

- `us-east-1` and `us-west-2` each have a `whois` submitter, SQS queue and DLQ,
  `whois-resolver` worker, rate-limit table, and S3 bucket. Both workers are
  enabled. The caller chooses its local region; upstream routing and failover
  are external to this repository.
- `whois` and `history` DynamoDB tables replicate asynchronously between the
  regions. Oversized results are stored in the regional S3 bucket under
  `results/`, with cross-region replication in both directions. S3 and
  DynamoDB replicate independently; a result pointer can arrive before its
  object. Retry reads during replication. S3 live replication does not copy
  objects written before replication was enabled.
- In `us-east-2`, `whois-bootstrap` downloads IANA bootstrap data daily at
  **10:00 UTC** and writes its serialized JSON to S3 in all three regions.
  Workers refresh from their regional S3 copy at most once per hour per
  execution environment. On a cold start, if S3 is unavailable, the worker
  loads the bootstrap JSON bundled with its Lambda package and retries S3 in
  five minutes. A warm worker keeps its last loaded copy on refresh failure.
  Invalid S3 data fails the lookup; a previous copy is restored if parsing
  fails. Stale data over three days old is logged.

No Redis, Memcached, or DuckDB service is needed for bootstrap data. The
`python3.15/whoisit.zip` layer comes from the existing regional StackSets package
buckets and uses Python 3.15 on ARM64. Replacing the zip alone does not publish
a new Lambda layer version. Each layer description includes the UTC deployment
date, so a deploy on a later date changes the layer configuration and publishes
a new version from the package zip. After the 10:00 UTC bootstrap refresh, the
bootstrap Lambda updates each regional resolver package directly when the JSON
changes, without a GitHub Actions deployment.
CDK deployments stage the latest regional S3 JSON into the Lambda asset; if no
S3 copy exists yet, deployment generates the JSON from whoisit.

## Lookup flow

Invoke the local `whois` Lambda with 1–100 domains:

```json
{"domains":["example.com","example.org"]}
```

The response has the same shape as nslookup:

```json
{"queued":["example.org"],"current":["example.com"]}
```

**The upstream caller must submit registered domains, not subdomains.** For
example, submit `example.com`, not `www.example.com`. This service validates
domain syntax but does not check public-suffix boundaries or convert
subdomains; an RDAP 404 for a subdomain can therefore be recorded as
`not_found`. Some registered domains have multi-label suffixes, such as
`example.co.uk`; upstream must determine the correct registered domain.

Domains are normalized to lowercase IDNA and deduplicated. A record is current
when its `ran` UTC calendar date is today or later. A queued response means
accepted, not completed. The worker checks the current item again before
looking up the domain, to avoid unnecessary duplicate work. A successful RDAP
404 is recorded as `not_found`; other errors are retried.

```bash
aws lambda invoke --profile who --region us-east-1 --function-name whois \
  --cli-binary-format raw-in-base64-out \
  --payload '{"domains":["example.com"]}' response.json
```

The `whois` table uses `pk = RDAP#` and `sk = RDAP#<domain>`. Each item has
`ran`, a SHA-256 comparison `digest`, `comparison_version`, and either `result` (a JSON string) or
`result_s3_key`. The decoded result has `status` (`found` or `not_found`) and,
when found, `data` containing whoisit's parsed response. Dates and IP
objects are serialized as strings. Results larger than 300,000 UTF-8 bytes
go to S3 to leave room below DynamoDB's 400 KiB item limit. This threshold is
for the serialized result, not a guarantee of upstream response size.
Consumers reading `result_s3_key` use the bucket for their current region,
`whois-<account-id>-<region>`. Objects can include contact information; access
should be restricted accordingly.

The `history` table stores a previous item only when its result changes, using
`pk = RDAP#` and `sk = RDAP#<domain>#<yyyy>#<mm>#<dd>`, based on its previous
`ran` date. Current and history writes are transactional in the writing region.
No history or S3 object expiry is configured. Replication is asynchronous;
simultaneous work in both regions can duplicate queries or conflict, and
transactions are not atomic across regions. SQS is at-least-once delivery.

The `agent` and `beta` accounts in SSM parameters `/account/agent` and
`/account/beta` can invoke regional submitters, read/query both DynamoDB
tables, and read oversized results from regional S3 buckets. Calling identities
also need matching IAM permissions; cross-account DynamoDB calls require
regional table ARNs.

JSON object keys and unordered RDAP lists (including nameservers, statuses,
events, entities, links, and DNSSEC records) are sorted recursively. Text
descriptions and other lists whose order can matter retain their order.
For comparison, nameserver names are case-insensitive, timezone-aware event
and registration dates are converted to UTC, and entity contact lists are
unordered. Because whoisit derives `email` and `tel` from the first contact
in each list, changing only which listed contact appears first does not count
as a change. These comparison rules do not alter the stored values; timestamps
without a timezone are not assumed to be UTC.
The date of a `last update of RDAP database` event is retained in the stored
result but excluded from the comparison digest; registration, expiration,
and other event dates still count as changes. When the digest is unchanged,
the existing result is retained, so that database-update date reflects the
last stored result rather than the most recent lookup. The `ran` date still
updates. Existing records are migrated on their next lookup; an existing
oversized result may require one S3 read during migration. S3 object keys
hash the full stored payload, independently of the comparison digest.

### DynamoDB examples

A simplified current item in `whois`:

```json
{
  "pk": "RDAP#",
  "sk": "RDAP#example.com",
  "ran": "2026-12-25",
  "digest": "<sha256>",
  "result": "{\"data\":{\"nameservers\":[\"ns1.example.com\",\"ns2.example.com\"]},\"status\":\"found\"}"
}
```

An item in `history` has the same fields, with the previous date in its key,
for example `RDAP#example.com#2026#12#24`. The example omits other parsed RDAP
fields; oversized items have `result_s3_key` instead of `result`.

Read a current item or query either table:

```bash
aws dynamodb get-item --profile who --region us-east-1 --table-name whois \
  --key '{"pk":{"S":"RDAP#"},"sk":{"S":"RDAP#example.com"}}'

aws dynamodb query --profile who --region us-east-1 --table-name whois \
  --key-condition-expression 'pk = :pk' \
  --expression-attribute-values '{":pk":{"S":"RDAP#"}}'

aws dynamodb query --profile who --region us-east-1 --table-name history \
  --key-condition-expression 'pk = :pk' \
  --expression-attribute-values '{":pk":{"S":"RDAP#"}}'
```

Query results are paginated. For cross-account reads, use the regional table
ARN in place of its name.

## Rate limits and operations

Each regional worker coordinates request starts by RDAP host through its local
`whois-rate` table, targeting **one request every 10 seconds per host per
region**. At best that is approximately six per minute or 8,640 per day per
host per region; it is not an entitlement or a safe universal quota. Different
registries impose different limits, sometimes per IP, across multiple
hostnames, or per day. Redirects can add requests, and HTTP timing and
concurrent in-flight calls mean the interval is not a strict server-side
guarantee. Related registrar and entity lookups are disabled to limit requests.
Only HTTPS endpoints are allowed.

Both regions have separate limits. If both process requests to the same
registry, their combined traffic can be roughly double; upstream Route 53
routing does not guarantee that the old region has stopped processing. The
limiter is not coordinated across regions or with other applications. Requests
use Lambda's normal outbound networking, not a fixed egress IP.

For HTTP 429 the worker records a per-host cooldown using `Retry-After`, or
60 seconds if missing or invalid. Network and server failures are retried via
SQS. After five receives a message goes to the DLQ; a long cooldown or busy
host can therefore send work to the DLQ before the cooldown expires. Review
and redrive it after resolving the cause. The queue retains messages four days;
the DLQ retains them 14 days. Each queue is regional and does not replicate:
resubmit to the other region if work is stranded during an outage. Old
messages can run after recovery.

CloudWatch logs include RDAP host, HTTP status, latency, and 429 cooldown.
Monitor these along with queue age, DLQ depth, Lambda errors and throttles,
DynamoDB/S3 replication delays, bootstrap failures and stale-data warnings.
No notification or alarm is configured. Regional limits, provider policies,
daily quotas, and real traffic must be measured before increasing throughput.
Two concurrent workers per region and sequential single-message batches bound
concurrency but do not by themselves enforce a request rate.

Cost includes DynamoDB reads/writes (including rate reservations), global
replication, S3 storage/replication, SQS polling, Lambda, and logs. Bootstrap
refreshes are per warm Lambda environment, not per lookup. Standard SQS
polling continues while idle.

## Deployment

The shared package buckets must already contain `python3.15/whoisit.zip`. CDK bootstrap
qualifier `lukach` and `/account/agent`, `/account/beta` SSM parameters are
required in both lookup regions. On the first deployment, create global-table
replicas without resource policies, then create both buckets before enabling
replication:

```bash
cdk deploy WhoisTables --profile who --context bootstrap_tables=true
cdk deploy WhoisTables Whois-us-east-1 Whois-us-west-2 WhoisBootstrap --profile who --context enable_replication=false
cdk deploy Whois-us-east-1 Whois-us-west-2 --exclusively --profile who --context enable_replication=true
```

Before a CDK deployment, run `python scripts/prepare_bootstrap.py` to stage the
current JSON in the Lambda package. The GitHub workflow runs this automatically.

Do not submit work until both buckets have replication enabled. Then populate
bootstrap data immediately instead of waiting for the daily schedule:

```bash
aws lambda invoke --profile who --region us-east-2 --function-name whois-bootstrap \
  --cli-binary-format raw-in-base64-out --payload '{}' bootstrap-response.json
```

Check the Lambda invocation response for `FunctionError` and inspect the
output file. Replication is enabled by default on subsequent deployments;
explicitly setting `enable_replication=false` removes the replication
configuration. S3 replication does not backfill old objects automatically.
Deployments do not perform failover or migrate existing data.

For the nslookup-style GitHub runner, deploy `WhoisStack` and:

```bash
cdk deploy WhoisRunner --profile who \
  --parameters 'WhoisRunner:GitHubConnectionArn=<connection-arn>'
```

Set GitHub Actions secret `ROLE` to the `WhoisStack` OIDC role ARN. The
workflow runs tests and deploys on pushes to `main` and monthly.
The runner and deployed resources can incur charges.

Run local tests with `python -m pip install -r requirements.txt boto3
'whoisit==4.1.0'` followed by `python -m unittest discover -s tests`.
