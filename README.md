# Neptune Audit Visualizer

This proof of concept builds an AWS audit graph that answers: who changed
what, and what else is connected to it.

CloudTrail management events become action nodes. Each action is linked to
the principal that performed it and to the resources it touched. AWS Config
adds resource relationships and a history of configuration snapshots. A
local viewer lets you pick a principal or a resource and filter by time.

The project name still says Neptune because that was the original store.
This milestone stores the graph in DynamoDB on AWS, and in SQLite for the
local demo. The query patterns here are neighbourhood lookups, not deep
graph analytics, and DynamoDB removes the always-on database and NAT
gateway costs. A later milestone can export the same graph to Neptune if
you need multi-hop traversals.

## Local demo

The demo uses only synthetic sample data. It does not need an AWS account.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python3 scripts/generate_sample_data.py
python3 demo.py
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/). The demo loads the
sample CloudTrail and Config files, replays them to confirm duplicates are
ignored, and serves the viewer.

Useful views:

- Overview of principals and the resources they changed
- Everything a principal did
- Who touched a resource, plus Config history
- Recent changes to security groups, IAM, and S3 buckets
- Import extra CloudTrail or Config files from disk
- Compare Config snapshots and scrub a timeline of changes
- See what depends on a principal or resource, within a hop limit
- Flag unusual activity and explain why each event was flagged
- Export the current view as a shareable incident report
- Ask a plain-English question when a local model is configured

![Overview of the synthetic audit graph](docs/images/overview.png)

The same overview still fits a 1024-wide window.

![Overview at 1024 pixels wide](docs/images/overview-1024.png)

![Everything bob did in the sample account](docs/images/principal-activity.png)

![Who touched the web security group](docs/images/resource-touch.png)

![Security-sensitive changes in the sample account](docs/images/sensitive-changes.png)

Sample data lives in `sample_data/`. Account `111122223333` and the
resource IDs are invented. Feature write-ups and screenshots are in
[docs/features.md](docs/features.md).

## Features

- [Import real logs](docs/features.md#import-real-logs): load local
  CloudTrail and Config files, including gzip, or read a deployed stack
  through the IAM-authenticated query URL.
- [Change history](docs/features.md#change-history): compare a resource's
  Config snapshots and scrub or play through a time window.
- [Impact view](docs/features.md#impact-view): show what depends on or is
  reachable from a principal or resource, with a bounded depth.
- [Unusual activity](docs/features.md#unusual-activity): flag new source
  IPs, deletion bursts, and high-risk changes, with a reason for each.
- [Incident export](docs/features.md#incident-export): download the current
  view as a shareable report of principals, actions, resources, and timeline.
- [Plain-English questions](docs/features.md#plain-english-questions): ask a
  local OpenAI-compatible model about the graph. The model must support
  tool calling, it can only call read-only lookups, and the question and
  lookup results are sent to the endpoint you configure.

## What the graph stores

- **Principal**: IAM user, root, AWS service, or an assumed role. Role
  sessions collapse to one principal per role.
- **Action**: one CloudTrail `eventID`. Replaying the same event does not
  create a second action.
- **Resource**: a canonical ARN shared by the CloudTrail and Config paths.
- **History**: each Config snapshot is kept so you can see how a resource
  changed.

Read-only calls such as `DescribeInstances` are skipped by default. Failed
calls are kept, marked as failed, and linked to the resources named in the
request. S3 test events, digest files, and malformed records are ignored.

## Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python3 -m pytest
```

## Deploy

Do not deploy unless you intend to create AWS resources and pay for them.
This repository's milestone work was validated locally only.

```bash
pip install -r requirements.txt
npm install -g aws-cdk
cdk synth
cdk deploy
```

The stack creates:

- A multi-region CloudTrail trail that records write management events
- An S3 bucket, SQS queue, and dead-letter queue for log delivery
- A DynamoDB table for the graph
- Lambdas for CloudTrail ingest, Config ingest, and IAM-authenticated queries
- A scoped AWS Config recorder for EC2, VPC, security groups, S3, RDS,
  Lambda, and IAM

The query function URL requires AWS IAM authentication and accepts GET
only. Callers need `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`.
The local viewer can call that URL with your AWS credentials; see
[Import real logs](docs/features.md#import-real-logs).
Oversized CloudTrail objects fail ingest so SQS can retry them and move
them to the dead-letter queue.

## Teardown

```bash
cdk destroy
```

Confirm the CloudTrail bucket, Config bucket, DynamoDB table, and Config
recorder are gone. The Config service-linked role can remain in the
account after the stack is deleted.

## Cost

Figures are rough us-east-1 list prices for one month of 730 hours. They
exclude free-tier credits, tax, and data transfer.

### Previous stack

Assumptions: the committed design, left running, with no Config recorder
(the old stack never created one).

| Item | Monthly |
| --- | --- |
| Neptune `db.t4g.medium` at $0.093/hour | $67.89 |
| NAT gateway at $0.045/hour | $32.85 |
| Customer-managed KMS key | $1.00 |
| Neptune storage, about 1 GB | $0.10 |
| Lambda, SQS, S3, CloudTrail management events | under $2 |
| CloudWatch Logs, higher because full events were logged | $1 to $5 |

Idle cost was about **$105 per month**, before any Config recording.

### This stack

Assumptions: DynamoDB on-demand, Lambdas outside a VPC, write-only
management events, 14-day log retention, Config recording only the listed
resource types, and no Config rules. Example Config volume: about 2,000
configuration items, or $6.

| Item | Monthly |
| --- | --- |
| DynamoDB requests and storage for a small account | under $1 |
| Extra DynamoDB and Lambda reads while the viewer queries a deployed stack | cents, only while in use |
| Change-history diffs and timeline reads of stored snapshots and actions | no extra storage; reads only while viewing |
| Impact walks, at most 3 hops and 24 nodes | a few DynamoDB reads per viewed node |
| Unusual-activity checks over stored actions | no extra writes; reads only while viewing |
| Incident report export | one read of the current view; no stored report object |
| Lambda, SQS, S3, function URL | under $2 |
| CloudTrail management events on the first trail | $0 |
| CloudWatch Logs without payload dumps | under $1 |
| Scoped AWS Config recording | about $6 |

Expected cost is about **$8 to $12 per month**, mostly Config. If Config
records far more changes, that line grows at $0.003 per configuration
item. CloudTrail data events are not enabled; they would add a separate
per-event charge.

The trade-off is query power. DynamoDB is enough for "who did this",
"who touched this resource", and "what is connected to it". It is not a
replacement for Neptune if you later need open-ended graph traversals.
