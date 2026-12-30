# Feature guide

Each section describes one viewer feature, how to use it, and a screenshot
from the local demo. The demo uses only synthetic data in account
`111122223333`.

## Import real logs

The local viewer can load CloudTrail logs and Config snapshots that you
already have on disk. Gzipped CloudTrail files, folders of logs, and
Config snapshot or history files with `configurationItems` are accepted.
Replaying the same files does not create duplicate actions.

The default demo load skips `sample_data/import-example/` so you can
import that folder yourself.

### Use it

1. Start the demo with `python3 demo.py`.
2. Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/).
3. In **Import logs**, enter a file or folder path, or choose files.
4. Select **Import into this graph**.

The import result lists stored, duplicate, skipped, malformed, and
oversized counts. Digest files, non-log files, and files that exceed the
size cap are named in that result.

You can also load extra paths at startup:

```bash
python3 demo.py --data /path/to/cloudtrail --data /path/to/config
```

To read a deployed stack instead of the local SQLite graph, start the
viewer with the stack's `QueryFunctionUrl` output. The local server signs
each GET with your AWS credentials. The browser never receives those
credentials, and the query endpoint accepts only authenticated reads.

```bash
python3 demo.py --aws-query-url "$QUERY_FUNCTION_URL" --aws-region us-east-1
```

The caller needs both `lambda:InvokeFunctionUrl` and
`lambda:InvokeFunction` on that function. Since October 2025, new
function URLs require both permissions. If the caller should use only
the URL, grant `lambda:InvokeFunction` with the
`lambda:InvokedViaFunctionUrl` condition. This path adds DynamoDB and
Lambda reads only while you use the viewer. It does not add an
always-on resource.

![Importing a synthetic CloudTrail file and Config snapshot](images/import-logs.png)

## Change history

A resource view now compares Config snapshots and shows what changed.
The security group sample opens SSH to the world, then closes it again.
The diff lists the field, the previous value, and the new value.

The timeline under the graph covers the selected time window. Drag the
slider to stop at a moment, or press **Play** to step through the changes.
On a resource view, the timeline includes that resource's actions and
Config snapshots. Elsewhere it follows the recorded actions.

### Use it

1. Start the demo and open **Who touched a resource**.
2. Leave the resource set to `web-sg`.
3. Read the configuration diff in the details panel. Choose another pair
   of snapshots if you want a different comparison.
4. Move the timeline slider, or press **Play**, to see the graph and
   history as of that moment.

Diffs are computed from snapshots already stored with the resource. The
timeline reads the same action records as the other views, plus the
focused resource's history. It does not add a table or an always-on
service.

![Security group history with a before-and-after diff and timeline](images/change-history.png)

## Impact view

Pick a principal or a resource and see what depends on it, and what can
be reached from it. The walk stops at 1, 2, or 3 hops, and at 24 nodes,
so the graph stays readable. Each hop looks up the edges of the nodes
already found. It does not scan the whole table.

For `web-sg`, the instance and the database depend on that security
group, and the VPC is reachable from it. The graph places the selection
in a Focus column and each hop in its own column. Relationship labels
sit in the gutters between those columns.

### Use it

1. Start the demo and open **Impact and reachability**.
2. Choose **Selected resource** or **Selected principal**.
3. Set the depth. Two hops is the default.
4. Read the graph by hop, and the lists on the right.

### Cost

A depth-2 walk is a handful of DynamoDB key lookups per node, capped at
24 nodes. There is no new index and no always-on query capacity.

![Impact of the web security group at two hops](images/impact-view.png)

## Unusual activity

The viewer flags events that deserve a closer look and explains each flag:

- A principal appears from a source IP that principal has not used before
- The same principal makes a burst of deletion calls
- A high-risk change, such as stopping CloudTrail logging, opening a
  security group to the world, or attaching a broad administrator policy

The sample account includes a synthetic incident on 13 December: `bob`
appears from `198.51.100.77`, stops logging, attaches
`AdministratorAccess`, and deletes two volumes.

### Use it

1. Start the demo and open **Unusual activity**.
2. Read the reason on each card.
3. Narrow the time range if you want one day of the sample.

Detection runs over the actions already stored for the viewer. It does
not add a detector service or extra writes.

![Unusual activity flags with the reason for each event](images/unusual-activity.png)

## Incident export

Export the current view as a shareable HTML report. The report lists the
principals, resources, actions, and timeline in that view. If the view is
**Unusual activity**, the report also includes why each event was flagged.

The file is self-contained. You can open it in a browser or send it to
someone else. Export is a read of the current graph. It does not write
to AWS.

### Use it

1. Start the demo and open the view you want to share.
2. Apply a time range or timeline position if needed.
3. Select **Export current view**.
4. Open the downloaded `incident-report.html`.

![Export control on the unusual activity view](images/incident-export.png)

![Exported incident report for the synthetic unusual activity](images/incident-report.png)

## Plain-English questions

You can ask the viewer a question in plain English. A local
OpenAI-compatible model, such as llama.cpp, Ollama, or LM Studio, answers
by calling a small set of read-only lookups. Those lookups use the same
query functions as the rest of the viewer, for the local sample graph or
for a deployed stack. The model cannot import logs, write graph data, or
run an arbitrary query.

The model must support OpenAI-style tool calling. A server that ignores
tools can still reply, but the answer will not be grounded in lookups.
The question, the tool definitions, and the lookup results are sent to
whatever endpoint you configure. Point the viewer only at a model server
you trust.

The feature stays off unless you set both a base URL and a model name.
The rest of the viewer works without it.

### Use it

1. Start a local model server that speaks the OpenAI chat completions API
   and supports tool calls.
2. Start the demo with that server's base URL and model name:

```bash
python3 demo.py \
  --ask-base-url http://127.0.0.1:11434/v1 \
  --ask-model llama3.2
```

`ASK_BASE_URL`, `ASK_MODEL`, `ASK_API_KEY`, and `ASK_TIMEOUT` do the same
job. The API key is optional and is never sent to the browser.
`--ask-timeout` defaults to 180 seconds so a server that unloaded while
idle has time to reload the model.

3. Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/).
4. In **Ask a question**, type something like
   `Who stopped logging, and what else looks unusual?`
5. Read the answer and the cited records. Select a citation to open the
   matching principal, resource, unusual, sensitive, or impact view.

The viewer treats log fields as untrusted input and escapes the model's
answer before drawing it. Reasoning wrapped in `<think>` tags is removed
from the displayed answer. Citations prefer the records named in that
answer. Ask requests use the same same-origin checks as import. Local
model servers often handle one request at a time, so the viewer runs one
question at a time, waits up to 180 seconds by default for each model
response, and stops after six lookups. If the model is unreachable or too
slow, the ask box shows that error and the other views keep working.

The same ask box works when the viewer is reading a deployed stack. The
local server still talks to your model, and it still queries the stack
with signed GET requests only.

### Cost

Plain-English questions run against a model on your machine. They do not
add an AWS resource. When the viewer is reading a deployed stack, each
lookup is a normal DynamoDB read through the query function.

![Asking which principal stopped logging, with the records used](images/plain-english-ask.png)
