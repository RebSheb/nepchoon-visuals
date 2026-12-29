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

The caller needs `lambda:InvokeFunctionUrl` on that function. This path
adds DynamoDB and Lambda reads only while you use the viewer. It does not
add an always-on resource.

![Importing a synthetic CloudTrail file and Config snapshot](images/import-logs.png)
