import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = ROOT / "viewer" / "graph_layout.js"


def _layout(expression: str):
    script = f"const layout = require({json.dumps(str(LAYOUT))}); process.stdout.write(JSON.stringify({expression}));"
    result = subprocess.run(["node", "-e", script], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def test_short_label_keeps_the_distinctive_end():
    label = _layout("layout.shortLabel('AmazonS3ReadOnlyAccess', 18)")
    assert label.endswith("OnlyAccess")
    assert label.startswith("Amaz")
    assert "…" in label
    unchanged = _layout("layout.shortLabel('web-sg', 18)")
    assert unchanged == "web-sg"
    bucket = _layout("layout.shortLabel('synthetic-audit-artifacts-111122223333', 24)")
    assert bucket.endswith("111122223333")
    assert bucket.startswith("synt")


def test_resources_group_by_service():
    groups = _layout(
        """layout.groupResources([
          {id: 'p', label: 'Admin', subtitle: 'IAM::Policy'},
          {id: 'b', label: 'logs', subtitle: 'S3::Bucket'},
          {id: 'v', label: 'vpc', subtitle: 'EC2::VPC'},
          {id: 'f', label: 'fn', subtitle: 'Lambda::Function'},
          {id: 'd', label: 'db', subtitle: 'RDS::DBInstance'},
          {id: 't', label: 'trail', subtitle: 'CloudTrail::Trail'},
          {id: 'x', label: 'other', subtitle: 'Unknown'}
        ]).map((group) => [group.title, group.nodes.map((node) => node.id)])"""
    )
    assert groups == [
        ["IAM", ["p"]],
        ["S3", ["b"]],
        ["EC2 / VPC", ["v"]],
        ["Lambda", ["f"]],
        ["RDS", ["d"]],
        ["CloudTrail", ["t"]],
        ["Other", ["x"]],
    ]


def test_barycentre_order_reduces_crossings():
    payload = _layout(
        """(() => {
          const principals = [
            {id: 'alice', label: 'alice'},
            {id: 'bob', label: 'bob'}
          ];
          const resources = [
            {id: 'bob-bucket', label: 'bob-bucket', subtitle: 'S3::Bucket'},
            {id: 'alice-policy', label: 'alice-policy', subtitle: 'IAM::Policy'}
          ];
          const edges = [
            {src: 'alice', dst: 'alice-policy'},
            {src: 'bob', dst: 'bob-bucket'}
          ];
          const before = layout.countCrossings(principals, resources, edges);
          const arranged = layout.arrangeGroupedColumn(resources, principals, edges);
          const after = layout.countCrossings(arranged.neighbors, arranged.resources, edges);
          return {
            before,
            after,
            principals: arranged.neighbors.map((node) => node.id),
            resources: arranged.resources.map((node) => node.id),
            groups: arranged.groups.map((group) => group.title)
          };
        })()"""
    )
    assert payload["before"] == 1
    assert payload["after"] == 0
    assert payload["groups"] == ["IAM", "S3"]
    assert payload["resources"] == ["alice-policy", "bob-bucket"]
    assert payload["principals"][0] == "alice"


def test_wrap_label_keeps_a_long_action_name_readable():
    lines = _layout("layout.wrapLabel('AuthorizeSecurityGroupIngress', 20)")
    assert "".join(lines) == "AuthorizeSecurityGroupIngress"
    assert all(len(line) <= 20 for line in lines)
    assert lines[0] in {"Authorize", "AuthorizeSecurity"}
    bucket = _layout("layout.wrapLabel('synthetic-audit-artifacts-111122223333', 24)")
    assert "".join(bucket) == "synthetic-audit-artifacts-111122223333"
    assert bucket[0].endswith("-")
    short = _layout("layout.wrapLabel('web-sg', 20)")
    assert short == ["web-sg"]


def test_overview_pack_fits_the_sample_graph_in_a_short_panel():
    payload = _layout(
        """(() => {
          const groups = [
            {title: 'IAM', nodes: [{id: 'a'}, {id: 'b'}, {id: 'c'}]},
            {title: 'S3', nodes: [{id: 'd'}]},
            {title: 'EC2 / VPC', nodes: [{id: 'e'}, {id: 'f'}, {id: 'g'}, {id: 'h'}, {id: 'i'}, {id: 'j'}, {id: 'k'}]},
            {title: 'Lambda', nodes: [{id: 'l'}]},
            {title: 'RDS', nodes: [{id: 'm'}]},
            {title: 'CloudTrail', nodes: [{id: 'n'}]}
          ];
          const tall = layout.chooseOverviewPack(groups, 900, 860);
          const wide = layout.chooseOverviewPack(groups, 560, 860);
          const narrow = layout.chooseOverviewPack(groups, 380, 530);
          return {
            tallColumns: tall.packed.length,
            tallHeight: tall.height,
            wideColumns: wide.packed.length,
            wideHeight: wide.height,
            narrowColumns: narrow.packed.length,
            narrowHeight: narrow.height,
            narrowTitles: narrow.packed.map((column) => column.map((group) => group.title))
          };
        })()"""
    )
    assert payload["tallColumns"] == 1
    assert payload["tallHeight"] <= 900
    assert payload["wideColumns"] == 2
    assert payload["wideHeight"] <= 560
    assert payload["narrowColumns"] == 2
    assert payload["narrowHeight"] <= 380
    assert sorted(title for column in payload["narrowTitles"] for title in column) == [
        "CloudTrail",
        "EC2 / VPC",
        "IAM",
        "Lambda",
        "RDS",
        "S3",
    ]


def test_principals_centre_on_the_resources_they_touch():
    placed = _layout(
        """layout.centerOnNeighbors(
          [{id: 'alice'}, {id: 'bob'}],
          {top: {y: 40}, mid: {y: 80}, low: {y: 200}},
          [{src: 'alice', dst: 'top'}, {src: 'alice', dst: 'mid'}, {src: 'bob', dst: 'low'}],
          58,
          40,
          200
        )"""
    )
    by_id = {item["id"]: item["y"] for item in placed}
    assert by_id["alice"] == 60
    assert by_id["bob"] == 200
    assert by_id["bob"] - by_id["alice"] >= 58


def test_count_labels_sit_off_the_line():
    placed = _layout(
        """layout.placeCountLabels([
          {x1: 0, y1: 40, x2: 200, y2: 40, text: '×2'},
          {x1: 0, y1: 44, x2: 200, y2: 48, text: '×3'}
        ])"""
    )
    assert placed[0]["y"] != 40
    assert abs(placed[0]["y"] - placed[1]["y"]) >= 14
    assert placed[0]["x"] > 100
