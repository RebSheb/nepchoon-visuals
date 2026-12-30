(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.AuditGraphLayout = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const GROUP_ORDER = ["IAM", "S3", "EC2 / VPC", "Lambda", "RDS", "CloudTrail", "Other"];

  function wrapLabel(value, limit) {
    const text = String(value || "");
    const cap = Math.max(limit || 30, 8);
    if (text.length <= cap) return [text];
    const mid = Math.ceil(text.length / 2);
    let breakAt = -1;
    const boundary = (index) => {
      const prev = text[index - 1] || "";
      const next = text[index] || "";
      return "-_/.:".includes(prev) || (prev === prev.toLowerCase() && next === next.toUpperCase() && next !== next.toLowerCase());
    };
    for (let index = mid; index >= 4; index -= 1) {
      if (boundary(index)) { breakAt = index; break; }
    }
    if (breakAt < 0) {
      for (let index = mid + 1; index < text.length - 3; index += 1) {
        if (boundary(index)) { breakAt = index; break; }
      }
    }
    if (breakAt < 0) breakAt = Math.min(cap, mid);
    const first = text.slice(0, breakAt);
    const second = text.slice(breakAt);
    if (first.length <= cap && second.length <= cap) return [first, second];
    return [first.slice(0, cap), shortLabel(second, cap)];
  }

  function shortLabel(value, limit) {
    const text = String(value || "");
    const cap = limit || 30;
    if (text.length <= cap) return text;
    const room = Math.max(cap - 1, 4);
    const prefix = Math.min(4, Math.max(2, room - 4));
    const suffix = room - prefix;
    return `${text.slice(0, prefix)}…${text.slice(text.length - suffix)}`;
  }

  function resourceGroup(node) {
    const type = String(
      (node && (node.subtitle || node.resourceType || (node.props && node.props.resourceType))) || "",
    ).replace(/^AWS::/, "");
    if (type.startsWith("IAM") || type.includes("IAM::")) return "IAM";
    if (type.startsWith("S3") || type.includes("S3::")) return "S3";
    if (type.startsWith("EC2") || type.includes("EC2::") || type.includes("VPC")) return "EC2 / VPC";
    if (type.startsWith("Lambda") || type.includes("Lambda::")) return "Lambda";
    if (type.startsWith("RDS") || type.includes("RDS::")) return "RDS";
    if (type.startsWith("CloudTrail") || type.includes("CloudTrail")) return "CloudTrail";
    return "Other";
  }

  function groupResources(resources) {
    const buckets = new Map();
    (resources || []).forEach((node) => {
      const group = resourceGroup(node);
      if (!buckets.has(group)) buckets.set(group, []);
      buckets.get(group).push(node);
    });
    return GROUP_ORDER.filter((name) => buckets.has(name)).map((name) => ({
      title: name,
      nodes: buckets.get(name),
    }));
  }

  function neighborMap(edges) {
    const map = {};
    (edges || []).forEach((edge) => {
      if (!map[edge.src]) map[edge.src] = [];
      if (!map[edge.dst]) map[edge.dst] = [];
      map[edge.src].push(edge.dst);
      map[edge.dst].push(edge.src);
    });
    return map;
  }

  function rankMap(nodes) {
    return Object.fromEntries((nodes || []).map((node, index) => [node.id, index]));
  }

  function barycentre(nodeId, neighborIds, neighborRank) {
    const ranks = (neighborIds || [])
      .map((id) => neighborRank[id])
      .filter((rank) => rank !== undefined);
    if (!ranks.length) return Number.POSITIVE_INFINITY;
    return ranks.reduce((sum, rank) => sum + rank, 0) / ranks.length;
  }

  function orderByBarycentre(nodes, neighborRank, neighbors) {
    return (nodes || []).slice().sort((a, b) => {
      const aScore = barycentre(a.id, neighbors[a.id] || [], neighborRank);
      const bScore = barycentre(b.id, neighbors[b.id] || [], neighborRank);
      if (aScore !== bScore) return aScore - bScore;
      return String(a.label || "").localeCompare(String(b.label || ""));
    });
  }

  function orderGroups(groups, neighborRank, neighbors) {
    return (groups || []).map((group) => ({
      title: group.title,
      nodes: orderByBarycentre(group.nodes, neighborRank, neighbors),
    }));
  }

  function arrangeGroupedColumn(resources, neighborNodes, edges, reorderNeighbors) {
    const neighbors = neighborMap(edges);
    let groups = groupResources(resources);
    let orderedNeighbors = (neighborNodes || []).slice();
    const shouldReorder = reorderNeighbors !== false;
    for (let pass = 0; pass < 3; pass += 1) {
      const resourceNodes = groups.flatMap((group) => group.nodes);
      if (shouldReorder) {
        orderedNeighbors = orderByBarycentre(orderedNeighbors, rankMap(resourceNodes), neighbors);
      }
      groups = orderGroups(groups, rankMap(orderedNeighbors), neighbors);
    }
    return {
      neighbors: orderedNeighbors,
      groups,
      resources: groups.flatMap((group) => group.nodes),
    };
  }

  function orderColumnsByBarycentre(columns, edges) {
    const neighbors = neighborMap(edges);
    const ordered = (columns || []).map((column) => ({
      ...column,
      nodes: (column.nodes || []).slice(),
    }));
    for (let pass = 0; pass < 4; pass += 1) {
      for (let index = 1; index < ordered.length; index += 1) {
        ordered[index].nodes = orderByBarycentre(
          ordered[index].nodes,
          rankMap(ordered[index - 1].nodes),
          neighbors,
        );
      }
      for (let index = ordered.length - 2; index >= 0; index -= 1) {
        ordered[index].nodes = orderByBarycentre(
          ordered[index].nodes,
          rankMap(ordered[index + 1].nodes),
          neighbors,
        );
      }
    }
    return ordered;
  }

  function placeCountLabels(items) {
    const placed = (items || []).map((item) => {
      const dx = item.x2 - item.x1;
      const dy = item.y2 - item.y1;
      const length = Math.hypot(dx, dy) || 1;
      const along = item.text && String(item.text).startsWith("×") ? 0.78 : 0.5;
      const offset = item.text && String(item.text).startsWith("×") ? 12 : 0;
      return {
        ...item,
        x: item.x1 + dx * along + (-dy / length) * offset,
        y: item.y1 + dy * along + (dx / length) * offset,
      };
    });
    placed.sort((a, b) => a.y - b.y || a.x - b.x);
    placed.forEach((item, index) => {
      for (let otherIndex = 0; otherIndex < index; otherIndex += 1) {
        const other = placed[otherIndex];
        if (Math.abs(item.x - other.x) < 30 && Math.abs(item.y - other.y) < 14) {
          item.y = other.y + 14;
        }
      }
    });
    return placed;
  }

  const OVERVIEW_METRICS = {
    comfortable: { nodeH: 48, rowGap: 10, groupHeader: 18, groupGap: 10, padTop: 40, padBottom: 16 },
    compact: { nodeH: 34, rowGap: 4, groupHeader: 14, groupGap: 6, padTop: 28, padBottom: 10 },
  };

  function groupedBlockHeight(groups, metrics) {
    return (groups || []).reduce((height, group, index) => {
      const nodes = group.nodes.length * metrics.nodeH + Math.max(group.nodes.length - 1, 0) * metrics.rowGap;
      return height + (index ? metrics.groupGap : 0) + metrics.groupHeader + nodes;
    }, 0);
  }

  function packedHeight(groups, metrics) {
    if (!groups || !groups.length) return metrics.padTop + metrics.nodeH + metrics.padBottom;
    return metrics.padTop + groupedBlockHeight(groups, metrics) + metrics.padBottom;
  }

  function splitGroupsIntoColumns(groups, metrics, columnCount) {
    const count = Math.max(columnCount || 1, 1);
    const columns = Array.from({ length: count }, () => []);
    const heights = Array(count).fill(0);
    (groups || []).forEach((group) => {
      let target = 0;
      for (let index = 1; index < count; index += 1) {
        if (heights[index] < heights[target]) target = index;
      }
      const block = metrics.groupHeader
        + group.nodes.length * metrics.nodeH
        + Math.max(group.nodes.length - 1, 0) * metrics.rowGap;
      columns[target].push(group);
      heights[target] += (columns[target].length > 1 ? metrics.groupGap : 0) + block;
    });
    return columns.filter((column) => column.length);
  }

  function overviewPackWidth(columnCount, nodeW, gutter, padX) {
    return padX * 2 + columnCount * nodeW + Math.max(columnCount - 1, 0) * gutter;
  }

  function splitTallGroups(groups, maxNodes) {
    const split = [];
    (groups || []).forEach((group) => {
      if (group.nodes.length <= maxNodes) {
        split.push(group);
        return;
      }
      for (let index = 0; index < group.nodes.length; index += maxNodes) {
        split.push({
          title: group.title,
          nodes: group.nodes.slice(index, index + maxNodes),
        });
      }
    });
    return split;
  }

  function chooseOverviewPack(groups, availableHeight, availableWidth) {
    const attempts = [
      { name: "comfortable", columns: 1, nodeW: 220, gutter: 72, padX: 24 },
      { name: "compact", columns: 1, nodeW: 200, gutter: 56, padX: 18 },
      { name: "comfortable", columns: 2, nodeW: 196, gutter: 48, padX: 18 },
      { name: "compact", columns: 2, nodeW: 168, gutter: 28, padX: 12 },
    ];
    let fallback = null;
    for (const attempt of attempts) {
      const metrics = OVERVIEW_METRICS[attempt.name];
      let packed = attempt.columns === 1
        ? [groups || []]
        : splitGroupsIntoColumns(groups, metrics, 2);
      if (attempt.columns === 2) {
        const unsplitHeight = Math.max(...packed.map((column) => packedHeight(column, metrics)));
        if (unsplitHeight > availableHeight) {
          packed = splitGroupsIntoColumns(splitTallGroups(groups, 4), metrics, 2);
        }
      }
      const columnCount = 1 + packed.length;
      let nodeW = attempt.nodeW;
      const minWidth = overviewPackWidth(columnCount, 132, attempt.gutter, attempt.padX);
      if (availableWidth && minWidth > availableWidth) continue;
      if (availableWidth) {
        const fitNode = Math.floor(
          (availableWidth - attempt.padX * 2 - Math.max(columnCount - 1, 0) * attempt.gutter) / columnCount,
        );
        nodeW = Math.max(132, Math.min(attempt.nodeW, fitNode));
      }
      const height = Math.max(...packed.map((column) => packedHeight(column, metrics)), packedHeight([], metrics));
      const choice = {
        metrics,
        packed,
        nodeW,
        gutter: attempt.gutter,
        padX: attempt.padX,
        height,
        singleLine: attempt.name === "compact" || nodeW < 180,
      };
      fallback = choice;
      const width = overviewPackWidth(columnCount, nodeW, attempt.gutter, attempt.padX);
      if (height <= availableHeight && (!availableWidth || width <= availableWidth + 1)) return choice;
    }
    return fallback;
  }

  function centerOnNeighbors(nodes, positions, edges, gap, top, bottom) {
    const neighbors = neighborMap(edges);
    const items = (nodes || []).map((node, index) => {
      const ys = (neighbors[node.id] || [])
        .map((id) => positions[id] && positions[id].y)
        .filter((y) => y !== undefined);
      const target = ys.length
        ? ys.reduce((sum, y) => sum + y, 0) / ys.length
        : (top + bottom) / 2;
      return { id: node.id, target, index };
    }).sort((a, b) => a.target - b.target || a.index - b.index);

    const placed = [];
    items.forEach((item) => {
      const minY = placed.length ? placed[placed.length - 1].y + gap : top;
      placed.push({ id: item.id, y: Math.max(item.target, minY) });
    });
    if (!placed.length) return placed;
    if (placed[placed.length - 1].y > bottom) {
      const overflow = placed[placed.length - 1].y - bottom;
      placed.forEach((item) => { item.y -= overflow; });
    }
    if (placed[0].y < top) {
      const shift = top - placed[0].y;
      placed.forEach((item) => { item.y += shift; });
    }
    return placed;
  }

  function countCrossings(left, right, edges) {
    const leftRank = rankMap(left);
    const rightRank = rankMap(right);
    const pairs = (edges || []).filter((edge) => (
      (leftRank[edge.src] !== undefined && rightRank[edge.dst] !== undefined)
      || (leftRank[edge.dst] !== undefined && rightRank[edge.src] !== undefined)
    )).map((edge) => (
      leftRank[edge.src] !== undefined
        ? { left: leftRank[edge.src], right: rightRank[edge.dst] }
        : { left: leftRank[edge.dst], right: rightRank[edge.src] }
    ));
    let crossings = 0;
    for (let i = 0; i < pairs.length; i += 1) {
      for (let j = i + 1; j < pairs.length; j += 1) {
        const a = pairs[i];
        const b = pairs[j];
        if ((a.left - b.left) * (a.right - b.right) < 0) crossings += 1;
      }
    }
    return crossings;
  }

  return {
    GROUP_ORDER,
    shortLabel,
    wrapLabel,
    resourceGroup,
    groupResources,
    neighborMap,
    orderByBarycentre,
    arrangeGroupedColumn,
    orderColumnsByBarycentre,
    placeCountLabels,
    countCrossings,
    OVERVIEW_METRICS,
    groupedBlockHeight,
    packedHeight,
    splitGroupsIntoColumns,
    chooseOverviewPack,
    centerOnNeighbors,
  };
});
