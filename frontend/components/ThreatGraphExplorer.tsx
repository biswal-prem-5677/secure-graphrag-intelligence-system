"use client";

import { useMemo, useState } from "react";

export interface GraphNodeItem {
  id: string;
  name: string;
  label: string;
  properties?: Record<string, unknown>;
}

export interface GraphEdgeItem {
  source: string;
  target: string;
  relationship: string;
  properties?: Record<string, unknown>;
}

export interface RelationshipStepItem {
  from_entity: string;
  relation: string;
  to_entity: string;
  evidence_id?: string | null;
}

interface ThreatGraphExplorerProps {
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  paths: RelationshipStepItem[];
}

const LABEL_COLORS: Record<string, string> = {
  ThreatActor: "#dc2626",
  Malware: "#d97706",
  Tool: "#ea580c",
  Technique: "#0d9488",
  Mitigation: "#059669",
  Campaign: "#4f46e5",
  Infrastructure: "#2563eb",
};

function getNodeColor(label: string): string {
  return LABEL_COLORS[label] || "#475569";
}

function getColumnForLabel(label: string): number {
  if (label === "ThreatActor" || label === "Campaign") return 0;
  if (label === "Malware" || label === "Tool" || label === "Infrastructure") return 1;
  if (label === "Technique") return 2;
  return 3;
}

export default function ThreatGraphExplorer({
  nodes,
  edges,
  paths,
}: ThreatGraphExplorerProps) {
  const [view, setView] = useState<"graph" | "paths" | "entities">("graph");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [labelFilter, setLabelFilter] = useState<string>("ALL");
  const [searchTerm, setSearchTerm] = useState("");

  const labels = useMemo(() => {
    const uniq = Array.from(new Set(nodes.map((n) => n.label).filter(Boolean)));
    return ["ALL", ...uniq];
  }, [nodes]);

  const filteredNodes = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return nodes.filter((n) => {
      if (labelFilter !== "ALL" && n.label !== labelFilter) return false;
      if (q && !n.name.toLowerCase().includes(q) && !n.id.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [nodes, labelFilter, searchTerm]);

  // Keep SVG legible by picking up to 26 nodes ranked by edge degree
  const { visibleNodes, positioned, visibleEdges } = useMemo(() => {
    const degree = new Map<string, number>();
    for (const e of edges) {
      degree.set(e.source, (degree.get(e.source) || 0) + 1);
      degree.set(e.target, (degree.get(e.target) || 0) + 1);
    }
    const ranked = [...filteredNodes]
      .sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0))
      .slice(0, 26);
    const idSet = new Set(ranked.map((n) => n.id));
    const cols: Record<number, GraphNodeItem[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const n of ranked) {
      cols[getColumnForLabel(n.label)].push(n);
    }

    const pos = new Map<string, { x: number; y: number }>();
    const activeCols = Object.entries(cols).filter(([, list]) => list.length > 0);
    const width = 820;
    const height = 420;
    const colCount = Math.max(activeCols.length, 1);

    activeCols.forEach(([, list], colIdx) => {
      const x =
        colCount === 1
          ? width / 2
          : 95 + (colIdx * (width - 190)) / Math.max(colCount - 1, 1);
      list.forEach((node, rowIdx) => {
        const yStep = (height - 76) / Math.max(list.length, 1);
        const y = 38 + rowIdx * yStep + yStep / 2;
        pos.set(node.id, { x, y });
      });
    });

    const vEdges = edges
      .filter((e) => idSet.has(e.source) && idSet.has(e.target))
      .slice(0, 60);

    return { visibleNodes: ranked, positioned: pos, visibleEdges: vEdges };
  }, [filteredNodes, edges]);

  const selectedNode = useMemo(() => {
    if (!nodes.length) return null;
    if (selectedId) {
      return nodes.find((n) => n.id === selectedId) || visibleNodes[0] || nodes[0];
    }
    return visibleNodes[0] || nodes[0];
  }, [nodes, visibleNodes, selectedId]);

  const connectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    const nameMap = new Map(nodes.map((n) => [n.id, n.name]));
    return edges
      .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
      .slice(0, 14)
      .map((e) => ({
        ...e,
        sourceName: nameMap.get(e.source) || e.source,
        targetName: nameMap.get(e.target) || e.target,
      }));
  }, [selectedNode, edges, nodes]);

  return (
    <div className="workbench-card">
      <div className="workbench-card-head">
        <div>
          <h3>ATT&amp;CK Subgraph &amp; Multi-Hop Topology</h3>
          <p className="muted-sub">
            Showing {visibleNodes.length} of {nodes.length} retrieved nodes and {edges.length} directed relationships
          </p>
        </div>
        <div className="segmented-tabs">
          <button
            type="button"
            className={view === "graph" ? "seg-active" : ""}
            onClick={() => setView("graph")}
          >
            Graph ({visibleNodes.length})
          </button>
          <button
            type="button"
            className={view === "paths" ? "seg-active" : ""}
            onClick={() => setView("paths")}
          >
            Paths ({paths.length})
          </button>
          <button
            type="button"
            className={view === "entities" ? "seg-active" : ""}
            onClick={() => setView("entities")}
          >
            Entities ({nodes.length})
          </button>
        </div>
      </div>

      <div className="graph-toolbar">
        <input
          type="search"
          className="compact-input"
          placeholder="Filter entity name or MITRE ID..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
        />
        <div className="filter-pills">
          {labels.map((lbl) => (
            <button
              key={lbl}
              type="button"
              className={`filter-pill ${labelFilter === lbl ? "active" : ""}`}
              onClick={() => setLabelFilter(lbl)}
            >
              {lbl !== "ALL" && (
                <span className="pill-dot" style={{ background: getNodeColor(lbl) }} />
              )}
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {view === "graph" && (
        <div className="graph-split">
          <div className="graph-canvas-wrap">
            {visibleNodes.length === 0 ? (
              <div className="empty-graph-msg">No entities match current filter.</div>
            ) : (
              <svg viewBox="0 0 820 420" className="graph-svg" role="img" aria-label="ATT&CK relationship graph">
                <defs>
                  <marker id="edge-arrow" viewBox="0 0 10 10" refX="19" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
                  </marker>
                </defs>

                {visibleEdges.map((edge, idx) => {
                  const p1 = positioned.get(edge.source);
                  const p2 = positioned.get(edge.target);
                  if (!p1 || !p2) return null;
                  const isHighlighted =
                    selectedNode &&
                    (edge.source === selectedNode.id || edge.target === selectedNode.id);
                  return (
                    <g key={`${edge.source}-${edge.target}-${idx}`}>
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={isHighlighted ? "#0d9488" : "#cbd5e1"}
                        strokeWidth={isHighlighted ? 2 : 1.1}
                        strokeOpacity={selectedNode && !isHighlighted ? 0.35 : 0.85}
                        markerEnd="url(#edge-arrow)"
                      />
                    </g>
                  );
                })}

                {visibleNodes.map((node) => {
                  const pt = positioned.get(node.id);
                  if (!pt) return null;
                  const color = getNodeColor(node.label);
                  const isSelected = selectedNode?.id === node.id;
                  const shortName =
                    node.name.length > 20 ? `${node.name.slice(0, 19)}…` : node.name;
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${pt.x}, ${pt.y})`}
                      onClick={() => setSelectedId(node.id)}
                      style={{ cursor: "pointer" }}
                    >
                      {isSelected && (
                        <circle r={17} fill="none" stroke={color} strokeWidth={2.5} strokeOpacity={0.35} />
                      )}
                      <circle
                        r={isSelected ? 11 : 9}
                        fill={color}
                        stroke="#ffffff"
                        strokeWidth={2}
                      />
                      <text
                        y={22}
                        textAnchor="middle"
                        fontSize="10.5"
                        fontWeight={isSelected ? "700" : "500"}
                        fill="#0f172a"
                      >
                        {shortName}
                      </text>
                    </g>
                  );
                })}
              </svg>
            )}
          </div>

          {selectedNode && (
            <div className="node-inspector">
              <div className="inspector-header">
                <span className="tag" style={{ background: `${getNodeColor(selectedNode.label)}18`, color: getNodeColor(selectedNode.label) }}>
                  {selectedNode.label}
                </span>
                <span className="mono-id">{selectedNode.id}</span>
              </div>
              <h4>{selectedNode.name}</h4>
              {typeof selectedNode.properties?.description === "string" && (
                <p className="inspector-desc">
                  {selectedNode.properties.description.slice(0, 200)}
                  {selectedNode.properties.description.length > 200 ? "…" : ""}
                </p>
              )}
              <div className="inspector-edges-title">
                Connected Hops ({connectedEdges.length})
              </div>
              <ul className="inspector-edges-list">
                {connectedEdges.map((ce, i) => (
                  <li key={i}>
                    <span>{ce.sourceName}</span>
                    <span className="edge-rel-badge">{ce.relationship}</span>
                    <span>{ce.targetName}</span>
                  </li>
                ))}
                {connectedEdges.length === 0 && (
                  <li className="muted-sub">Direct neighborhood match.</li>
                )}
              </ul>
            </div>
          )}
        </div>
      )}

      {view === "paths" && (
        <div className="paths-scroll">
          <table>
            <thead>
              <tr>
                <th>Source Entity</th>
                <th>Relation</th>
                <th>Target Entity</th>
                <th>Evidence ID</th>
              </tr>
            </thead>
            <tbody>
              {paths.slice(0, 60).map((p, i) => (
                <tr key={i}>
                  <td style={{ fontWeight: 600, color: "#0f172a" }}>{p.from_entity}</td>
                  <td><span className="edge-rel-badge">{p.relation}</span></td>
                  <td style={{ fontWeight: 600, color: "#0f172a" }}>{p.to_entity}</td>
                  <td className="mono-id">{p.evidence_id || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {view === "entities" && (
        <div className="paths-scroll">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>STIX Type</th>
              </tr>
            </thead>
            <tbody>
              {filteredNodes.slice(0, 80).map((n) => (
                <tr key={n.id}>
                  <td className="mono-id">{n.id}</td>
                  <td style={{ fontWeight: 600, color: "#0f172a" }}>{n.name}</td>
                  <td>
                    <span className="tag" style={{ background: `${getNodeColor(n.label)}18`, color: getNodeColor(n.label) }}>
                      {n.label}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
