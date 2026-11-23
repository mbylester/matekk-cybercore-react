import { useCallback, useEffect, useMemo, useState } from "react";
import { ReactFlow, Controls, MiniMap, Background, addEdge, useNodesState, useEdgesState, MarkerType } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Alert, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControl, FormControlLabel, Grid, MenuItem, Select, Stack, Switch,
  TextField, Typography
} from "@mui/material";
import Layout from "../components/Layout.jsx";
import Panel from "../components/Panel.jsx";
import { api } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import { useLiveConnection } from "../context/LiveContext.jsx";
import { colors } from "../theme.js";

const nodeColors = { trigger: "#1d4ed8", action: "#374151", condition: "#7c3aed", end: "#15803d" };
const triggerTypes = [
  ["manual", "Manual run"], ["alert_created", "New alert"], ["webhook", "Signed webhook"],
];
const actionTypes = [
  ["enrich", "Enrich indicator"], ["notify", "Send notification"],
  ["create_case", "Create case"], ["block_ip", "Block IP address"], ["callback", "Finish workflow"],
];

function defaultParams(actionType) {
  if (actionType === "enrich") return { connector: "", action: "lookup_ip", ip: "$exec.ip" };
  if (actionType === "notify") return { connector: "", action: "send_message", text: "SOAR alert: $exec.ip", channel: "" };
  if (actionType === "create_case") return { title: "SOAR investigation", level: 5 };
  if (actionType === "block_ip") return { target: "$exec.ip", reason: "Block confirmed malicious activity", confirmation: "EXECUTE" };
  return {};
}

function makeNode(nodeType, position, label, config = {}) {
  const id = `${nodeType}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  return { id, type: "default", position, data: { label, nodeType, config }, style: {
    borderRadius: 12, padding: "10px 14px", background: nodeColors[nodeType] || nodeColors.action,
    color: "#f8fafc", border: "1px solid rgba(255,255,255,0.15)", minWidth: 145,
    fontSize: 12, fontWeight: 600,
  } };
}

function initialCanvas() {
  return [makeNode("trigger", { x: 80, y: 120 }, "Manual trigger", { triggerType: "manual" })];
}

function parseObject(value, label) {
  if (value == null || value === "") return null;
  if (typeof value === "object") return value;
  try {
    const parsed = JSON.parse(value);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
    return parsed;
  } catch {
    throw new Error(`${label} must be a JSON object.`);
  }
}

function nodeStepId(node, index) {
  const candidate = String(node.data?.config?.stepId || node.id || `step_${index + 1}`)
    .replace(/[^A-Za-z0-9_-]/g, "");
  return /^[A-Za-z]/.test(candidate) ? candidate.slice(0, 64) : `step_${candidate}`.slice(0, 64);
}

function compileCanvas(nodes, edges) {
  const triggers = nodes.filter(node => node.data?.nodeType === "trigger");
  if (triggers.length !== 1) throw new Error("Add exactly one trigger node to start the workflow.");
  const byId = new Map(nodes.map(node => [node.id, node]));
  if (byId.size !== nodes.length) throw new Error("Node IDs must be unique.");
  for (const edge of edges) {
    if (!byId.has(edge.source) || !byId.has(edge.target)) throw new Error("Remove connections that point to missing nodes.");
  }
  const incoming = new Map(nodes.map(node => [node.id, 0]));
  const outgoing = new Map(nodes.map(node => [node.id, []]));
  for (const edge of edges) {
    incoming.set(edge.target, incoming.get(edge.target) + 1);
    outgoing.get(edge.source).push(edge);
  }
  if (incoming.get(triggers[0].id) !== 0) throw new Error("The trigger cannot have an incoming connection.");
  const reachable = new Set([triggers[0].id]);
  const pendingReachable = [triggers[0].id];
  while (pendingReachable.length) {
    const source = pendingReachable.shift();
    for (const edge of outgoing.get(source)) {
      if (!reachable.has(edge.target)) {
        reachable.add(edge.target);
        pendingReachable.push(edge.target);
      }
    }
  }
  if (reachable.size !== nodes.length) throw new Error("Every node must connect to the trigger.");
  const comparePosition = (left, right) => (left.position?.x || 0) - (right.position?.x || 0)
    || (left.position?.y || 0) - (right.position?.y || 0);
  const ready = nodes.filter(node => incoming.get(node.id) === 0).sort(comparePosition);
  const order = [];
  while (ready.length) {
    const node = ready.shift();
    order.push(node);
    for (const edge of outgoing.get(node.id)) {
      const degree = incoming.get(edge.target) - 1;
      incoming.set(edge.target, degree);
      if (degree === 0) {
        ready.push(byId.get(edge.target));
        ready.sort(comparePosition);
      }
    }
  }
  if (order.length !== nodes.length) throw new Error("The canvas contains a loop. Connect routes forward without cycles.");
  if (order[0]?.id !== triggers[0].id) throw new Error("The trigger must be the first node in the workflow.");
  const actionNodes = order.filter(node => ["action", "end"].includes(node.data?.nodeType));
  const supportedNodeTypes = new Set(["trigger", "action", "condition", "end"]);
  const unsupported = order.find(node => !supportedNodeTypes.has(node.data?.nodeType));
  if (unsupported) throw new Error(`Node type “${unsupported.data?.nodeType}” is not supported by the native engine.`);
  const stepIds = new Map();
  actionNodes.forEach((node, index) => {
    const id = nodeStepId(node, index);
    if ([...stepIds.values()].includes(id)) throw new Error(`Step ID “${id}” is duplicated.`);
    stepIds.set(node.id, id);
  });
  const actionPosition = new Map(actionNodes.map((node, index) => [node.id, index]));
  const conditionTargets = (startId) => {
    const found = [];
    const pending = [startId];
    const seen = new Set();
    while (pending.length) {
      const id = pending.shift();
      if (seen.has(id)) continue;
      seen.add(id);
      const node = byId.get(id);
      if (!node) continue;
      if (["action", "end"].includes(node.data?.nodeType)) found.push(node);
      else if (node.data?.nodeType === "condition") outgoing.get(id).forEach(edge => pending.push(edge.target));
    }
    return found;
  };
  const trigger = triggers[0];
  if (outgoing.get(trigger.id).length > 1) throw new Error("Connect the trigger to one first step. Add branches after an action.");
  const steps = actionNodes.map((node, index) => {
    const config = node.data?.config || {};
    const type = node.data?.nodeType === "end" ? "callback" : config.actionType || config.type;
    if (!actionTypes.some(([allowed]) => allowed === type)) throw new Error(`Choose a supported native action for “${node.data?.label || node.id}”.`);
    const params = config.params || {};
    if (typeof params !== "object" || Array.isArray(params)) throw new Error(`Parameters for “${node.data?.label || node.id}” must be an object.`);
    const conditions = [];
    const ownCondition = parseObject(config.when, `Condition on ${node.data?.label || node.id}`);
    if (ownCondition) conditions.push(ownCondition);
    for (const edge of edges.filter(item => item.target === node.id)) {
      const edgeCondition = parseObject(edge.data?.condition, "Connection condition");
      if (edgeCondition) conditions.push(edgeCondition);
      const parent = byId.get(edge.source);
      if (parent?.data?.nodeType === "condition") {
        const parentCondition = parseObject(parent.data?.config?.condition, `Condition node ${parent.data?.label || parent.id}`);
        if (parentCondition) conditions.push(parentCondition);
      }
    }
    const step = { id: stepIds.get(node.id), type, params,
      timeout_seconds: Number(config.timeout_seconds || 30), retries: Number(config.retries || 0) };
    if (conditions.length === 1) step.when = conditions[0];
    if (conditions.length > 1) step.when = { all: conditions };
    const routes = outgoing.get(node.id).flatMap(edge => conditionTargets(edge.target)
      .map(target => ({ target, route: edge.data?.route || "next" })));
    const errors = routes.filter(route => route.route === "error");
    const successes = routes.filter(route => route.route === "success");
    if (errors.length > 1 || successes.length > 1) throw new Error(`“${node.data?.label || node.id}” can have only one success route and one error route.`);
    const implicitJumps = routes.filter(route => route.route === "next"
      && actionPosition.get(route.target.id) !== index + 1);
    if (implicitJumps.length > 1 || (implicitJumps.length && successes.length)) {
      throw new Error(`Set one explicit success route for “${node.data?.label || node.id}”.`);
    }
    const success = successes[0] || implicitJumps[0];
    if (success) step.on_success = stepIds.get(success.target.id);
    if (errors[0]) step.on_error = stepIds.get(errors[0].target.id);
    return step;
  });
  const triggerType = trigger.data?.config?.triggerType || "manual";
  if (!triggerTypes.some(([type]) => type === triggerType)) throw new Error("Choose a trigger type supported by the native engine.");
  const definition = { trigger: { type: triggerType }, steps,
    visual: { nodes, edges, startNodeId: trigger.id } };
  return definition;
}

function canvasFromWorkflow(workflow) {
  const visual = workflow.definition?.visual;
  if (Array.isArray(visual?.nodes) && visual.nodes.length) return { nodes: visual.nodes, edges: visual.edges || [] };
  const trigger = workflow.definition?.trigger?.type || "manual";
  const nodes = [makeNode("trigger", { x: 80, y: 160 }, `${triggerTypes.find(([type]) => type === trigger)?.[1] || "Manual"} trigger`, { triggerType: trigger })];
  const edges = [];
  (workflow.definition?.steps || []).forEach((step, index) => {
    const config = { stepId: step.id, actionType: step.type, params: step.params || {},
      when: step.when || null, timeout_seconds: step.timeout_seconds || 30, retries: step.retries || 0 };
    const node = makeNode("action", { x: 320 + index * 220, y: 160 }, step.id, config);
    const prior = nodes.at(-1);
    nodes.push(node);
    edges.push({ id: `load-edge-${index}`, source: prior.id, target: node.id,
      markerEnd: { type: MarkerType.ArrowClosed }, data: { condition: "", route: "next" }, style: { stroke: "#60a5fa" } });
  });
  return { nodes, edges };
}

function buildActionNode(actionType, index) {
  const label = actionTypes.find(([type]) => type === actionType)?.[1] || "Action";
  return makeNode("action", { x: 300 + index * 200, y: 160 }, label,
    { stepId: `${actionType}_${index + 1}`, actionType, params: defaultParams(actionType), timeout_seconds: 30, retries: 0, when: null });
}

export default function WorkflowBuilder({ onOpenPalette }) {
  const { connected } = useLiveConnection();
  const auth = useAuth();
  const canEdit = auth?.roles?.some(role => role === "analyst" || role === "admin");
  const [nodes, setNodes, onNodesChange] = useNodesState(() => initialCanvas());
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState(null);
  const [workflows, setWorkflows] = useState([]);
  const [connectorCatalog, setConnectorCatalog] = useState([]);
  const [currentId, setCurrentId] = useState(null);
  const [name, setName] = useState("New native workflow");
  const [dryRunDefault, setDryRunDefault] = useState(true);
  const [tab, setTab] = useState("build");
  const [jsonText, setJsonText] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("Unsaved changes");
  const [executions, setExecutions] = useState([]);
  const [selectedExecutionId, setSelectedExecutionId] = useState(null);
  const [executionDetail, setExecutionDetail] = useState(null);
  const [executionDetailError, setExecutionDetailError] = useState("");
  const [runOpen, setRunOpen] = useState(false);
  const [runInputs, setRunInputs] = useState({ ip: "", hostname: "", reason: "", confirmation: "" });
  const [connectorDraft, setConnectorDraft] = useState({ name: "", connector_type: "abuseipdb", credentials: {}, config: {} });

  const selectedNode = nodes.find(node => node.id === selectedNodeId);
  const selectedEdge = edges.find(edge => edge.id === selectedEdgeId);
  const selectedConnectorSpec = connectorCatalog.find(item => item.name === connectorDraft.connector_type);
  let compiledDefinition = null;
  let compileError = "";
  try { compiledDefinition = compileCanvas(nodes, edges); } catch (exception) { compileError = exception.message; }
  const stepTypes = (compiledDefinition?.steps || []).map(step => step.type);
  const requiresConfirmation = stepTypes.some(type => ["block_ip", "isolate_host"].includes(type));
  const activeConnectorInstances = connectorCatalog.flatMap(spec => (spec.instances || []).map(instance => ({ ...instance, title: spec.title })));

  async function loadWorkflows() {
    try {
      const [workflowRows, connectorRows] = await Promise.all([api.soarWorkflows(), api.soarConnectors()]);
      setWorkflows(workflowRows);
      setConnectorCatalog(connectorRows);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not load workflows or connectors.");
    }
  }

  useEffect(() => { void loadWorkflows(); }, []);

  useEffect(() => {
    if (!currentId) return;
    const workflow = workflows.find(item => item.id === currentId);
    if (!workflow) return;
    const canvas = canvasFromWorkflow(workflow);
    setNodes(canvas.nodes);
    setEdges(canvas.edges);
    setName(workflow.name);
    setDryRunDefault(workflow.dry_run_default !== false);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setStatus("Saved");
  }, [currentId, workflows, setNodes, setEdges]);

  useEffect(() => {
    if (tab !== "debug") return undefined;
    const load = async () => {
      try {
        const rows = await api.soarExecutions();
        setExecutions(rows);
        const visibleRows = currentId ? rows.filter(row => row.workflow_id === currentId) : rows;
        setSelectedExecutionId(current => current && visibleRows.some(row => row.id === current)
          ? current : visibleRows[0]?.id ?? null);
      }
      catch (exception) { setError(exception instanceof Error ? exception.message : "Could not load executions."); }
    };
    void load();
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [tab, currentId]);

  useEffect(() => {
    if (tab !== "debug" || selectedExecutionId == null) {
      setExecutionDetail(null);
      return undefined;
    }
    let active = true;
    const load = async () => {
      try {
        const detail = await api.soarExecution(selectedExecutionId);
        if (active) {
          setExecutionDetail(detail);
          setExecutionDetailError("");
        }
      } catch (exception) {
        if (active) setExecutionDetailError(exception instanceof Error ? exception.message : "Could not load execution details.");
      }
    };
    void load();
    const timer = setInterval(load, 3000);
    return () => { active = false; clearInterval(timer); };
  }, [tab, selectedExecutionId]);

  const onConnect = useCallback(params => {
    setEdges(current => addEdge({ ...params, markerEnd: { type: MarkerType.ArrowClosed },
      data: { condition: "", route: "next" }, style: { stroke: "#60a5fa" } }, current));
    setStatus("Unsaved changes");
  }, [setEdges]);

  function addAction(actionType) {
    const actionCount = nodes.filter(node => node.data?.nodeType === "action").length;
    const action = buildActionNode(actionType, actionCount);
    const trigger = nodes.find(node => node.data?.nodeType === "trigger");
    const tail = nodes.at(-1);
    const position = { x: (tail?.position?.x || 80) + 220, y: tail?.position?.y || 160 };
    action.position = position;
    setNodes(current => [...current, action]);
    const source = tail?.id || trigger?.id;
    if (source) setEdges(current => addEdge({ id: `edge-${source}-${action.id}`, source, target: action.id,
      markerEnd: { type: MarkerType.ArrowClosed }, data: { condition: "", route: "next" },
      style: { stroke: "#60a5fa" } }, current));
    setSelectedNodeId(action.id);
    setSelectedEdgeId(null);
    setStatus("Unsaved changes");
  }

  function addConditionNode() {
    const node = makeNode("condition", { x: 420 + nodes.length * 35, y: 320 }, "Condition", { condition: { eq: ["$exec.dry_run", true] } });
    const tail = nodes.at(-1);
    setNodes(current => [...current, node]);
    if (tail) setEdges(current => addEdge({ id: `edge-${tail.id}-${node.id}`, source: tail.id, target: node.id,
      markerEnd: { type: MarkerType.ArrowClosed }, data: { condition: "", route: "next" }, style: { stroke: "#60a5fa" } }, current));
    setSelectedNodeId(node.id);
    setStatus("Unsaved changes");
  }

  function deleteSelected() {
    if (selectedNodeId) {
      setNodes(current => current.filter(node => node.id !== selectedNodeId));
      setEdges(current => current.filter(edge => edge.source !== selectedNodeId && edge.target !== selectedNodeId));
      setSelectedNodeId(null);
    } else if (selectedEdgeId) {
      setEdges(current => current.filter(edge => edge.id !== selectedEdgeId));
      setSelectedEdgeId(null);
    }
    setStatus("Unsaved changes");
  }

  function updateNode(id, patch) {
    setNodes(current => current.map(node => node.id === id ? { ...node,
      data: { ...node.data, ...patch, config: patch.config ? { ...node.data.config, ...patch.config } : node.data.config } } : node));
    setStatus("Unsaved changes");
  }

  function updateConfig(id, patch) {
    setNodes(current => current.map(node => node.id === id ? { ...node,
      data: { ...node.data, config: { ...(node.data.config || {}), ...patch } } } : node));
    setStatus("Unsaved changes");
  }

  function updateEdge(id, patch) {
    setEdges(current => current.map(edge => edge.id === id ? { ...edge,
      data: { ...(edge.data || {}), ...patch } } : edge));
    setStatus("Unsaved changes");
  }

  async function saveWorkflow() {
    if (!compiledDefinition) { setError(compileError); return; }
    setStatus("Saving...");
    setError("");
    const body = { name: name.trim(), description: "Native visual workflow", definition: compiledDefinition,
      enabled: true, mode: "native", dry_run_default: dryRunDefault };
    try {
      const saved = currentId ? await api.updateSoarWorkflow(currentId, body) : await api.createSoarWorkflow(body);
      setCurrentId(saved.id);
      await loadWorkflows();
      setStatus(`Saved · version ${saved.definition_version}`);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Save failed.");
      setStatus("Unsaved changes");
    }
  }

  function runWorkflow() {
    if (!currentId) { setError("Save the workflow before running it."); return; }
    if (!compiledDefinition) { setError(compileError); return; }
    setRunInputs({ ip: "", hostname: "", reason: "", confirmation: "" });
    setRunOpen(true);
  }

  async function submitRun() {
    const context = Object.fromEntries(Object.entries(runInputs).filter(([, value]) => value !== ""));
    if (requiresConfirmation && (runInputs.confirmation !== "EXECUTE" || runInputs.reason.trim().length < 10)) {
      setError("Enter a reason of at least 10 characters and type EXECUTE.");
      return;
    }
    try {
      const execution = await api.executeSoarWorkflow(currentId, context);
      setSelectedExecutionId(execution.id);
      setRunOpen(false);
      setTab("debug");
      setError("");
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Run failed.");
    }
  }

  function applyTemplate(template) {
    const start = makeNode("trigger", { x: 80, y: 170 }, template.triggerLabel, { triggerType: template.trigger });
    const newNodes = [start];
    const newEdges = [];
    template.actions.forEach((actionType, index) => {
      const node = buildActionNode(actionType, index);
      node.position = { x: 310 + index * 220, y: 170 };
      newEdges.push({ id: `template-${index}`, source: newNodes.at(-1).id, target: node.id,
        markerEnd: { type: MarkerType.ArrowClosed }, data: { condition: "", route: "next" }, style: { stroke: "#60a5fa" } });
      newNodes.push(node);
    });
    setNodes(newNodes);
    setEdges(newEdges);
    setName(template.name);
    setCurrentId(null);
    setDryRunDefault(true);
    setStatus("Unsaved changes");
  }

  function exportJson() {
    setJsonText(JSON.stringify(compiledDefinition || { visual: { nodes, edges } }, null, 2));
  }

  function importJson() {
    try {
      const parsed = JSON.parse(jsonText);
      if (parsed.visual?.nodes) {
        setNodes(parsed.visual.nodes);
        setEdges(parsed.visual.edges || []);
      } else if (parsed.nodes) {
        setNodes(parsed.nodes);
        setEdges(parsed.edges || []);
        if (parsed.name) setName(parsed.name);
      } else if (parsed.steps) {
        const canvas = canvasFromWorkflow({ name: parsed.name || name, definition: parsed });
        setNodes(canvas.nodes);
        setEdges(canvas.edges);
      } else throw new Error("JSON must contain visual nodes or native workflow steps.");
      setCurrentId(null);
      setStatus("Unsaved changes");
      setError("");
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Invalid workflow JSON.");
    }
  }

  function updateConnectorType(type) {
    setConnectorDraft({ name: "", connector_type: type, credentials: {}, config: {} });
  }

  async function saveConnector() {
    const fields = selectedConnectorSpec?.credential_fields || [];
    if (!connectorDraft.name.trim() || fields.some(field => !connectorDraft.credentials[field]?.trim())) {
      setError("Enter a connector instance name and all required credentials.");
      return;
    }
    try {
      await api.saveSoarConnector(connectorDraft.name.trim(), { connector_type: connectorDraft.connector_type,
        config: connectorDraft.config, credentials: connectorDraft.credentials, enabled: true });
      setConnectorDraft(current => ({ ...current, name: "", credentials: {} }));
      await loadWorkflows();
      setStatus("Connector saved · credentials are write-only");
      setError("");
    } catch (exception) { setError(exception instanceof Error ? exception.message : "Connector save failed."); }
  }

  async function testConnector(instanceName) {
    try { await api.testSoarConnector(instanceName); setStatus(`${instanceName} connection test passed`); }
    catch (exception) { setError(exception instanceof Error ? exception.message : "Connector test failed."); }
  }

  const workflowExecutions = useMemo(() => executions.filter(execution => !currentId || execution.workflow_id === currentId), [executions, currentId]);
  const selectedActionType = selectedNode?.data?.config?.actionType || "enrich";
  const selectedConnectorType = selectedActionType === "notify" ? "slack" : "abuseipdb";
  const selectedConnector = connectorCatalog.find(item => item.name === selectedConnectorType);
  const selectedInstances = (selectedConnector?.instances || []).filter(instance => instance.enabled);

  return (
    <Layout title="Workflow Builder" subtitle="Build native workflows that run on the CyberCore engine" connected={connected} onOpenPalette={onOpenPalette}>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      <Grid container spacing={1.5} sx={{ minHeight: "78vh" }}>
        <Grid item xs={12} md={3} lg={2.5}>
          <Panel sx={{ height: "100%", overflow: "auto", p: 1.5 }}>
            <Stack spacing={1.2}>
              <Stack direction="row" spacing={0.7}>
                {[["build", "Build"], ["debug", "Runs"], ["connectors", "Connectors"]].map(([value, label]) =>
                  <Button key={value} size="small" variant={tab === value ? "contained" : "outlined"} onClick={() => setTab(value)}>{label}</Button>)}
              </Stack>
              {tab === "build" ? <>
                <TextField select size="small" fullWidth label="Open workflow" value={currentId || ""}
                  onChange={event => {
                    const value = event.target.value ? Number(event.target.value) : null;
                    setCurrentId(value);
                    if (!value) { setNodes(initialCanvas()); setEdges([]); setName("New native workflow"); setStatus("Unsaved changes"); }
                  }}>
                  <MenuItem value="">New native workflow</MenuItem>
                  {workflows.map(workflow => <MenuItem key={workflow.id} value={workflow.id}>{workflow.name} · v{workflow.definition_version}</MenuItem>)}
                </TextField>
                <TextField size="small" value={name} onChange={event => { setName(event.target.value); setStatus("Unsaved changes"); }} fullWidth label="Workflow name" />
                <FormControlLabel control={<Switch checked={dryRunDefault} onChange={(_, checked) => setDryRunDefault(checked)} />}
                  label="Start in dry-run" />
                <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>TRIGGER</Typography>
                <Typography sx={{ fontSize: 11, color: colors.textFaint }}>Every workflow starts with one trigger node. Select it on the canvas to change its type.</Typography>
                <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>NATIVE ACTIONS</Typography>
                <Stack spacing={0.6}>
                  {actionTypes.map(([type, label]) => <Button key={type} size="small" variant="outlined" onClick={() => addAction(type)} disabled={!canEdit}>{label}</Button>)}
                  <Button size="small" variant="outlined" onClick={addConditionNode} disabled={!canEdit}>Condition node</Button>
                </Stack>
                <Typography sx={{ fontSize: 10, color: colors.accent, fontWeight: 800, letterSpacing: "0.08em" }}>STARTER FLOWS</Typography>
                <Button size="small" variant="text" onClick={() => applyTemplate({ name: "Alert triage dry-run", trigger: "alert_created", triggerLabel: "New alert", actions: ["enrich", "create_case", "callback"] })}>Alert triage · dry-run</Button>
                <Button size="small" variant="text" onClick={() => applyTemplate({ name: "Manual case workflow", trigger: "manual", triggerLabel: "Manual run", actions: ["create_case", "callback"] })}>Manual case workflow</Button>
                <Stack direction="row" spacing={0.7} flexWrap="wrap">
                  <Button size="small" variant="contained" onClick={saveWorkflow} disabled={!canEdit || !name.trim() || !compiledDefinition}>Save</Button>
                  <Button size="small" variant="contained" color="success" onClick={runWorkflow} disabled={!canEdit || !currentId || !compiledDefinition}>Run</Button>
                  <Button size="small" color="error" onClick={deleteSelected} disabled={!canEdit}>Delete node</Button>
                </Stack>
                <Chip label={`${status}${currentId ? ` · #${currentId}` : ""}`} size="small" sx={{ alignSelf: "flex-start" }} />
                {compileError && <Alert severity="warning" sx={{ fontSize: 11 }}>{compileError}</Alert>}
                <Button size="small" onClick={exportJson}>Export native JSON</Button>
                <Button size="small" onClick={importJson}>Import workflow JSON</Button>
                <TextField value={jsonText} onChange={event => setJsonText(event.target.value)} multiline minRows={4} size="small" fullWidth placeholder="Paste visual or native workflow JSON" />
              </> : tab === "connectors" ? <ConnectorSetup catalog={connectorCatalog} draft={connectorDraft}
                setDraft={setConnectorDraft} selectedSpec={selectedConnectorSpec} onType={updateConnectorType}
                onSave={saveConnector} onTest={testConnector} busy={!canEdit} /> : <>
                <Typography sx={{ fontSize: 13, fontWeight: 700 }}>Recent executions</Typography>
                <Button size="small" onClick={async () => {
                  try {
                    const rows = await api.soarExecutions();
                    setExecutions(rows);
                    const visibleRows = currentId ? rows.filter(row => row.workflow_id === currentId) : rows;
                    setSelectedExecutionId(current => current && visibleRows.some(row => row.id === current) ? current : visibleRows[0]?.id ?? null);
                  } catch (exception) { setError(exception.message); }
                }}>Refresh</Button>
                <Stack spacing={1}>
                  {workflowExecutions.map(execution => <Button key={execution.id} onClick={() => setSelectedExecutionId(execution.id)}
                    variant="text" sx={{ display: "block", textAlign: "left", textTransform: "none", p: 0, color: colors.text }}>
                    <Panel sx={{ p: 1.2, borderColor: selectedExecutionId === execution.id ? colors.accent : colors.border,
                      bgcolor: selectedExecutionId === execution.id ? `${colors.accent}0d` : undefined }}>
                      <Stack direction="row" justifyContent="space-between" alignItems="center" gap={0.5}>
                        <Typography sx={{ fontSize: 12, fontWeight: 700 }}>#{execution.id} · {execution.status?.replaceAll("_", " ")}</Typography>
                        {execution.result?.dry_run && <Chip size="small" label="dry run" color="info" />}
                      </Stack>
                      <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{execution.started_at || "Queued"}</Typography>
                    </Panel>
                  </Button>)}
                  {!workflowExecutions.length && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No runs for this workflow yet.</Typography>}
                </Stack>
              </>}
            </Stack>
          </Panel>
        </Grid>

        <Grid item xs={12} md={6} lg={7} sx={{ minHeight: 640 }}>
          {tab === "build" ? <>
            <div style={{ height: "70vh", minHeight: 580, border: `1px solid ${colors.border}`, borderRadius: 8, background: "#0b1220" }}>
              <ReactFlow nodes={nodes} edges={edges} onNodesChange={changes => { onNodesChange(changes); setStatus("Unsaved changes"); }}
                onEdgesChange={changes => { onEdgesChange(changes); setStatus("Unsaved changes"); }} onConnect={onConnect}
                onNodeClick={(_, node) => { setSelectedNodeId(node.id); setSelectedEdgeId(null); }}
                onEdgeClick={(_, edge) => { setSelectedEdgeId(edge.id); setSelectedNodeId(null); }} fitView>
                <Controls /><MiniMap /><Background gap={16} color="#1f2937" />
              </ReactFlow>
            </div>
            <Typography sx={{ mt: 0.8, fontSize: 10.5, color: colors.textFaint }}>
              Conditions and connection routes compile to native engine rules. Routes only move forward; loops are rejected.
            </Typography>
          </> : <Panel sx={{ minHeight: 580, p: 2 }}>
            <Typography sx={{ fontSize: 14, fontWeight: 700, mb: 1 }}>Execution and connector detail</Typography>
            {tab === "debug" ? executionDetail ? <ExecutionDetailView execution={executionDetail} workflow={workflows.find(item => item.id === executionDetail.workflow_id)} />
              : executionDetailError ? <Alert severity="error">{executionDetailError}</Alert>
                : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>{workflowExecutions.length ? "Loading execution details…" : "Run a workflow to see its execution details here."}</Typography>
              : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Choose a connector instance from the left panel to inspect its status.</Typography>}
          </Panel>}
        </Grid>

        <Grid item xs={12} md={3} lg={2.5}>
          <Panel sx={{ height: "100%", minHeight: 640, overflow: "auto", p: 1.7 }}>
            <Typography sx={{ fontSize: 14, fontWeight: 700, mb: 1.5 }}>Configuration</Typography>
            {selectedNode?.data?.nodeType === "trigger" ? <Stack spacing={1.2}>
              <TextField size="small" label="Label" value={selectedNode.data.label || "Trigger"}
                onChange={event => updateNode(selectedNode.id, { label: event.target.value })} disabled={!canEdit} />
              <FormControl size="small"><Select value={selectedNode.data.config?.triggerType || "manual"}
                onChange={event => updateConfig(selectedNode.id, { triggerType: event.target.value })}>
                {triggerTypes.map(([type, label]) => <MenuItem key={type} value={type}>{label}</MenuItem>)}
              </Select></FormControl>
              <Alert severity="info">Alert triggers are queued with the alert transaction. Webhook triggers require a valid signature.</Alert>
            </Stack> : selectedNode?.data?.nodeType === "action" ? <ActionConfiguration node={selectedNode}
              connector={selectedConnector} instances={selectedInstances} canEdit={canEdit}
              updateNode={updateNode} updateConfig={updateConfig} />
              : selectedNode?.data?.nodeType === "condition" ? <Stack spacing={1}>
                <TextField size="small" label="Condition node label" value={selectedNode.data.label || "Condition"}
                  onChange={event => updateNode(selectedNode.id, { label: event.target.value })} disabled={!canEdit} />
                <TextField size="small" label="Condition (JSON)" value={JSON.stringify(selectedNode.data.config?.condition || {}, null, 2)}
                  onChange={event => { try { updateConfig(selectedNode.id, { condition: JSON.parse(event.target.value) }); } catch {} }} multiline minRows={5} disabled={!canEdit} />
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Example: {`{"gte":["$trigger.alert.level",8]}`}</Typography>
              </Stack> : selectedEdge ? <Stack spacing={1.2}>
                <FormControl size="small"><Select value={selectedEdge.data?.route || "next"}
                  onChange={event => updateEdge(selectedEdge.id, { route: event.target.value })}>
                  <MenuItem value="next">Default / next step</MenuItem><MenuItem value="success">On success · jump</MenuItem>
                  <MenuItem value="error">On error · route</MenuItem>
                </Select></FormControl>
                <TextField size="small" label="Condition (JSON)" value={selectedEdge.data?.condition || ""}
                  onChange={event => updateEdge(selectedEdge.id, { condition: event.target.value })} multiline minRows={4} disabled={!canEdit}
                  placeholder={'{"eq":["$steps.lookup.output.status","completed"]}'} />
                <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Connection conditions are applied to the destination step. JSON conditions use the engine operators.</Typography>
              </Stack> : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>Select a node or connection to edit it.</Typography>}
          </Panel>
        </Grid>
      </Grid>

      <Dialog open={runOpen} onClose={() => setRunOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>Run workflow · {name}</DialogTitle>
        <DialogContent>
          <Stack spacing={1.2} sx={{ pt: 0.5 }}>
            <Alert severity="info">The workflow starts with server-side dry-run policies. Inputs are available as `$exec.ip`, `$exec.hostname`, and `$trigger.*`.</Alert>
            <TextField size="small" label="IP / indicator (optional)" value={runInputs.ip} onChange={event => setRunInputs(value => ({ ...value, ip: event.target.value }))} />
            <TextField size="small" label="Hostname (optional)" value={runInputs.hostname} onChange={event => setRunInputs(value => ({ ...value, hostname: event.target.value }))} />
            {requiresConfirmation && <>
              <TextField size="small" label="Reason (at least 10 characters)" value={runInputs.reason} onChange={event => setRunInputs(value => ({ ...value, reason: event.target.value }))} multiline minRows={2} />
              <TextField size="small" label="Type EXECUTE to confirm" value={runInputs.confirmation} onChange={event => setRunInputs(value => ({ ...value, confirmation: event.target.value }))} />
            </>}
          </Stack>
        </DialogContent>
        <DialogActions><Button onClick={() => setRunOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={submitRun} disabled={requiresConfirmation && (runInputs.reason.trim().length < 10 || runInputs.confirmation !== "EXECUTE")}>Queue run</Button>
        </DialogActions>
      </Dialog>
    </Layout>
  );
}

function ExecutionDetailView({ execution, workflow }) {
  const steps = execution.steps || [];
  return <Stack spacing={1.3}>
    <Stack direction={{ xs: "column", sm: "row" }} justifyContent="space-between" alignItems={{ sm: "center" }} gap={1}>
      <div>
        <Typography sx={{ fontSize: 16, fontWeight: 700 }}>Execution #{execution.id}{workflow ? ` · ${workflow.name}` : ""}</Typography>
        <Typography sx={{ fontSize: 11, color: colors.textFaint }}>
          {execution.started_at ? new Date(execution.started_at).toLocaleString() : "Waiting to start"}
          {execution.finished_at ? ` · finished ${new Date(execution.finished_at).toLocaleString()}` : ""}
        </Typography>
      </div>
      <Stack direction="row" spacing={0.8}>
        <Chip size="small" label={execution.status?.replaceAll("_", " ") || "unknown"}
          color={execution.status === "completed" ? "success" : execution.status === "failed" ? "error" : "info"} />
        {execution.dry_run && <Chip size="small" label="dry run" color="warning" />}
      </Stack>
    </Stack>
    {steps.length ? <Stack spacing={1}>
      {steps.map((step, index) => <Panel key={`${step.id}-${step.attempt || 1}`} sx={{ p: 1.2 }}>
        <Stack direction="row" justifyContent="space-between" alignItems="center" gap={1} sx={{ mb: 0.8 }}>
          <Typography sx={{ fontSize: 12.5, fontWeight: 700 }}>{index + 1}. {step.id} · {step.type?.replaceAll("_", " ")}</Typography>
          <Chip size="small" label={step.status?.replaceAll("_", " ") || "pending"}
            color={step.status === "completed" ? "success" : step.status === "failed" ? "error" : step.status === "dry_run" ? "warning" : "default"} />
        </Stack>
        {step.error && <Alert severity="error" sx={{ mb: 0.8 }}>{step.error}</Alert>}
        {step.input && <details>
          <summary style={{ cursor: "pointer", color: colors.textFaint, fontSize: 10.5 }}>Step input</summary>
          <JsonPreview value={step.input} />
        </details>}
        {step.output != null && <details open>
          <summary style={{ cursor: "pointer", color: colors.textFaint, fontSize: 10.5 }}>Step result</summary>
          <JsonPreview value={step.output} />
        </details>}
      </Panel>)}
    </Stack> : execution.result ? <>
      <Typography sx={{ fontSize: 12, color: colors.textDim }}>No individual step records are available for this execution. Summary:</Typography>
      <JsonPreview value={execution.result} />
    </> : <Typography sx={{ fontSize: 12, color: colors.textFaint }}>The run is queued. Details will appear when the worker starts.</Typography>}
    <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Request ID: {execution.request_id || "unavailable"} · Mode: {execution.mode || workflow?.mode || "native"}</Typography>
  </Stack>;
}

function JsonPreview({ value }) {
  return <pre style={{ margin: "7px 0 0", padding: 10, maxHeight: 250, overflow: "auto", whiteSpace: "pre-wrap",
    overflowWrap: "anywhere", borderRadius: 6, background: colors.bg, color: colors.textDim, fontSize: 10.5 }}>
    {JSON.stringify(value, null, 2)}
  </pre>;
}

function ActionConfiguration({ node, connector, instances, canEdit, updateNode, updateConfig }) {
  const config = node.data.config || {};
  const actionType = config.actionType || "enrich";
  const paramsJson = JSON.stringify(config.params || defaultParams(actionType), null, 2);
  const whenJson = config.when ? JSON.stringify(config.when, null, 2) : "";
  const connectorType = actionType === "notify" ? "slack" : actionType === "enrich" ? "abuseipdb" : null;
  return <Stack spacing={1.1}>
    <TextField size="small" label="Step ID" value={config.stepId || node.id.replace(/[^A-Za-z0-9_-]/g, "")}
      onChange={event => updateConfig(node.id, { stepId: event.target.value.replace(/[^A-Za-z0-9_-]/g, "") })} disabled={!canEdit} />
    <TextField size="small" label="Node label" value={node.data.label || "Action"}
      onChange={event => updateNode(node.id, { label: event.target.value })} disabled={!canEdit} />
    <FormControl size="small"><Select value={actionType} onChange={event => updateConfig(node.id,
      { actionType: event.target.value, params: defaultParams(event.target.value) })} disabled={!canEdit}>
      {actionTypes.map(([type, label]) => <MenuItem key={type} value={type}>{label}</MenuItem>)}
    </Select></FormControl>
    {connectorType && <>
      <FormControl size="small"><Select displayEmpty value={instances.some(instance => instance.name === config.params?.connector) ? config.params.connector : ""}
        onChange={event => updateConfig(node.id, { params: { ...(config.params || {}), connector: event.target.value } })} disabled={!canEdit}>
        <MenuItem value="" disabled>{instances.length ? `Choose ${connector?.title || connectorType} instance` : `No enabled ${connector?.title || connectorType} instance`}</MenuItem>
        {instances.map(instance => <MenuItem key={instance.name} value={instance.name}>{instance.name}</MenuItem>)}
      </Select></FormControl>
      {!instances.length && <Alert severity="info">Configure a connector in the Connectors tab before live execution. Dry-run can be used without credentials.</Alert>}
    </>}
    <TextField size="small" label="Parameters (JSON)" value={paramsJson} onChange={event => {
      try { updateConfig(node.id, { params: JSON.parse(event.target.value) }); } catch {}
    }} multiline minRows={5} disabled={!canEdit} />
    <TextField size="small" label="Run condition (JSON, optional)" value={whenJson} onChange={event => {
      if (!event.target.value.trim()) updateConfig(node.id, { when: null });
      else { try { updateConfig(node.id, { when: JSON.parse(event.target.value) }); } catch {} }
    }} multiline minRows={3} disabled={!canEdit} placeholder={'{"gte":["$trigger.alert.level",8]}'} />
    <Stack direction="row" spacing={1}>
      <TextField size="small" label="Timeout" type="number" value={config.timeout_seconds || 30}
        onChange={event => updateConfig(node.id, { timeout_seconds: Math.max(1, Number(event.target.value) || 1) })} disabled={!canEdit} />
      <TextField size="small" label="Retries" type="number" value={config.retries || 0}
        onChange={event => updateConfig(node.id, { retries: Math.max(0, Math.min(5, Number(event.target.value) || 0)) })} disabled={!canEdit} />
    </Stack>
    {actionType === "block_ip" && <Alert severity="warning">A second approver is required. Configure Cloudflare and keep global dry-run on while testing.</Alert>}
    {actionType === "callback" && <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>Marks the end of a workflow path.</Typography>}
  </Stack>;
}

function ConnectorSetup({ catalog, draft, setDraft, selectedSpec, onType, onSave, onTest, busy }) {
  const instances = catalog.flatMap(spec => (spec.instances || []).map(instance => ({ ...instance, title: spec.title })));
  return <Stack spacing={1.1}>
    <Typography sx={{ fontSize: 13, fontWeight: 700 }}>Configured instances</Typography>
    {instances.map(instance => <Panel key={instance.name} sx={{ p: 1 }}>
      <Typography sx={{ fontSize: 11.5, fontWeight: 700 }}>{instance.name} · {instance.title}</Typography>
      <Typography sx={{ fontSize: 10, color: colors.textFaint }}>{instance.enabled ? "Enabled" : "Disabled"} · {instance.last_test_status || "not tested"}</Typography>
      <Button size="small" disabled={busy || !instance.enabled} onClick={() => onTest(instance.name)}>Test</Button>
    </Panel>)}
    {!instances.length && <Typography sx={{ fontSize: 11, color: colors.textFaint }}>No connectors configured.</Typography>}
    <Typography sx={{ fontSize: 13, fontWeight: 700, mt: 1 }}>Add instance</Typography>
    <TextField size="small" label="Name" value={draft.name} onChange={event => setDraft(value => ({ ...value, name: event.target.value }))} disabled={busy} />
    <FormControl size="small"><Select value={draft.connector_type} onChange={event => onType(event.target.value)} disabled={busy}>
      {catalog.map(spec => <MenuItem key={spec.name} value={spec.name}>{spec.title}</MenuItem>)}
    </Select></FormControl>
    {(selectedSpec?.config_fields || []).map(field => <TextField key={field} size="small" label={field.replaceAll("_", " ")}
      value={draft.config[field] || ""} onChange={event => setDraft(value => ({ ...value, config: { ...value.config, [field]: event.target.value } }))} disabled={busy} />)}
    {(selectedSpec?.credential_fields || []).map(field => <TextField key={field} size="small" type="password" autoComplete="new-password"
      label={field.replaceAll("_", " ")} value={draft.credentials[field] || ""}
      onChange={event => setDraft(value => ({ ...value, credentials: { ...value.credentials, [field]: event.target.value } }))} disabled={busy} />)}
    <Typography sx={{ fontSize: 10, color: colors.textFaint }}>Credentials are encrypted and write-only. This feature requires admin access.</Typography>
    <Button variant="outlined" onClick={onSave} disabled={busy || !draft.name.trim() || (selectedSpec?.credential_fields || []).some(field => !draft.credentials[field]?.trim())}>Save connector</Button>
  </Stack>;
}
