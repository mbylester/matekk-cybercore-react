import { create } from "zustand";

const snapshot = (state) => ({ nodes: state.nodes, edges: state.edges });

export const useWorkflowStore = create((set, get) => ({
  workflow: null,
  nodes: [],
  edges: [],
  selectedNodeId: null,
  selectedEdgeId: null,
  history: { past: [], future: [] },
  saveStatus: "saved",

  setWorkflow: (workflow) => set({ workflow, nodes: workflow.nodes || [], edges: workflow.edges || [], saveStatus: "saved" }),

  addNode: (node) => set((state) => {
    const next = { ...state, nodes: [...state.nodes, node], saveStatus: "unsaved", history: { past: [...state.history.past, snapshot(state)], future: [] } };
    return next;
  }),

  updateNode: (id, data) => set((state) => ({
    nodes: state.nodes.map(n => n.id === id ? { ...n, data: { ...n.data, ...data } } : n),
    saveStatus: "unsaved",
    history: { past: [...state.history.past, snapshot(state)], future: [] },
  })),

  removeNode: (id) => set((state) => ({
    nodes: state.nodes.filter(n => n.id !== id),
    edges: state.edges.filter(e => e.source !== id && e.target !== id),
    selectedNodeId: state.selectedNodeId === id ? null : state.selectedNodeId,
    saveStatus: "unsaved",
    history: { past: [...state.history.past, snapshot(state)], future: [] },
  })),

  addEdge: (edge) => set((state) => ({
    edges: [...state.edges, edge],
    saveStatus: "unsaved",
    history: { past: [...state.history.past, snapshot(state)], future: [] },
  })),

  removeEdge: (id) => set((state) => ({
    edges: state.edges.filter(e => e.id !== id),
    selectedEdgeId: state.selectedEdgeId === id ? null : state.selectedEdgeId,
    saveStatus: "unsaved",
    history: { past: [...state.history.past, snapshot(state)], future: [] },
  })),

  setSelectedNode: (id) => set({ selectedNodeId: id, selectedEdgeId: null }),
  setSelectedEdge: (id) => set({ selectedEdgeId: id, selectedNodeId: null }),

  undo: () => set((state) => {
    if (!state.history.past.length) return state;
    const prev = state.history.past[state.history.past.length - 1];
    return {
      nodes: prev.nodes,
      edges: prev.edges,
      history: { past: state.history.past.slice(0, -1), future: [snapshot(state), ...state.history.future] },
      saveStatus: "unsaved",
    };
  }),

  redo: () => set((state) => {
    if (!state.history.future.length) return state;
    const next = state.history.future[0];
    return {
      nodes: next.nodes,
      edges: next.edges,
      history: { past: [...state.history.past, snapshot(state)], future: state.history.future.slice(1) },
      saveStatus: "unsaved",
    };
  }),

  markSaved: () => set({ saveStatus: "saved" }),
  markSaving: () => set({ saveStatus: "saving" }),
}));
PY