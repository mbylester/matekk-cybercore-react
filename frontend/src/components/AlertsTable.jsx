import { Fragment, useMemo, useState } from "react";
import {
  Box, Button, Checkbox, Chip, Collapse, IconButton, Menu, MenuItem, Paper,
  Stack, Table, TableBody, TableCell, TableContainer, TableHead,
  TablePagination, TableRow, Tooltip, Typography
} from "@mui/material";
import ViewColumnIcon from "@mui/icons-material/ViewColumnOutlined";
import MoreVertIcon from "@mui/icons-material/MoreVert";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import { useReactTable, getCoreRowModel, getSortedRowModel, getPaginationRowModel, flexRender, createColumnHelper } from "@tanstack/react-table";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { groupDuplicateAlerts } from "../utils/selectors.js";

const col = createColumnHelper();
const BASE_COLUMNS = [
  ["id", "ID"], ["title", "Alert"], ["attacker", "Attacker"], ["target", "Target"],
  ["severity", "Severity"], ["status", "Status"], ["assignee", "Assignee"], ["time", "Time"]
];

export default function AlertsTable({
  data, onRowClick, selectedIds = [], onSelectionChange,
  onAcknowledge, onAssign, onStatusChange, pageSize, onPageSizeChange, onFocusedRow, focusedId
}) {
  const [visibilityAnchor, setVisibilityAnchor] = useState(null);
  const [actionAnchor, setActionAnchor] = useState(null);
  const [actionGroup, setActionGroup] = useState(null);
  const [expanded, setExpanded] = useState({});
  const [columnVisibility, setColumnVisibility] = useState({});
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: pageSize || 25 });
  const [sorting, setSorting] = useState([]);

  const columns = useMemo(() => [
    col.accessor(group => group.alert.id, { id: "id", header: "ID", cell: info => `#${info.getValue()}` }),
    col.accessor(group => group.alert.title, {
      id: "title", header: "Alert",
      cell: info => (
        <Stack direction="row" gap={0.8} alignItems="center">
          <Box><Typography sx={{ fontSize: 13, fontWeight: 600 }}>{info.getValue()}</Typography><Typography sx={{ fontSize: 11, color: colors.textFaint, mt: 0.3 }}>{info.row.original.alert.classification}</Typography></Box>
          {info.row.original.events.length > 1 && <Chip size="small" label={`x${info.row.original.events.length} events`} />}
          {info.row.original.alert.synthetic && <Chip size="small" color="info" label="Synthetic test" />}
        </Stack>
      )
    }),
    col.accessor(group => group.alert.attacker, { id: "attacker", header: "Attacker", cell: info => <EntityLink value={info.getValue()} /> }),
    col.accessor(group => group.alert.target, { id: "target", header: "Target", cell: info => <EntityLink value={info.getValue()} /> }),
    col.accessor(group => group.alert.severity, { id: "severity", header: "Severity", cell: info => <Chip size="small" label={info.getValue()} color={severityColor(info.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} /> }),
    col.accessor(group => group.alert.status, { id: "status", header: "Status", cell: info => <Chip size="small" label={info.getValue()} color={statusColor(info.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} /> }),
    col.accessor(group => group.alert.assignee || "Unassigned", { id: "assignee", header: "Assignee" }),
    col.accessor(group => group.alert.time, { id: "time", header: "Time", cell: info => new Date(info.getValue()).toLocaleString() })
  ], []);

  const table = useReactTable({
    data,
    columns,
    state: { sorting, columnVisibility, pagination },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setColumnVisibility,
    onPaginationChange: setPagination,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel()
  });
  const rows = table.getRowModel().rows;
  const visibleGroupIds = rows.map(row => row.original.id);
  const allSelected = visibleGroupIds.length > 0 && visibleGroupIds.every(id => selectedIds.includes(id));

  function toggleGroup(id) {
    onSelectionChange?.(selectedIds.includes(id) ? selectedIds.filter(value => value !== id) : [...selectedIds, id]);
  }

  return (
    <Box>
      <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
        <Typography sx={{ color: colors.textFaint, fontSize: 12 }}>{data.length} grouped alerts · selectable rows and sortable columns</Typography>
        <Tooltip title="Choose visible columns">
          <Button size="small" startIcon={<ViewColumnIcon />} onClick={event => setVisibilityAnchor(event.currentTarget)}>Columns</Button>
        </Tooltip>
        <Menu anchorEl={visibilityAnchor} open={!!visibilityAnchor} onClose={() => setVisibilityAnchor(null)}>
          {BASE_COLUMNS.map(([id, label]) => (
            <MenuItem key={id} dense onClick={() => table.getColumn(id)?.toggleVisibility()}>
              <Checkbox size="small" checked={table.getColumn(id)?.getIsVisible() ?? true} />
              {label}
            </MenuItem>
          ))}
        </Menu>
      </Stack>

      <TableContainer component={Paper} variant="outlined" sx={{ maxHeight: 580, bgcolor: "transparent", borderColor: colors.panelBorder }}>
        <Table stickyHeader size="small" sx={{ minWidth: 980 }}>
          <TableHead>
            {table.getHeaderGroups().map(headerGroup => (
              <TableRow key={headerGroup.id}>
                <TableCell padding="checkbox" sx={{ bgcolor: colors.panel, borderColor: colors.panelBorder }}>
                  <Checkbox size="small" checked={allSelected} indeterminate={selectedIds.length > 0 && !allSelected}
                    onChange={event => onSelectionChange?.(event.target.checked ? [...new Set([...selectedIds, ...visibleGroupIds])] : selectedIds.filter(id => !visibleGroupIds.includes(id)))} />
                </TableCell>
                {headerGroup.headers.map(header => (
                  <TableCell key={header.id} onClick={header.column.getToggleSortingHandler()} sx={{ bgcolor: colors.panel, borderColor: colors.panelBorder, color: colors.textFaint, fontSize: 10.5, fontWeight: 800, cursor: "pointer", whiteSpace: "nowrap" }}>
                    {flexRender(header.column.columnDef.header, header.getContext())}{{ asc: " ▲", desc: " ▼" }[header.column.getIsSorted()] || ""}
                  </TableCell>
                ))}
                <TableCell sx={{ bgcolor: colors.panel, borderColor: colors.panelBorder, color: colors.textFaint, fontSize: 10.5 }}>Actions</TableCell>
              </TableRow>
            ))}
          </TableHead>
          <TableBody>
            {rows.map(row => {
              const group = row.original;
              return (
                <Fragment key={row.id}>
                  <TableRow hover selected={selectedIds.includes(group.id)} onFocus={() => onFocusedRow?.(group.id)} onClick={() => { onFocusedRow?.(group.id); onRowClick?.(group.alert); }} sx={{ cursor: "pointer", "& td": { borderColor: colors.panelBorder }, ...(focusedId === group.id ? { outline: `1px solid ${colors.accent}` } : {}) }}>
                    <TableCell padding="checkbox" onClick={event => event.stopPropagation()}><Checkbox size="small" checked={selectedIds.includes(group.id)} onChange={() => toggleGroup(group.id)} /></TableCell>
                    {row.getVisibleCells().map(cell => (
                      <TableCell key={cell.id} sx={{ color: colors.text, fontSize: 12.5, whiteSpace: cell.column.id === "title" ? "normal" : "nowrap" }}>
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </TableCell>
                    ))}
                    <TableCell onClick={event => event.stopPropagation()}>
                      <Stack direction="row" alignItems="center">
                        {group.events.length > 1 && <IconButton size="small" aria-label="Expand duplicate events" onClick={() => setExpanded(value => ({ ...value, [group.id]: !value[group.id] }))}><ExpandMoreIcon sx={{ transform: expanded[group.id] ? "rotate(180deg)" : "none" }} /></IconButton>}
                        <IconButton size="small" aria-label="Alert actions" onClick={event => { setActionAnchor(event.currentTarget); setActionGroup(group); }}><MoreVertIcon fontSize="small" /></IconButton>
                      </Stack>
                    </TableCell>
                  </TableRow>
                  {group.events.length > 1 && (
                    <TableRow><TableCell colSpan={row.getVisibleCells().length + 2} sx={{ p: 0, borderColor: colors.panelBorder }}>
                      <Collapse in={!!expanded[group.id]} timeout="auto" unmountOnExit>
                        {group.events.map(event => <Box key={event.id} onClick={() => onRowClick?.(event)} sx={{ display: "grid", gridTemplateColumns: "1fr auto auto", gap: 2, px: 4, py: 1, cursor: "pointer", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.05)" } }}>
                          <Typography sx={{ fontSize: 12 }}>{event.title}</Typography><Typography sx={{ color: colors.textFaint, fontSize: 11 }}>#{event.id}</Typography><Typography sx={{ color: colors.textFaint, fontSize: 11 }}>{new Date(event.time).toLocaleString()}</Typography>
                        </Box>)}
                      </Collapse>
                    </TableCell></TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      </TableContainer>

      <Menu anchorEl={actionAnchor} open={!!actionAnchor} onClose={() => setActionAnchor(null)}>
        <MenuItem onClick={() => { onAcknowledge?.(actionGroup); setActionAnchor(null); }}>Acknowledge</MenuItem>
        <MenuItem onClick={() => { onStatusChange?.(actionGroup, "new"); setActionAnchor(null); }}>Set new</MenuItem>
        <MenuItem onClick={() => { onStatusChange?.(actionGroup, "investigating"); setActionAnchor(null); }}>Set investigating</MenuItem>
        <MenuItem onClick={() => { onAssign?.(actionGroup); setActionAnchor(null); }}>Assign to analyst…</MenuItem>
        <MenuItem onClick={() => { onStatusChange?.(actionGroup, "closed"); setActionAnchor(null); }}>Close with reason…</MenuItem>
      </Menu>

      <TablePagination
        component="div"
        count={table.getFilteredRowModel().rows.length}
        page={pagination.pageIndex}
        onPageChange={(_, page) => table.setPageIndex(page)}
        rowsPerPage={pagination.pageSize}
        onRowsPerPageChange={event => { const size = Number(event.target.value); table.setPageSize(size); onPageSizeChange?.(size); }}
        rowsPerPageOptions={[25, 50, 100]}
        sx={{ color: colors.textDim, "& .MuiTablePagination-selectIcon": { color: colors.textDim } }}
      />
    </Box>
  );
}

export default memo(AlertsTable);
