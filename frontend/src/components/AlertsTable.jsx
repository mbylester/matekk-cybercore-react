import { memo } from "react";
import { useMemo, useRef } from "react";
import { useReactTable, getCoreRowModel, getSortedRowModel, flexRender, createColumnHelper } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Box, Checkbox, Chip, Typography } from "@mui/material";
import EntityLink from "./EntityLink.jsx";
import { colors } from "../theme.js";
import { severityColor, statusColor } from "../lib/badges.js";

const col = createColumnHelper();

function AlertsTable({
  data,
  onRowClick,
  selectedIds = new Set(),
  onToggleSelection = () => {}
}) {
  const columns = useMemo(() => [
    col.display({
      id: "select",
      header: () => {
        const selectableRows = data.filter(alert => !alert.caseId);
        const selectedCount = selectableRows.filter(alert => selectedIds.has(alert.id)).length;
        const allSelected = selectableRows.length > 0 && selectedCount === selectableRows.length;
        return (
          <Checkbox
            size="small"
            checked={allSelected}
            indeterminate={selectedCount > 0 && !allSelected}
            onClick={event => event.stopPropagation()}
            onChange={event => onToggleSelection(selectableRows.map(alert => alert.id), event.target.checked)}
            inputProps={{ "aria-label": "Select all unlinked visible alerts" }}
          />
        );
      },
      cell: info => {
        const alert = info.row.original;
        return (
          <Checkbox
            size="small"
            checked={selectedIds.has(alert.id)}
            disabled={Boolean(alert.caseId) && !selectedIds.has(alert.id)}
            onClick={event => event.stopPropagation()}
            onChange={event => onToggleSelection([alert.id], event.target.checked)}
            inputProps={{ "aria-label": `Select alert ${alert.id}` }}
          />
        );
      }
    }),
    col.accessor("id", { header: "ID", cell: i => `#${i.getValue()}` }),
    col.accessor("title", {
      header: "Attack type",
      cell: i => {
        const alert = i.row.original;
        return (
          <Box>
            <Typography sx={{ fontSize: 13, fontWeight: 650 }}>
              {alert.attackType || "Detection rule match"}
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: colors.textFaint, mt: 0.3 }}>
              {[
                alert.attackTool || null,
                i.getValue() || null,
                alert.ruleId ? `Rule #${alert.ruleId}` : null,
                alert.mitreTechnique || null,
                alert.occurrenceCount > 1 ? `${alert.occurrenceCount} events in 5m` : null
              ].filter(Boolean).join(" · ")}
            </Typography>
          </Box>
        );
      }
    }),
    col.accessor(row => row.hostname || row.target, {
      id: "host",
      header: "Host / target IP",
      cell: i => (
        <Box>
          <EntityLink value={i.getValue() || "—"} />
          <Typography
            title={i.row.original.targetIp || "Target IP not recorded in this event"}
            sx={{ fontSize: 10.5, color: colors.textFaint, mt: 0.25 }}
          >
            {i.row.original.targetIp
              ? <EntityLink value={i.row.original.targetIp} />
              : "Target IP not recorded"}
          </Typography>
        </Box>
      )
    }),
    col.accessor(row => row.sourceIp || (
      row.attacker && !/^unknown(?: source)?$/i.test(row.attacker) ? row.attacker : ""
    ), {
      id: "sourceIp",
      header: "Source IP",
      cell: i => i.getValue() ? <EntityLink value={i.getValue()} /> : "Not recorded"
    }),
    col.accessor("severity", {
      header: "Severity",
      cell: i => <Chip size="small" label={i.getValue()} color={severityColor(i.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
    }),
    col.accessor("status", {
      header: "Status",
      cell: i => <Chip size="small" label={i.getValue()} color={statusColor(i.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} />
    }),
    col.accessor("source", {
      header: "Source / event",
      cell: i => <Box title={`${i.row.original.sourceType || "Unknown source"}${i.row.original.eventId ? ` · Event ID ${i.row.original.eventId}` : ""}`}>{i.getValue()}</Box>
    }),
    col.accessor("time", {
      header: "Time",
      cell: i => {
        const date = new Date(i.getValue());
        return Number.isNaN(date.getTime()) ? "—" : (
          <Box title={date.toLocaleString()}>
            <Typography sx={{ fontSize: 11.5 }}>{date.toLocaleDateString()}</Typography>
            <Typography sx={{ fontSize: 10.5, color: colors.textFaint }}>{date.toLocaleTimeString()}</Typography>
          </Box>
        );
      }
    })
  ], [data, onToggleSelection, selectedIds]);

  const table = useReactTable({ data, columns, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel() });
  const rows = table.getRowModel().rows;

  const parentRef = useRef(null);
  const ROW_H = 68;
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_H,
    overscan: 8
  });

  const GRID = "36px 52px minmax(130px,1.8fr) minmax(110px,1.35fr) minmax(86px,1fr) 68px 74px minmax(82px,0.9fr) 92px";
  const MIN_W = 730;

  return (
    <Box ref={parentRef} sx={{ maxHeight: 520, overflow: "auto" }}>
      <Box sx={{ minWidth: MIN_W }}>
        {table.getHeaderGroups().map(hg => (
          <Box key={hg.id} sx={{
            display: "grid", gridTemplateColumns: GRID, position: "sticky", top: 0, zIndex: 1,
            bgcolor: colors.panel, borderBottom: `1px solid ${colors.panelBorder}`
          }}>
            {hg.headers.map(h => (
              <Box key={h.id}
                onClick={h.column.getToggleSortingHandler()}
                sx={{
                  textAlign: "left", fontSize: 11, textTransform: "uppercase", letterSpacing: "0.06em",
                  color: colors.textFaint, fontWeight: 700, p: "8px 10px", cursor: "pointer", userSelect: "none"
                }}
              >
                {flexRender(h.column.columnDef.header, h.getContext())}
                {{ asc: " \u25B2", desc: " \u25BC" }[h.column.getIsSorted()] ?? ""}
              </Box>
            ))}
          </Box>
        ))}
        <Box sx={{ position: "relative", height: virtualizer.getTotalSize() }}>
          {virtualizer.getVirtualItems().map(vi => {
            const row = rows[vi.index];
            return (
              <Box key={row.id}
                onClick={() => onRowClick(row.original)}
                sx={{
                  display: "grid", gridTemplateColumns: GRID, alignItems: "center",
                  position: "absolute", top: 0, left: 0, width: "100%", height: ROW_H,
                  transform: `translateY(${vi.start}px)`, cursor: "pointer", boxSizing: "border-box",
                  borderBottom: `1px solid ${colors.panelBorder}`,
                  "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.05)" }
                }}
              >
                {row.getVisibleCells().map(cell => (
                  <Box key={cell.id} sx={{ minWidth: 0, p: "0 10px", fontSize: 13, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </Box>
                ))}
              </Box>
            );
          })}
        </Box>
      </Box>
    </Box>
  );
}

export default memo(AlertsTable);
