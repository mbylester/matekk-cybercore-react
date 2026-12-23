import { memo, useMemo } from "react";
import { useReactTable, getCoreRowModel, getSortedRowModel, flexRender, createColumnHelper } from "@tanstack/react-table";
import { Box, Chip, Link, Stack } from "@mui/material";
import { colors } from "../theme.js";
import { stackedRows } from "../lib/stackedRows.js";
import { severityColor, statusColor } from "../lib/badges.js";
import { getCaseSla } from "../lib/caseSla.js";

const col = createColumnHelper();

// Defined once so that a refresh does not remount the button and drop keyboard focus.
function TitleCell({ getValue, row, table }) {
  const { onRowClick } = table.options.meta;
  if (!onRowClick) return <Box sx={{ fontWeight: 600 }}>{getValue()}</Box>;
  return (
    <Link
      component="button"
      type="button"
      underline="hover"
      aria-label={`Open case ${row.original.id}: ${getValue()}`}
      onClick={event => { event.stopPropagation(); onRowClick(row.original); }}
      sx={{ fontSize: "inherit", fontWeight: 600, color: colors.text, textAlign: "left", "&:focus-visible": { outline: `2px solid ${colors.accent}`, outlineOffset: 2 } }}
    >
      {getValue()}
    </Link>
  );
}

const createColumns = (now, policy) => [
  col.accessor("id", { header: "Case" }),
  col.accessor("title", { header: "Title", cell: TitleCell }),
  col.accessor("owner", { header: "Owner" }),
  col.accessor("severity", { header: "Severity", cell: i => <Chip size="small" label={i.getValue()} color={severityColor(i.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} /> }),
  col.accessor("status", { header: "Status", cell: i => <Chip size="small" label={i.getValue() === "recovered" ? "Fully recovered" : i.getValue()} color={statusColor(i.getValue())} sx={{ fontWeight: 700, textTransform: "capitalize" }} /> }),
  col.accessor(row => getCaseSla(row, now, policy), {
    id: "responseSla",
    header: "Response SLA",
    enableSorting: false,
    cell: info => {
      const sla = info.getValue();
      const color = sla.state === "overdue" ? "error" : sla.state === "within_target" ? "warning" : sla.state === "in_progress" ? "info" : "success";
      return <Stack gap={0.25} alignItems="flex-start"><Chip size="small" label={sla.label} color={color} sx={{ fontWeight: 700 }} /><Box sx={{ fontSize: 10, color: colors.textFaint }}>{sla.elapsed || sla.target}</Box></Stack>;
    }
  }),
  col.accessor("alerts", { header: "Alerts", cell: i => i.row.original.alerts?.length ?? 0 }),
  col.accessor(
    row => [...new Set((row.alerts || []).map(alert => alert.rule_id).filter(Number.isInteger))],
    {
      id: "mappedRules",
      header: "Mapped rules",
      cell: info => info.getValue().length
        ? <Stack direction="row" gap={0.4} flexWrap="wrap">
          {info.getValue().map(ruleId => (
            <Chip key={ruleId} size="small" label={`#${ruleId}`} variant="outlined" />
          ))}
        </Stack>
        : "—"
    }
  ),
  col.accessor("evidence", { header: "Evidence", cell: i => i.row.original.evidence?.length ?? 0 }),
  col.accessor("opened", { header: "Opened" })
];

function CasesTable({ data, onRowClick, now, slaPolicy }) {
  const columns = useMemo(() => createColumns(now, slaPolicy), [now, slaPolicy]);
  const table = useReactTable({ data, columns, getRowId: item => String(item.id), meta: { onRowClick }, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel() });

  return (
    <Box component="table" role="table" aria-label="Cases" sx={{ width: "100%", borderCollapse: "collapse", ...stackedRows }}>
      <Box component="thead" className="stack-head">
        {table.getHeaderGroups().map(hg => (
          <Box component="tr" key={hg.id}>
            {hg.headers.map(h => (
              <Box component="th" key={h.id} onClick={h.column.getToggleSortingHandler()}
                sx={{ textAlign: "left", fontSize: 11, letterSpacing: "0.03em", color: colors.textFaint, fontWeight: 700, p: "8px 10px", borderBottom: `1px solid ${colors.panelBorder}`, cursor: "pointer" }}>
                {flexRender(h.column.columnDef.header, h.getContext())}
                {{ asc: " ▲", desc: " ▼" }[h.column.getIsSorted()] ?? ""}
              </Box>
            ))}
          </Box>
        ))}
      </Box>
      <Box component="tbody" role="rowgroup" className="stack-body">
        {table.getRowModel().rows.map(row => (
          <Box component="tr" role="row" className="stack-row" key={row.id} onClick={() => onRowClick?.(row.original)}
            sx={{ cursor: onRowClick ? "pointer" : "default", "&:hover": { bgcolor: "rgba(var(--accent-rgb),0.05)" } }}>
            {row.getVisibleCells().map(cell => (
              <Box component="td" role="cell" key={cell.id} data-label={cell.column.id === "title" ? undefined : cell.column.columnDef.header} sx={{ p: "12px 10px", borderBottom: `1px solid ${colors.panelBorder}`, fontSize: 13 }}>
                {flexRender(cell.column.columnDef.cell, cell.getContext())}
              </Box>
            ))}
          </Box>
        ))}
      </Box>
    </Box>
  );
}

export default memo(CasesTable);
