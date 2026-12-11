import { useEffect, useState } from "react";
import { Alert, Box, Button, Stack, TextField } from "@mui/material";
import ResourceState from "./ResourceState.jsx";

const EMPTY_VALUES = {
  rule_id: "",
  hostname: "",
  user_name: "",
  reason: "",
  expires_at: ""
};

export default function SuppressionForm({
  rules = [],
  onSubmit,
  loading = false,
  error = null,
  errorCode = null,
  source = "recorded",
  onRetry,
  canAdmin = false,
  initialRuleId = ""
}) {
  const [values, setValues] = useState(() => ({
    ...EMPTY_VALUES,
    rule_id: initialRuleId ? String(initialRuleId) : ""
  }));
  const [submitError, setSubmitError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const canWrite = canAdmin && source !== "demo";

  useEffect(() => {
    setValues(current => ({
      ...current,
      rule_id: initialRuleId ? String(initialRuleId) : ""
    }));
  }, [initialRuleId]);

  function update(key, value) {
    setValues(current => ({ ...current, [key]: value }));
  }

  async function submit(event) {
    event.preventDefault();
    if (submitting) return;
    setSubmitError("");
    try {
      const expiry = new Date(values.expires_at);
      if (!Number.isFinite(expiry.getTime())) {
        setSubmitError("Choose a valid expiration time.");
        return;
      }
      setSubmitting(true);
      const result = await onSubmit?.({
        ...values,
        rule_id: Number(values.rule_id),
        expires_at: expiry.toISOString()
      });
      if (result?.ok === false || result?.applied === false || result?.error) {
        throw new Error(result.error || "The server did not apply this change.");
      }
      setValues({ ...EMPTY_VALUES, rule_id: initialRuleId ? String(initialRuleId) : "" });
    } catch (caught) {
      setSubmitError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <ResourceState loading={loading} error={error} errorCode={errorCode} source={source} onRetry={onRetry}>
      <Stack component="form" spacing={1.5} onSubmit={submit}>
        {!canAdmin && <Alert severity="info">Creating or revoking suppressions requires an admin role.</Alert>}
        {canAdmin && source === "demo" && (
          <Alert severity="warning">The suppression list is demo data; writes are disabled until the backend is available.</Alert>
        )}
        {!rules.length && <Alert severity="info">Rule metadata is unavailable; enter a rule ID to continue.</Alert>}
        <TextField
          required
          type="number"
          label="Rule ID"
          size="small"
          value={values.rule_id}
          onChange={event => update("rule_id", event.target.value)}
          inputProps={{ min: 1, step: 1 }}
        />
        <TextField required label="Hostname" size="small" value={values.hostname} onChange={event => update("hostname", event.target.value)} />
        <TextField required label="User name" size="small" value={values.user_name} onChange={event => update("user_name", event.target.value)} />
        <TextField required multiline minRows={2} inputProps={{ minLength: 10 }} label="Reason (at least 10 characters)" value={values.reason} onChange={event => update("reason", event.target.value)} />
        <TextField
          required
          type="datetime-local"
          label="Expires"
          size="small"
          value={values.expires_at}
          onChange={event => update("expires_at", event.target.value)}
          InputLabelProps={{ shrink: true }}
        />
        {submitError && <Alert severity="error">{submitError}</Alert>}
        <Box>
          <Button type="submit" variant="contained" disabled={loading || submitting || !onSubmit || !canWrite}>
            {submitting ? "Creating…" : "Create suppression"}
          </Button>
        </Box>
      </Stack>
    </ResourceState>
  );
}
