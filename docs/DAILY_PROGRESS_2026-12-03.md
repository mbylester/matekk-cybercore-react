# MATEKK CyberCore - Daily Progress Handoff

**Date:** December 3, 2026

## Completed Today

### Case management and SIEM workflow

- Extended persistent case-management workflows for investigations and analyst
  triage.
- Added or completed case assignment, analyst task queues, SLA policy and
  notification support, and case-closure reviews.
- Added detection-feedback dispositions and assigned detection-improvement
  actions.
- Added detection regression gating before improvement actions can complete.

### Detection improvement and regression reporting

- Added detection-action effectiveness metrics and remediation trend reporting.
- Added timezone-aware inclusive date filtering for regression history.
- Added case-insensitive rule or ATT&CK technique matching.
- Added blocked, remediated, and overridden outcome filtering.
- Added filtered pagination with offset/limit metadata.
- Added CSV export of all matching events, capped at 10,000 events.
- Added CSV formula escaping and export-size validation.
- Added event drill-down links to related cases and validation runs.

### Saved regression-filter presets

- Added personal presets with up to 20 presets per authenticated analyst.
- Added named preset validation, duplicate-name protection, date-range validation,
  and filter validation.
- Added account-synchronized preset storage backed by the database.
- Removed the browser-local-only implementation after account sync was verified.
- Added team-shared presets with up to 20 presets per Keycloak group.
- Added a Keycloak `groups` protocol-mapper seed for full group paths.
- Restricted team preset creation and deletion to admins.
- Restricted team preset visibility to analysts whose access-token `groups`
  claim contains the matching group.
- Added shared-preset editing and copying a shared preset to personal scope.
- Added audit events for team preset create, update, and delete operations.
- Added audit events for personal preset deletion.

## Current Preset API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/detection/case-action-effectiveness/presets` | List personal and visible team presets |
| `POST` | `/api/detection/case-action-effectiveness/presets` | Create a personal or team preset |
| `PUT` | `/api/detection/case-action-effectiveness/presets/{preset_id}` | Edit an admin-managed team preset |
| `DELETE` | `/api/detection/case-action-effectiveness/presets/{preset_id}` | Delete a personal or admin-managed team preset |

Presets contain:

- Optional start date
- Optional end date
- Optional rule or ATT&CK technique target
- Optional outcome: blocked, remediated, or overridden

## Database and Migration State

Three migration revisions were added:

- `a9c2d7e5b614`: personal regression-filter presets
- `b2c1f8d7a604`: team-shared regression-filter presets
- `c4e2a8b19d75`: team-preset edit metadata

The checked-in migration chain reports `c4e2a8b19d75` as head. The local
unversioned SQLite database was originally created from SQLAlchemy metadata
instead of receiving the full historical migration chain, so replaying the
initial migration against that existing file is not valid. The final lifecycle
columns were added directly to the existing local SQLite shared-preset table.

For a new or properly migrated PostgreSQL/SQLite deployment, apply migrations
from the repository root:

```powershell
python -m alembic -c backend\alembic.ini upgrade heads
```

Do not add or remove the migration chain manually; review and stamp/reconcile
an existing database according to its real migration history before deployment.

## Keycloak Configuration

The checked-in realm seed now contains a protocol mapper named
`cybercore-full-group-paths`:

- Mapper type: `oidc-group-membership-mapper`
- Claim name: `groups`
- Full path: `true`
- Included in access, ID, and userinfo tokens

The mapper seed applies only when a new realm volume is imported. It does not
overwrite an existing Keycloak realm. Add the mapper to an existing
`cybercore-web` client through:

**Realm Roles and Groups -> Clients -> cybercore-web -> Client scopes -> Mappers**

Users need the appropriate analyst or admin realm role and team group membership
for team preset visibility and management.

## Validation Completed

- Regression and preset API tests: **3 passed**
- Frontend production build: **passed**
- Keycloak realm JSON: **valid**
- Alembic migration head: `c4e2a8b19d75`
- `git diff --check`: **passed**
- Live preset endpoint: HTTP 200
- Live effectiveness endpoint: HTTP 200
- Live cases endpoint: HTTP 200
- Frontend `/cases` page: HTTP 200
- Live browser reload confirmed the updated personal/team preset controls.

## Files Added or Updated

Main preset implementation:

- `backend/app/api/routes/operations.py`
- `backend/app/models/database_models.py`
- `backend/app/core/config.py`
- `backend/app/core/oidc.py`
- `frontend/src/api/client.js`
- `frontend/src/components/CaseDetectionEffectivenessPanel.jsx`
- `backend/tests/test_dashboard_api.py`
- `backend-guide.md`
- `keycloak/realms/cybercore-realm.json`

Migrations:

- `backend/migrations/versions/a9c2d7e5b614_account_regression_filter_presets.py`
- `backend/migrations/versions/b2c1f8d7a604_create_shared_regression_filter_presets.py`
- `backend/migrations/versions/c4e2a8b19d75_preset_edit_audit_lifecycle.py`

## Operational Notes

- The backend and frontend are currently expected to run on:
  - Backend: `http://127.0.0.1:8000`
  - Frontend: `http://127.0.0.1:5173`
- Existing SQLite databases can experience transient database-lock contention
  during concurrent ingestion and scheduled workers.
- Pause heavy ingestion/API test runners while running the full dashboard suite,
  then restart the backend afterward.
- Demo authentication can exercise team claims by setting
  `DEMO_AUTH_GROUPS=/Detection,/Threat Hunting`.
- The existing active Keycloak realm may require manual group-mapper setup
  because the realm import does not overwrite initialized realm data.

## Recommended Next Work

1. Configure the group mapper on the active Keycloak realm.
2. Create or assign one detection team and test one analyst and one admin account.
3. Verify team preset visibility, apply, personal-copy, edit, and delete behavior.
4. Add full preset lifecycle tests for edit and copy behavior.
5. Consider team-group authorization against PostgreSQL row policies before
   deploying to a shared or production environment.
