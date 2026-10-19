# FastAPI backend scaffold

This folder structure is reserved for the planned FastAPI backend and initial
threat-detection work. Python modules and tests are placeholders only; no API,
detection logic, or data persistence has been implemented.

- `app/api/routes/`: API route modules
- `app/core/`: application configuration
- `app/models/` and `app/schemas/`: internal and API data models
- `app/services/`: detection engine and rule-loading modules
- `app/repositories/`: data-access modules
- `app/rules/`: future detection rule definitions
- `tests/`: API and detection tests

The existing Express server remains unchanged.
