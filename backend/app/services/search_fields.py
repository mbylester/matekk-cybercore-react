TEXT_OPERATORS = ("equals", "not_equals", "contains", "starts_with", "in")
IP_OPERATORS = ("equals", "not_equals", "in")
NUMBER_OPERATORS = (
    "equals",
    "not_equals",
    "in",
    "greater_than",
    "greater_or_equal",
    "less_than",
    "less_or_equal",
)
TIME_OPERATORS = (
    "equals",
    "greater_than",
    "greater_or_equal",
    "less_than",
    "less_or_equal",
)

SEARCH_FIELD_DEFINITIONS = {
    "source_type": {
        "label": "Source type",
        "type": "string",
        "operators": TEXT_OPERATORS,
        "suggestions": True,
        "scopes": ("events",),
    },
    "hostname": {
        "label": "Hostname",
        "type": "string",
        "operators": TEXT_OPERATORS,
        "suggestions": True,
        "scopes": ("events", "alerts"),
    },
    "agent_id": {
        "label": "Agent ID",
        "type": "string",
        "operators": TEXT_OPERATORS,
        "suggestions": True,
        "scopes": ("events", "alerts"),
    },
    "event_id": {
        "label": "Event ID",
        "type": "number",
        "operators": ("equals", "not_equals", "in"),
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "source_ip": {
        "label": "Source IP",
        "type": "ip",
        "operators": IP_OPERATORS,
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "dest_ip": {
        "label": "Destination IP",
        "type": "ip",
        "operators": IP_OPERATORS,
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "user": {
        "label": "User",
        "type": "string",
        "operators": TEXT_OPERATORS,
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "severity": {
        "label": "Severity",
        "type": "string",
        "operators": ("equals", "not_equals", "in"),
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "alert_level": {
        "label": "Alert level",
        "type": "number",
        "operators": NUMBER_OPERATORS,
        "suggestions": False,
        "scopes": ("alerts",),
    },
    "action": {
        "label": "Action",
        "type": "string",
        "operators": TEXT_OPERATORS,
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
    "timestamp": {
        "label": "Timestamp",
        "type": "datetime",
        "operators": TIME_OPERATORS,
        "suggestions": False,
        "scopes": ("events", "alerts"),
    },
}

SEARCH_TIME_RANGES = {
    "1h": 60,
    "6h": 6 * 60,
    "24h": 24 * 60,
    "7d": 7 * 24 * 60,
    "30d": 30 * 24 * 60,
}
