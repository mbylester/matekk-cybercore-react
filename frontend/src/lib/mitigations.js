export const MITIGATION_PHASES = [
  { id: "triage", label: "1. Triage & scope" },
  { id: "containment", label: "2. Containment" },
  { id: "eradication", label: "3. Eradication" },
  { id: "recovery", label: "4. Recovery" },
  { id: "lessons", label: "5. Lessons learned" }
];

const commonSteps = [
  {
    id: "preserve-evidence",
    phase: "triage",
    title: "Preserve alert evidence and relevant logs",
    detail: "Retain the original events and timestamps before making containment changes."
  },
  {
    id: "confirm-scope",
    phase: "triage",
    title: "Confirm the source and scope of activity",
    detail: "Correlate the source, affected targets, and related alerts with your SIEM data."
  }
];

const attackSteps = {
  bruteForce: [
    {
      id: "secure-accounts",
      phase: "containment",
      title: "Secure affected accounts",
      detail: "Review successful logins, reset credentials, and apply MFA or lockout policy as appropriate."
    },
    {
      id: "limit-authentication",
      phase: "containment",
      title: "Review authentication protections",
      detail: "Check rate limits, lockout thresholds, and exposed remote login services."
    },
    {
      id: "revoke-sessions",
      phase: "eradication",
      title: "Revoke sessions for confirmed compromised accounts",
      detail: "Invalidate active sessions and remove unauthorized credentials after validating account compromise."
    },
    {
      id: "restore-accounts",
      phase: "recovery",
      title: "Restore verified account access",
      detail: "Return accounts to service after credential resets and access checks are complete."
    },
    {
      id: "tune-auth-detections",
      phase: "lessons",
      title: "Review authentication detection thresholds",
      detail: "Tune alert thresholds using the investigation findings and expected login patterns."
    }
  ],
  web: [
    {
      id: "inspect-web-logs",
      phase: "triage",
      title: "Review application and WAF logs",
      detail: "Identify the requested paths, parameters, and any signs of successful exploitation."
    },
    {
      id: "patch-web-service",
      phase: "containment",
      title: "Patch or restrict affected application",
      detail: "Apply the vendor fix or temporarily restrict the affected route after validation."
    },
    {
      id: "remove-web-persistence",
      phase: "eradication",
      title: "Remove confirmed unauthorized web changes",
      detail: "Remove malicious files or configuration only after validating the affected application and preserving evidence."
    },
    {
      id: "validate-web-service",
      phase: "recovery",
      title: "Validate application behavior before restoring service",
      detail: "Test the fix, review application integrity, and monitor the service after returning it to normal operation."
    },
    {
      id: "review-web-controls",
      phase: "lessons",
      title: "Review application security controls",
      detail: "Document gaps and update WAF coverage, patch processes, or detection rules as needed."
    }
  ],
  commandControl: [
    {
      id: "investigate-endpoint",
      phase: "triage",
      title: "Investigate the affected endpoint",
      detail: "Review process, persistence, and network telemetry; follow incident-response procedures if compromise is confirmed."
    },
    {
      id: "review-egress",
      phase: "containment",
      title: "Review and propose outbound connection restrictions",
      detail: "Validate the indicator and affected systems before requesting a network block or other containment action."
    },
    {
      id: "remove-endpoint-persistence",
      phase: "eradication",
      title: "Remove confirmed malicious persistence",
      detail: "Remove unauthorized components using approved response procedures after evidence has been preserved."
    },
    {
      id: "restore-endpoint",
      phase: "recovery",
      title: "Restore the endpoint from a trusted state",
      detail: "Return the endpoint to service after integrity checks and monitor for recurring indicators."
    },
    {
      id: "review-c2-detections",
      phase: "lessons",
      title: "Add validated indicators to detection coverage",
      detail: "Document validated indicators and update monitoring and egress controls."
    }
  ],
  lateralMovement: [
    {
      id: "review-lateral-access",
      phase: "triage",
      title: "Review accounts and hosts involved",
      detail: "Confirm whether the access was authorized and identify affected systems and credentials."
    },
    {
      id: "restrict-remote-services",
      phase: "containment",
      title: "Review remote-access and SMB restrictions",
      detail: "Limit administrative access to approved systems and networks according to policy."
    },
    {
      id: "remove-unauthorized-access",
      phase: "eradication",
      title: "Remove confirmed unauthorized access",
      detail: "Revoke unauthorized credentials and persistence after preserving evidence and confirming scope."
    },
    {
      id: "restore-affected-hosts",
      phase: "recovery",
      title: "Restore affected hosts and credentials",
      detail: "Return systems and accounts to service after integrity and access checks."
    },
    {
      id: "review-segmentation",
      phase: "lessons",
      title: "Review segmentation and administrative access",
      detail: "Document control gaps and update segmentation or privileged-access policy."
    }
  ],
  reconnaissance: [
    {
      id: "verify-scan-authorization",
      phase: "triage",
      title: "Verify whether the scan was authorized",
      detail: "Check approved testing windows, asset owners, and known scanner addresses."
    },
    {
      id: "reduce-exposure",
      phase: "containment",
      title: "Review exposed services",
      detail: "Disable unnecessary services and restrict management interfaces to trusted networks."
    },
    {
      id: "remediate-exposed-service",
      phase: "eradication",
      title: "Remediate confirmed exposure",
      detail: "Patch or reconfigure exposed services after confirming business impact and asset ownership."
    },
    {
      id: "validate-exposure",
      phase: "recovery",
      title: "Validate service availability and access",
      detail: "Confirm required services remain available and management access is appropriately restricted."
    },
    {
      id: "review-asset-inventory",
      phase: "lessons",
      title: "Update asset exposure and monitoring records",
      detail: "Record the exposure and improve service inventory or scanning detection coverage."
    }
  ],
  dataStaging: [
    {
      id: "identify-staging-locations",
      phase: "triage",
      title: "Identify staging locations and data owners",
      detail: "Correlate endpoint, file-share, cloud-storage, and access logs to identify where data was staged and who owns it."
    },
    {
      id: "scope-staged-data",
      phase: "triage",
      title: "Determine what was staged and when",
      detail: "Review file metadata, access history, and transfer records; preserve relevant evidence before changing the location."
    },
    {
      id: "restrict-staging-access",
      phase: "containment",
      title: "Restrict confirmed unauthorized staging access",
      detail: "After validation and data-owner approval, restrict access or pause the related transfer through approved procedures."
    },
    {
      id: "remove-unauthorized-staging",
      phase: "eradication",
      title: "Remove unauthorized staged copies",
      detail: "Preserve required forensic copies first, then remove confirmed unauthorized copies and document the action."
    },
    {
      id: "verify-data-integrity",
      phase: "recovery",
      title: "Verify source and destination data integrity",
      detail: "Confirm expected content, ownership, permissions, and approved data flows before restoring normal use."
    },
    {
      id: "harden-data-staging-controls",
      phase: "lessons",
      title: "Harden staging and monitoring controls",
      detail: "Review least-privilege access, retention, encryption, and monitoring for unusual staging locations or transfer volume."
    }
  ],
  general: [
    {
      id: "review-related-alerts",
      phase: "triage",
      title: "Review related alerts and affected assets",
      detail: "Look for corroborating events and assess whether additional investigation is needed."
    },
    {
      id: "contain-after-validation",
      phase: "containment",
      title: "Choose containment actions after validation",
      detail: "Review approved incident procedures and obtain the required authorization before acting."
    },
    {
      id: "remove-confirmed-threat",
      phase: "eradication",
      title: "Remove confirmed unauthorized changes",
      detail: "Address validated malicious changes using approved procedures."
    },
    {
      id: "restore-validated-systems",
      phase: "recovery",
      title: "Restore validated systems",
      detail: "Return affected systems to normal service after security and integrity checks."
    },
    {
      id: "document-lessons",
      phase: "lessons",
      title: "Document findings and response improvements",
      detail: "Record lessons and update relevant monitoring or response procedures."
    }
  ]
};

function categoriesFor(attackTypes) {
  const categories = new Set();
  for (const type of attackTypes) {
    if (/brute.?force|credential access/i.test(type)) categories.add("bruteForce");
    if (/web application|web vuln|sql injection|xss/i.test(type)) categories.add("web");
    if (/command and control|c2|beacon/i.test(type)) categories.add("commandControl");
    if (/lateral movement|smb/i.test(type)) categories.add("lateralMovement");
    if (/reconnaissance|enumerat|scan/i.test(type)) categories.add("reconnaissance");
    if (/data staging|staging data|exfiltration/i.test(type)) categories.add("dataStaging");
  }
  return categories.size ? [...categories] : ["general"];
}

export function getMitigationSteps(attackTypes) {
  const steps = [...commonSteps];
  for (const category of categoriesFor(attackTypes)) {
    steps.push(...attackSteps[category]);
  }
  return steps;
}

export function getMitreMitigationSteps(technique) {
  if (!technique) return [];
  const signals = [
    technique.name,
    technique.tactic,
    ...(technique.tactics || []),
    ...(technique.rule_ids?.map(id => `rule ${id}`) || []),
    ...(technique.rules?.map(rule => `${rule.description || ""} ${rule.source || ""} ${rule.platform || ""}`) || [])
  ].filter(Boolean);
  return getMitigationSteps(signals);
}

export const mitigationStatuses = [
  { value: "not_started", label: "Not started" },
  { value: "in_progress", label: "In progress" },
  { value: "done", label: "Done" }
];
